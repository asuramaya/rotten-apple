//! A USB 3 host controller (xHCI 1.0), as a model without any I/O of its own.
//!
//! Every system since about 2012 has a driver for one, so a guest needs
//! nothing of ours to use the USB devices it is lent. Each lent device sits
//! directly in a root port; the guest never sees a hub.
//!
//! Two halves, on two threads (see [`crate::xhciserver`]):
//! - [`Regs`] answers register accesses, which hold up a vCPU, so it only
//!   changes state and says what is left to do ([`Work`]).
//! - [`Engine`] does that: commands, transfers, and all writing of events.
//!
//! Section numbers are those of the xHCI specification 1.2.

use crate::guestmem::{GuestMem, Region, PAGE};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

pub const SLOTS: usize = 32;
/// Ports 1 to 8 are for USB 2 devices and slower, 9 to 16 for USB 3.
const PORTS2: usize = 8;
pub const PORTS: usize = 16;

pub const BAR_SIZE: u32 = 0x4000;
const OPERATIONAL: u64 = 0x20;
const PORT_REGS: u64 = 0x420;
const EXTENDED: u64 = 0x600;
const RUNTIME: u64 = 0x1000;
const DOORBELLS: u64 = 0x2000;
pub const MSIX_TABLE: u64 = 0x3000;
pub const MSIX_PBA: u64 = 0x3800;

const CMD_RUN: u32 = 1;
const CMD_RESET: u32 = 1 << 1;
const CMD_INTE: u32 = 1 << 2;
const STS_HALTED: u32 = 1;
const STS_EINT: u32 = 1 << 3;
const STS_PORT: u32 = 1 << 4;

const PORT_CCS: u32 = 1;
const PORT_PED: u32 = 1 << 1;
const PORT_PR: u32 = 1 << 4;
const PORT_PLS: u32 = 0xf << 5;
const PORT_PP: u32 = 1 << 9;
const PORT_LWS: u32 = 1 << 16;
const PORT_CSC: u32 = 1 << 17;
const PORT_WRC: u32 = 1 << 19;
const PORT_PRC: u32 = 1 << 21;
const PORT_PLC: u32 = 1 << 22;
const PORT_CHANGES: u32 = 0x7f << 17;
const PORT_WAKE: u32 = 7 << 25;
const PORT_WPR: u32 = 1 << 31;
const LINK_POLLING: u32 = 7 << 5;
const LINK_RX_DETECT: u32 = 5 << 5;

const ERDP_BUSY: u64 = 1 << 3;

/// A transfer larger than any driver makes; a limit on what we allocate.
const MAX_TD: usize = 4 << 20;
const MAX_TRBS: usize = 1024;
/// Bytes and transfers handed to the device at once, per endpoint.
const MAX_AHEAD: usize = 32;
const MAX_AHEAD_BYTES: usize = 4 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Speed { Low, Full, High, Super }

impl Speed {
    fn id(self) -> u32 {
        match self { Speed::Full => 1, Speed::Low => 2, Speed::High => 3, Speed::Super => 4 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind { Control, Isoch, Bulk, Interrupt }

/// Something for a device to do. `data` is what to send, or for an IN
/// endpoint (address with 0x80) as many bytes as may come back.
#[derive(Debug)]
pub struct Transfer {
    pub id: u64,
    pub endpoint: u8,
    pub kind: Kind,
    pub setup: [u8; 8],
    pub data: Vec<u8>,
    /// Isochronous only: the length of each packet, one after the other in `data`.
    pub packets: Vec<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault { Stall, Error, Babble, Cancelled }

#[derive(Debug)]
pub struct Done {
    pub id: u64,
    /// As it was submitted, filled in for an IN endpoint.
    pub data: Vec<u8>,
    pub actual: usize,
    pub fault: Option<Fault>,
    pub packets: Vec<(u32, bool)>,
}

/// A real device. Transfers on one endpoint finish in order.
pub trait UsbDevice {
    fn speed(&self) -> Speed;
    /// Its result comes from [`Self::reap`], also if it cannot be started.
    fn submit(&mut self, t: Transfer);
    /// After this, `id` is among the next results, cancelled or finished.
    fn cancel(&mut self, id: u64);
    fn reap(&mut self) -> Option<Done>;
    /// The guest reset the port.
    fn reset(&mut self);
}

// ------------------------------------------------------------- registers

#[derive(Debug, PartialEq, Eq)]
pub enum Work {
    /// Slot and endpoint; slot 0 is the command ring.
    Doorbell(u8, u8),
    StopCommands,
    /// The driver said where the event ring is.
    EventRing,
    /// The driver took events off the ring.
    EventsTaken,
    /// One that was held back is due.
    Interrupt,
    PortChanged(u8),
    PortReset(u8),
    /// Answer only when nothing of the driver's memory is in use any more.
    Reset,
}

pub struct Regs {
    cmd: u32,
    sts: u32,
    notify: u32,
    /// Where the next command is, with its cycle bit in bit 0.
    commands: u64,
    commands_running: bool,
    contexts: u64,
    config: u32,
    iman: u32,
    imod: u32,
    event_segments: u32,
    event_table: u64,
    event_dequeue: u64,
    ports: [u32; PORTS],
    port_power: [u32; PORTS],
    /// An interrupt waits for the driver to turn them on.
    held: bool,
    started: Instant,
}

impl Default for Regs {
    fn default() -> Self { Self::new() }
}

fn half(v: u64, high: bool) -> u32 {
    if high { (v >> 32) as u32 } else { v as u32 }
}

fn set_half(v: &mut u64, high: bool, new: u32) {
    *v = if high { *v & 0xffff_ffff | u64::from(new) << 32 } else { *v & !0xffff_ffff | u64::from(new) };
}

impl Regs {
    pub fn new() -> Self {
        Regs {
            cmd: 0, sts: STS_HALTED, notify: 0, commands: 0, commands_running: false, contexts: 0, config: 0,
            iman: 0, imod: 4000, event_segments: 0, event_table: 0, event_dequeue: 0,
            ports: [PORT_PP | LINK_RX_DETECT; PORTS], port_power: [0; PORTS], held: false, started: Instant::now(),
        }
    }

    pub fn read(&self, off: u64, size: u32) -> u64 {
        if size == 8 && off % 8 == 0 {
            return u64::from(self.read32(off)) | u64::from(self.read32(off + 4)) << 32;
        }
        crate::ioreq::read_lane(self.read32(off & !3), (off & 3) as u32, size.min(4))
    }

    fn read32(&self, off: u64) -> u32 {
        match off {
            0x00 => 0x0100_0000 | OPERATIONAL as u32,
            0x04 => (PORTS as u32) << 24 | 1 << 8 | SLOTS as u32,
            0x08 => 4 << 4,                      // up to 16 event ring segments
            0x0c => 0,
            0x10 => (EXTENDED as u32 / 4) << 16 | 1 << 7 | 1, // 64-bit addresses
            0x14 => DOORBELLS as u32,
            0x18 => RUNTIME as u32,
            0x20 => self.cmd,
            0x24 => self.sts,
            0x28 => 1, // 4 KiB pages
            0x34 => self.notify,
            // Only "running" can be read back (5.4.5).
            0x38 => u32::from(self.commands_running) << 3,
            0x50 | 0x54 => half(self.contexts, off == 0x54),
            0x58 => self.config,
            0x600 => 0x0200_0402,
            0x610 => 0x0300_0002,
            0x604 | 0x614 => u32::from_le_bytes(*b"USB "),
            0x608 => (PORTS2 as u32) << 8 | 1,
            0x618 => ((PORTS - PORTS2) as u32) << 8 | (PORTS2 as u32 + 1),
            RUNTIME => (self.started.elapsed().as_micros() / 125) as u32 & 0x3fff,
            0x1020 => self.iman,
            0x1024 => self.imod,
            0x1028 => self.event_segments,
            0x1030 | 0x1034 => half(self.event_table, off == 0x1034),
            0x1038 | 0x103c => half(self.event_dequeue, off == 0x103c),
            _ => match self.port_at(off) {
                Some((p, 0)) => self.ports[p],
                Some((p, 4)) => self.port_power[p],
                _ => 0,
            },
        }
    }

    fn port_at(&self, off: u64) -> Option<(usize, u64)> {
        let at = off.checked_sub(PORT_REGS)?;
        ((at / 16) < PORTS as u64).then_some(((at / 16) as usize, at % 16))
    }

    pub fn write(&mut self, off: u64, size: u32, v: u64) -> Vec<Work> {
        if size == 8 && off % 8 == 0 {
            let mut w = self.write32(off, v as u32);
            w.extend(self.write32(off + 4, (v >> 32) as u32));
            return w;
        }
        // Drivers write whole registers; the specification asks them to.
        if size != 4 || off % 4 != 0 { return vec![]; }
        self.write32(off, v as u32)
    }

    fn write32(&mut self, off: u64, v: u32) -> Vec<Work> {
        match off {
            0x20 if v & CMD_RESET != 0 => return vec![Work::Reset],
            0x20 => {
                // Saving and restoring (bits 8, 9) is done at once: nothing is lost.
                self.cmd = v & 0x0c0d;
                if v & CMD_RUN != 0 { self.sts &= !STS_HALTED } else { self.sts |= STS_HALTED; self.commands_running = false; }
                return self.held_back();
            }
            0x24 => self.sts &= !(v & 0x041c),
            0x34 => self.notify = v & 0xffff,
            0x38 => {
                if v & 6 != 0 { return if self.commands_running { vec![Work::StopCommands] } else { vec![] }; }
                if !self.commands_running { set_half(&mut self.commands, false, v & !0x3e); }
            }
            0x3c => if !self.commands_running { set_half(&mut self.commands, true, v) },
            0x50 | 0x54 => set_half(&mut self.contexts, off == 0x54, if off == 0x54 { v } else { v & !0x3f }),
            0x58 => self.config = v & 0xff,
            0x1020 => {
                let pending = self.iman & 1 & !v;
                self.iman = v & 2 | pending;
                return self.held_back();
            }
            0x1024 => self.imod = v,
            0x1028 => self.event_segments = v & 0xffff,
            0x1030 => set_half(&mut self.event_table, false, v & !0x3f),
            0x1034 => {
                set_half(&mut self.event_table, true, v);
                return vec![Work::EventRing];
            }
            0x1038 => {
                let busy = self.event_dequeue as u32 & 8 & !v;
                set_half(&mut self.event_dequeue, false, v & !8 | busy);
            }
            0x103c => {
                set_half(&mut self.event_dequeue, true, v);
                return vec![Work::EventsTaken];
            }
            DOORBELLS.. if off < DOORBELLS + 4 * (SLOTS as u64 + 1) => {
                if self.cmd & CMD_RUN == 0 { return vec![]; }
                let slot = ((off - DOORBELLS) / 4) as u8;
                if slot == 0 { self.commands_running = true; }
                return vec![Work::Doorbell(slot, v as u8)];
            }
            _ => match self.port_at(off) {
                Some((p, 0)) => return self.write_port(p, v),
                Some((p, 4)) => self.port_power[p] = v,
                _ => {}
            },
        }
        vec![]
    }

    fn interrupts_on(&self) -> bool { self.iman & 2 != 0 && self.cmd & CMD_INTE != 0 }

    /// An event came while interrupts were off, as when something is plugged
    /// in just as the driver starts. It is due once they are on.
    fn held_back(&mut self) -> Vec<Work> {
        if !(self.held && self.interrupts_on()) { return vec![]; }
        self.held = false;
        vec![Work::Interrupt]
    }

    fn write_port(&mut self, p: usize, v: u32) -> Vec<Work> {
        let old = self.ports[p];
        let mut now = old & !(v & PORT_CHANGES) & !PORT_WAKE | v & PORT_WAKE;
        let mut work = vec![];
        if v & (PORT_PR | PORT_WPR) != 0 && old & PORT_CCS != 0 {
            // Done at once, as far as the driver can tell; what it asks of the
            // device next waits until the device is ready.
            now = now & !PORT_PLS | PORT_PED | PORT_PRC;
            if v & PORT_WPR != 0 { now |= PORT_WRC; }
            work.push(Work::PortReset(p as u8));
        } else if v & PORT_PED != 0 {
            now &= !PORT_PED;
        } else if v & PORT_LWS != 0 && old & PORT_CCS != 0 {
            match (v & PORT_PLS) >> 5 {
                0 if old & PORT_PLS != 0 => now = now & !PORT_PLS | PORT_PLC,
                l @ (3 | 15) => now = now & !PORT_PLS | l << 5,
                _ => {}
            }
        }
        self.ports[p] = now;
        if now & PORT_CHANGES & !old != 0 { work.push(Work::PortChanged(p as u8)); }
        work
    }

    fn reset(&mut self) {
        let started = self.started;
        *self = Regs { started, ..Regs::new() };
    }

    fn plug(&mut self, p: usize, speed: Option<Speed>) {
        let kept = self.ports[p] & (PORT_CHANGES | PORT_WAKE | PORT_PP) | PORT_CSC;
        self.ports[p] = kept | match speed {
            None => LINK_RX_DETECT,
            Some(Speed::Super) => PORT_CCS | PORT_PED | Speed::Super.id() << 10,
            Some(s) => PORT_CCS | LINK_POLLING | s.id() << 10,
        };
    }

    fn running(&self) -> bool { self.cmd & CMD_RUN != 0 }
}

// ---------------------------------------------------------------- engine

const TRB_NORMAL: u32 = 1;
const TRB_SETUP: u32 = 2;
const TRB_DATA: u32 = 3;
const TRB_STATUS: u32 = 4;
const TRB_ISOCH: u32 = 5;
const TRB_LINK: u32 = 6;
const TRB_EVENT_DATA: u32 = 7;

const OK: u32 = 1;
const TRANSACTION_ERROR: u32 = 4;
const TRB_ERROR: u32 = 5;
const NO_SLOTS: u32 = 9;
const NO_SUCH_SLOT: u32 = 11;
const SHORT: u32 = 13;
const PARAMETER: u32 = 17;
const WRONG_STATE: u32 = 19;
const COMMANDS_STOPPED: u32 = 24;

const RUNNING: u32 = 1;
const HALTED: u32 = 2;
const STOPPED: u32 = 3;

impl Fault {
    fn code(self) -> u32 {
        match self { Fault::Stall => 6, Fault::Babble => 3, Fault::Error | Fault::Cancelled => TRANSACTION_ERROR }
    }
}

/// One entry of a ring, and where it was.
#[derive(Debug, Clone, Copy, Default)]
struct Trb { at: u64, param: u64, status: u32, control: u32 }

impl Trb {
    fn ty(&self) -> u32 { self.control >> 10 & 0x3f }
    fn slot(&self) -> usize { (self.control >> 24) as usize }
    fn endpoint(&self) -> usize { (self.control >> 16 & 0x1f) as usize }
    fn len(&self) -> usize { (self.status & 0x1_ffff) as usize }
    fn chained(&self) -> bool { self.control & 1 << 4 != 0 }
    fn interrupts(&self) -> bool { self.control & 1 << 5 != 0 }
    fn interrupts_if_short(&self) -> bool { self.control & 1 << 2 != 0 }
    /// The data is in the entry itself.
    fn immediate(&self) -> bool { self.control & 1 << 6 != 0 }
    fn carries_data(&self) -> bool { matches!(self.ty(), TRB_NORMAL | TRB_DATA | TRB_ISOCH) }
}

/// A place in a ring the driver writes and we read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ring { at: u64, cycle: bool }

impl Ring {
    fn from(v: u64) -> Self { Ring { at: v & !0xf, cycle: v & 1 != 0 } }
    fn raw(self) -> u64 { self.at | u64::from(self.cycle) }
}

/// Ring pages, kept mapped while the driver has promised them to us.
#[derive(Default)]
struct Pages(HashMap<u64, Region>);

impl Pages {
    fn trb(&mut self, mem: &impl GuestMem, at: u64) -> io::Result<Trb> {
        let frame = at / PAGE;
        if !self.0.contains_key(&frame) {
            if self.0.len() >= 16 { self.0.clear(); }
            self.0.insert(frame, mem.map_frames(&[frame])?);
        }
        let (page, off) = (&self.0[&frame], (at % PAGE) as usize);
        // The driver writes the word with the cycle bit last, so read it first.
        let control = u32::from(page.load_u16(off + 12)) | u32::from(page.load_u16(off + 14)) << 16;
        let mut b = [0; 12];
        page.read(off, &mut b);
        Ok(Trb {
            at, control,
            param: u64::from_le_bytes(b[..8].try_into().unwrap()),
            status: u32::from_le_bytes(b[8..].try_into().unwrap()),
        })
    }

    /// The next entry that is not a link, or none yet. Moves `r` past it.
    fn next(&mut self, mem: &impl GuestMem, r: &mut Ring) -> io::Result<Option<Trb>> {
        for _ in 0..64 {
            let t = self.trb(mem, r.at)?;
            if (t.control & 1 != 0) != r.cycle { return Ok(None); }
            if t.ty() != TRB_LINK {
                r.at += 16;
                return Ok(Some(t));
            }
            r.at = t.param & !0xf;
            r.cycle ^= t.control & 2 != 0;
        }
        Err(io::Error::other("a ring of nothing but links"))
    }

    /// All entries of one transfer, once the driver has written the last.
    fn transfer(&mut self, mem: &impl GuestMem, r: &mut Ring, control: bool) -> io::Result<Option<Vec<Trb>>> {
        let (mut at, mut trbs) = (*r, Vec::new());
        loop {
            let Some(t) = self.next(mem, &mut at)? else { return Ok(None) };
            trbs.push(t);
            // A control transfer is up to three of what is otherwise one.
            let open = control && !trbs.iter().any(|t| t.ty() == TRB_STATUS) && matches!(t.ty(), TRB_SETUP | TRB_DATA | TRB_NORMAL | TRB_EVENT_DATA);
            if !t.chained() && !open {
                *r = at;
                return Ok(Some(trbs));
            }
            if trbs.len() > MAX_TRBS { return Err(io::Error::other("an endless transfer")); }
        }
    }
}

struct EventRing {
    segments: Vec<(u64, Region, usize)>,
    segment: usize,
    index: usize,
    cycle: bool,
    /// For when the driver is behind.
    waiting: VecDeque<[u8; 16]>,
}

impl EventRing {
    fn open(mem: &impl GuestMem, table: u64, count: u32) -> io::Result<Self> {
        let mut raw = vec![0; count.clamp(1, 16) as usize * 16];
        mem.read(table, &mut raw)?;
        let segments = raw.chunks_exact(16).map(|e| {
            let at = u64::from_le_bytes(e[..8].try_into().unwrap()) & !0x3f;
            let n = usize::from(u16::from_le_bytes([e[8], e[9]])).clamp(16, 4096);
            let frames: Vec<u64> = (at / PAGE..=(at + n as u64 * 16 - 1) / PAGE).collect();
            Ok((at, mem.map_frames(&frames)?, n))
        }).collect::<io::Result<_>>()?;
        Ok(EventRing { segments, segment: 0, index: 0, cycle: true, waiting: VecDeque::new() })
    }

    fn position(&self) -> u64 { self.segments[self.segment].0 + self.index as u64 * 16 }

    /// Write what fits. The entry before the driver's place stays empty.
    fn flush(&mut self, driver_at: u64) {
        while let Some(mut e) = self.waiting.front().copied() {
            let (at, page, n) = &self.segments[self.segment];
            let (segment, index) = if self.index + 1 == *n { ((self.segment + 1) % self.segments.len(), 0) } else { (self.segment, self.index + 1) };
            if self.segments[segment].0 + index as u64 * 16 == driver_at { return; }
            self.waiting.pop_front();
            e[12] = e[12] & !1 | u8::from(self.cycle);
            let off = (*at % PAGE) as usize + self.index * 16;
            page.write(off, &e[..12]);
            page.store_u16(off + 14, u16::from_le_bytes([e[14], e[15]]));
            page.store_u16(off + 12, u16::from_le_bytes([e[12], e[13]]));
            if index == 0 && segment == 0 { self.cycle = !self.cycle; }
            (self.segment, self.index) = (segment, index);
        }
    }
}

struct Started {
    id: u64,
    /// More than one only for an isochronous endpoint.
    transfers: Vec<Vec<Trb>>,
    from: Ring,
    bytes: usize,
}

struct Endpoint {
    kind: Kind,
    state: u32,
    ring: Ring,
    pages: Pages,
    started: VecDeque<Started>,
}

impl Endpoint {
    /// From an endpoint context (6.2.3).
    fn new(ctx: &[u8; 32]) -> Self {
        let kind = match word(ctx, 1) >> 3 & 3 { 0 => Kind::Control, 1 => Kind::Isoch, 2 => Kind::Bulk, _ => Kind::Interrupt };
        let ring = Ring::from(u64::from(word(ctx, 2)) | u64::from(word(ctx, 3)) << 32);
        Endpoint { kind, state: RUNNING, ring, pages: Pages::default(), started: VecDeque::new() }
    }
}

struct Slot { context: u64, port: usize, endpoints: [Option<Endpoint>; 32] }

fn word(b: &[u8], i: usize) -> u32 { u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().unwrap()) }
fn set_word(b: &mut [u8], i: usize, v: u32) { b[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes()); }

fn context(mem: &impl GuestMem, at: u64) -> io::Result<[u8; 32]> {
    let mut b = [0; 32];
    mem.read(at, &mut b)?;
    Ok(b)
}

/// Copy between a transfer's scattered guest memory and `data`.
fn copy(mem: &impl GuestMem, trbs: &[Trb], data: &mut [u8], to_guest: bool) -> io::Result<()> {
    let mut parts = Vec::new();
    let mut at = 0;
    for t in trbs.iter().filter(|t| t.carries_data()) {
        let n = t.len().min(data.len() - at);
        if t.immediate() {
            let n = n.min(8);
            if !to_guest { data[at..at + n].copy_from_slice(&t.param.to_le_bytes()[..n]); }
        } else if n > 0 {
            parts.push((t.param, at, n));
        }
        at += n;
    }
    let move_it = |r: &Region, off: usize, d: &mut [u8]| if to_guest { r.write(off, d) } else { r.read(off, d) };
    // One mapping for all of it, because each costs a hypercall.
    let mut frames = Vec::new();
    let mut places = Vec::new();
    for (gpa, at, n) in &parts {
        let last = gpa.checked_add(*n as u64 - 1).ok_or(io::ErrorKind::InvalidInput)?;
        places.push(frames.len() * PAGE as usize + (gpa % PAGE) as usize);
        frames.extend(gpa / PAGE..=last / PAGE);
        debug_assert!(at + n <= data.len());
    }
    if frames.is_empty() { return Ok(()); }
    if let Ok(r) = mem.map_frames(&frames) {
        for ((_, at, n), off) in parts.iter().zip(places) { move_it(&r, off, &mut data[*at..at + n]); }
        return Ok(());
    }
    for (gpa, at, n) in parts {
        let (r, off) = mem.map(gpa, n)?;
        move_it(&r, off, &mut data[at..at + n]);
    }
    Ok(())
}

fn data_len(trbs: &[Trb]) -> usize { trbs.iter().filter(|t| t.carries_data()).map(Trb::len).sum() }

/// The events that tell the driver how a transfer went (4.10, 4.11):
/// (parameter, status, "the parameter is the driver's own data", quiet).
fn report(trbs: &[Trb], actual: usize, fault: Option<Fault>) -> Vec<(u64, u32, bool, bool)> {
    let mut events = Vec::new();
    let has_status = trbs.iter().any(|t| t.ty() == TRB_STATUS);
    let last = trbs.iter().rposition(Trb::carries_data);
    let (mut left, mut sum, mut short, mut told) = (actual, 0, false, false);
    for (i, t) in trbs.iter().enumerate() {
        let quiet = t.control & 1 << 9 != 0 && matches!(t.ty(), TRB_NORMAL | TRB_ISOCH | TRB_EVENT_DATA);
        let mut event = |rest: usize, code: u32| events.push((t.at, rest as u32 | code << 24, false, quiet));
        if t.carries_data() {
            let got = left.min(t.len());
            left -= got;
            sum += got;
            let rest = t.len() - got;
            if let Some(f) = fault && (rest > 0 || Some(i) == last && !has_status) {
                event(rest, f.code());
                return events;
            }
            if rest > 0 { short = true; }
            if rest > 0 && !told && (t.interrupts() || t.interrupts_if_short()) {
                event(rest, SHORT);
                told = true;
            } else if rest == 0 && !short && t.interrupts() {
                event(0, OK);
            }
        } else if t.ty() == TRB_EVENT_DATA {
            if t.interrupts() { events.push((t.param, sum as u32 & 0xff_ffff | if short { SHORT } else { OK } << 24, true, quiet)); }
            sum = 0;
        } else if t.ty() == TRB_STATUS && let Some(f) = fault {
            event(0, f.code());
            return events;
        } else if t.interrupts() {
            event(0, OK);
        }
    }
    events
}

pub fn lock(r: &Mutex<Regs>) -> MutexGuard<'_, Regs> { r.lock().unwrap_or_else(|e| e.into_inner()) }

pub struct Engine<M: GuestMem, D: UsbDevice> {
    // Mappings go before the memory they came from.
    slots: Vec<Option<Slot>>,
    events: Option<EventRing>,
    commands: Pages,
    ports: Vec<Option<D>>,
    mem: M,
    regs: Arc<Mutex<Regs>>,
    interrupt: Box<dyn Fn() + Send>,
    log: Box<dyn Fn(&str) + Send>,
    next_id: u64,
}

impl<M: GuestMem, D: UsbDevice> Engine<M, D> {
    pub fn new(mem: M, regs: Arc<Mutex<Regs>>, interrupt: Box<dyn Fn() + Send>, log: Box<dyn Fn(&str) + Send>) -> Self {
        Engine {
            slots: (0..=SLOTS).map(|_| None).collect(), events: None, commands: Pages::default(),
            ports: (0..PORTS).map(|_| None).collect(), mem, regs, interrupt, log, next_id: 1,
        }
    }

    pub fn devices(&self) -> impl Iterator<Item = &D> { self.ports.iter().flatten() }

    /// Give the guest a device. Returns it if all fitting ports are taken.
    pub fn plug(&mut self, d: D) -> Result<usize, D> {
        let fitting = if d.speed() == Speed::Super { PORTS2..PORTS } else { 0..PORTS2 };
        let Some(p) = fitting.into_iter().find(|p| self.ports[*p].is_none()) else { return Err(d) };
        lock(&self.regs).plug(p, Some(d.speed()));
        self.ports[p] = Some(d);
        self.port_changed(p);
        Ok(p)
    }

    /// Why the guest might not use the device in port `p`; None if it does.
    pub fn unused(&self, p: usize) -> Option<String> {
        if self.ports.get(p)?.is_none() || self.slots.iter().flatten().any(|s| s.port == p) { return None; }
        let (at, behind) = self.events.as_ref().map_or((0, 0), |e| (e.position(), e.waiting.len()));
        let r = lock(&self.regs);
        Some(format!(
            "port {:#x}, command {:#x}, status {:#x}, interrupter {:#x}, events at {at:#x} (+{behind}), read to {:#x}",
            r.ports[p], r.cmd, r.sts, r.iman, r.event_dequeue))
    }

    /// Take away the devices `gone` picks.
    pub fn unplug(&mut self, gone: impl Fn(&D) -> bool) -> Vec<D> {
        let mut taken = Vec::new();
        for p in 0..PORTS {
            if !self.ports[p].as_ref().is_some_and(&gone) { continue; }
            let users: Vec<usize> = (1..=SLOTS).filter(|s| self.slots[*s].as_ref().is_some_and(|s| s.port == p)).collect();
            for (slot, dci) in users.into_iter().flat_map(|s| (1..32).map(move |e| (s, e))) {
                let Some(ep) = self.endpoint(slot, dci) else { continue };
                if let Some(first) = ep.started.pop_front() {
                    ep.started.clear();
                    self.tell(slot, dci, &first.transfers[0], 0, Some(Fault::Error));
                    self.set_state(slot, dci, HALTED);
                }
            }
            taken.extend(self.ports[p].take());
            lock(&self.regs).plug(p, None);
            self.port_changed(p);
        }
        taken
    }

    pub fn work(&mut self, w: &Work) {
        match *w {
            Work::Doorbell(0, _) => self.run_commands(),
            Work::Doorbell(slot, dci) => {
                let (slot, dci) = (slot as usize, dci as usize);
                if self.endpoint(slot, dci).is_some_and(|e| e.state == STOPPED) { self.set_state(slot, dci, RUNNING); }
                self.fetch(slot, dci);
            }
            Work::StopCommands => {
                let at = {
                    let mut r = lock(&self.regs);
                    r.commands_running = false;
                    r.commands & !0xf
                };
                self.command_done(at, COMMANDS_STOPPED, 0);
            }
            Work::EventRing => {
                let (table, n) = { let r = lock(&self.regs); (r.event_table, r.event_segments) };
                self.events = EventRing::open(&self.mem, table, n)
                    .map_err(|e| (self.log)(&format!("usb: no event ring at {table:#x}: {e}"))).ok();
            }
            Work::EventsTaken => self.flush(true),
            Work::Interrupt => (self.interrupt)(),
            Work::PortChanged(p) => self.port_changed(p as usize),
            Work::PortReset(p) => if let Some(d) = &mut self.ports[p as usize] { d.reset() },
            Work::Reset => {
                for s in 1..=SLOTS { self.drop_slot(s); }
                self.events = None;
                self.commands = Pages::default();
                let mut r = lock(&self.regs);
                r.reset();
                for (p, d) in self.ports.iter().enumerate() {
                    if let Some(d) = d { r.plug(p, Some(d.speed())); }
                }
            }
        }
    }

    // --- events

    fn event(&mut self, param: u64, status: u32, control: u32, quiet: bool) {
        let Some(ring) = &mut self.events else { return };
        if !lock(&self.regs).running() { return; }
        let mut e = [0; 16];
        e[..8].copy_from_slice(&param.to_le_bytes());
        set_word(&mut e, 2, status);
        set_word(&mut e, 3, control);
        ring.waiting.push_back(e);
        if !quiet { self.flush(false); }
    }

    /// Put events where the driver sees them, and interrupt it unless it is
    /// still busy with the last interrupt; it says when it is done (4.17.2).
    fn flush(&mut self, taken: bool) {
        let Some(ring) = &mut self.events else { return };
        let mut r = lock(&self.regs);
        let driver_at = r.event_dequeue & !0xf;
        ring.flush(driver_at);
        if ring.position() == driver_at || r.event_dequeue & ERDP_BUSY != 0 { return; }
        if taken && r.iman & 1 != 0 && r.sts & STS_EINT != 0 { r.iman &= !1; }
        r.event_dequeue |= ERDP_BUSY;
        r.sts |= STS_EINT;
        let on = r.interrupts_on();
        r.held = !on;
        drop(r);
        if on { (self.interrupt)(); }
    }

    fn port_changed(&mut self, p: usize) {
        lock(&self.regs).sts |= STS_PORT;
        self.event((p as u64 + 1) << 24, OK << 24, 34 << 10, false);
    }

    fn command_done(&mut self, at: u64, code: u32, slot: usize) {
        self.event(at, code << 24, 33 << 10 | (slot as u32) << 24, false);
    }

    fn tell(&mut self, slot: usize, dci: usize, trbs: &[Trb], actual: usize, fault: Option<Fault>) {
        for (param, status, own, quiet) in report(trbs, actual, fault) {
            self.event(param, status, 32 << 10 | u32::from(own) << 2 | (dci as u32) << 16 | (slot as u32) << 24, quiet);
        }
    }

    // --- commands

    fn run_commands(&mut self) {
        loop {
            let mut ring = {
                let r = lock(&self.regs);
                if !r.commands_running || !r.running() { return; }
                Ring::from(r.commands)
            };
            let next = self.commands.next(&self.mem, &mut ring);
            lock(&self.regs).commands = ring.raw();
            match next {
                Ok(Some(t)) => {
                    let mut slot = t.slot();
                    let code = match self.command(&t, &mut slot) {
                        Ok(()) => OK,
                        Err(code) => code,
                    };
                    self.command_done(t.at, code, slot);
                }
                Ok(None) => return,
                Err(e) => {
                    (self.log)(&format!("usb: the command ring: {e}"));
                    lock(&self.regs).commands_running = false;
                    return;
                }
            }
        }
    }

    fn command(&mut self, t: &Trb, slot: &mut usize) -> Result<(), u32> {
        let bad = |_: io::Error| PARAMETER;
        if t.ty() == 9 {
            *slot = (1..=SLOTS).find(|s| self.slots[*s].is_none()).ok_or(NO_SLOTS)?;
            self.slots[*slot] = Some(Slot { context: 0, port: usize::MAX, endpoints: [const { None }; 32] });
            return Ok(());
        }
        if t.ty() == 23 { return Ok(()); }
        let s = *slot;
        let Some(Some(known)) = self.slots.get(s) else { return Err(NO_SUCH_SLOT) };
        let (out, port, input) = (known.context, known.port, t.param & !0xf);
        if out == 0 && !matches!(t.ty(), 10 | 11) { return Err(WRONG_STATE); }
        match t.ty() {
            10 => {
                self.drop_slot(s);
                if out != 0 { self.set_slot_state(out, 0, None).map_err(bad)?; }
            }
            11 => {
                let mut ctx = context(&self.mem, input + 32).map_err(bad)?;
                let mut ep0 = context(&self.mem, input + 64).map_err(bad)?;
                let port = (word(&ctx, 1) >> 16 & 0xff) as usize;
                // No hubs, so no route either.
                if port == 0 || port > PORTS || word(&ctx, 0) & 0xf_ffff != 0 { return Err(PARAMETER); }
                if self.ports[port - 1].is_none() { return Err(TRANSACTION_ERROR); }
                let mut p = [0; 8];
                let table = lock(&self.regs).contexts;
                self.mem.read(table + 8 * s as u64, &mut p).map_err(bad)?;
                let out = u64::from_le_bytes(p) & !0x3f;
                self.cancel_all(s, 1);
                let default = t.control & 1 << 9 != 0;
                set_word(&mut ctx, 3, if default { 1 << 27 } else { 2 << 27 | s as u32 });
                let ep = Endpoint::new(&ep0);
                let state = word(&ep0, 0) & !7 | RUNNING;
                set_word(&mut ep0, 0, state);
                self.mem.write(out, &ctx).and_then(|()| self.mem.write(out + 32, &ep0)).map_err(bad)?;
                if let Some(slot) = &mut self.slots[s] {
                    slot.context = out;
                    slot.port = port - 1;
                    slot.endpoints[1] = Some(ep);
                }
            }
            12 => {
                let all = t.control & 1 << 9 != 0;
                let (mut ctl, mut entries) = ([0; 32], None);
                if all {
                    set_word(&mut ctl, 0, !3);
                } else {
                    ctl = context(&self.mem, input).map_err(bad)?;
                    entries = Some(word(&context(&self.mem, input + 32).map_err(bad)?, 0));
                }
                for dci in 2..32 {
                    let (at, bit) = (out + 32 * dci as u64, 1 << dci);
                    if word(&ctl, 0) & bit != 0 {
                        self.cancel(s, dci);
                        if let Some(slot) = &mut self.slots[s] { slot.endpoints[dci] = None; }
                        self.mem.write(at, &[0; 4]).map_err(bad)?;
                    }
                    if word(&ctl, 1) & bit != 0 {
                        let mut ctx = context(&self.mem, input + 32 * (dci as u64 + 1)).map_err(bad)?;
                        let ep = Endpoint::new(&ctx);
                        if ep.kind == Kind::Control { return Err(PARAMETER); }
                        let state = word(&ctx, 0) & !7 | RUNNING;
                        set_word(&mut ctx, 0, state);
                        self.mem.write(at, &ctx).map_err(bad)?;
                        self.cancel(s, dci);
                        if let Some(slot) = &mut self.slots[s] { slot.endpoints[dci] = Some(ep); }
                    }
                }
                self.set_slot_state(out, if all { 2 } else { 3 }, entries).map_err(bad)?;
            }
            13 => {
                let ctl = context(&self.mem, input).map_err(bad)?;
                if word(&ctl, 1) & 1 != 0 {
                    let new = context(&self.mem, input + 32).map_err(bad)?;
                    let mut ctx = context(&self.mem, out).map_err(bad)?;
                    let latency = word(&ctx, 1) & !0xffff | word(&new, 1) & 0xffff;
                    set_word(&mut ctx, 1, latency);
                    self.mem.write(out, &ctx).map_err(bad)?;
                }
                if word(&ctl, 1) & 2 != 0 {
                    let new = context(&self.mem, input + 64).map_err(bad)?;
                    let mut ctx = context(&self.mem, out + 32).map_err(bad)?;
                    let packet = word(&ctx, 1) & 0xffff | word(&new, 1) & !0xffff;
                    set_word(&mut ctx, 1, packet);
                    self.mem.write(out + 32, &ctx).map_err(bad)?;
                }
            }
            14..=16 => {
                let dci = t.endpoint();
                let state = self.endpoint(s, dci).ok_or(WRONG_STATE)?.state;
                match (t.ty(), state) {
                    (14, HALTED) => self.set_state(s, dci, STOPPED),
                    (15, RUNNING) => {
                        self.cancel(s, dci);
                        self.set_state(s, dci, STOPPED);
                    }
                    (16, STOPPED) => {
                        if let Some(ep) = self.endpoint(s, dci) { ep.ring = Ring::from(t.param & !0xe); }
                        self.set_state(s, dci, STOPPED);
                    }
                    _ => return Err(WRONG_STATE),
                }
            }
            17 => {
                if port >= PORTS { return Err(WRONG_STATE); }
                self.cancel_all(s, 1);
                for dci in 2..32 {
                    if let Some(slot) = &mut self.slots[s] { slot.endpoints[dci] = None; }
                    self.mem.write(out + 32 * dci as u64, &[0; 4]).map_err(bad)?;
                }
                self.set_slot_state(out, 1, None).map_err(bad)?;
            }
            _ => return Err(TRB_ERROR),
        }
        Ok(())
    }

    fn set_slot_state(&self, out: u64, state: u32, dword0: Option<u32>) -> io::Result<()> {
        let mut ctx = context(&self.mem, out)?;
        let address = if state < 2 { 0 } else { word(&ctx, 3) & 0xff };
        set_word(&mut ctx, 3, state << 27 | address);
        if let Some(d) = dword0 { set_word(&mut ctx, 0, d); }
        self.mem.write(out, &ctx)
    }

    fn endpoint(&mut self, slot: usize, dci: usize) -> Option<&mut Endpoint> {
        self.slots.get_mut(slot)?.as_mut()?.endpoints.get_mut(dci)?.as_mut()
    }

    /// Also where the driver can see it, with our place in the ring.
    fn set_state(&mut self, slot: usize, dci: usize, state: u32) {
        let Some(ep) = self.endpoint(slot, dci) else { return };
        ep.state = state;
        // Its memory is ours only while the endpoint runs.
        if state != RUNNING { ep.pages = Pages::default(); }
        let ring = ep.ring.raw();
        let Some(at) = self.slots[slot].as_ref().map(|s| s.context + 32 * dci as u64) else { return };
        let written = context(&self.mem, at).and_then(|mut ctx| {
            let first = word(&ctx, 0) & !7 | state;
            set_word(&mut ctx, 0, first);
            ctx[8..16].copy_from_slice(&ring.to_le_bytes());
            self.mem.write(at, &ctx)
        });
        if let Err(e) = written { (self.log)(&format!("usb: slot {slot} endpoint {dci}: {e}")); }
    }

    // --- transfers

    /// Take back what the device has not finished, and let the ring point at
    /// the first of that. What it did finish is reported.
    fn cancel(&mut self, slot: usize, dci: usize) {
        let Some(port) = self.slots[slot].as_ref().map(|s| s.port) else { return };
        let Some(ep) = self.endpoint(slot, dci) else { return };
        let ids: Vec<u64> = ep.started.iter().map(|s| s.id).collect();
        if ids.is_empty() { return; }
        if let Some(Some(d)) = self.ports.get_mut(port) {
            // Last first, or the next would start in its place.
            for id in ids.iter().rev() { d.cancel(*id); }
        }
        self.reap_port(port, Some((slot, dci)));
        if let Some(ep) = self.endpoint(slot, dci) && let Some(first) = ep.started.front() {
            ep.ring = first.from;
            ep.started.clear();
        }
    }

    fn cancel_all(&mut self, slot: usize, from: usize) {
        for dci in from..32 { self.cancel(slot, dci); }
    }

    fn drop_slot(&mut self, slot: usize) {
        self.cancel_all(slot, 1);
        self.slots[slot] = None;
    }

    /// Hand the device as much as it should have waiting.
    fn fetch(&mut self, slot: usize, dci: usize) {
        loop {
            let id = self.next_id;
            let Some(Some(s)) = self.slots.get_mut(slot) else { return };
            let Some(Some(device)) = self.ports.get_mut(s.port) else { return };
            let Some(Some(ep)) = s.endpoints.get_mut(dci) else { return };
            let ahead: usize = ep.started.iter().map(|s| s.bytes).sum();
            let limit = if ep.kind == Kind::Control { 1 } else { MAX_AHEAD };
            if ep.state != RUNNING || ep.started.len() >= limit || ahead >= MAX_AHEAD_BYTES { return; }
            // One request to the host per packet would be too many. Slow
            // devices send a packet a millisecond; that is sound, so be quick.
            let batch = match (ep.kind, device.speed()) { (Kind::Isoch, Speed::Full) => 8, (Kind::Isoch, _) => 32, _ => 1 };
            let from = ep.ring;
            let mut transfers = Vec::new();
            let broken = loop {
                match ep.pages.transfer(&self.mem, &mut ep.ring, ep.kind == Kind::Control) {
                    Ok(Some(t)) if data_len(&t) > MAX_TD => break Some(format!("a transfer of {} bytes", data_len(&t))),
                    Ok(Some(t)) => transfers.push(t),
                    Ok(None) => break None,
                    Err(e) => break Some(e.to_string()),
                }
                if transfers.len() == batch { break None; }
            };
            if let Some(why) = broken {
                (self.log)(&format!("usb: slot {slot} endpoint {dci} stopped: {why}"));
                let at = Trb { at: ep.ring.at, control: TRB_NORMAL << 10 | 1 << 5, ..Trb::default() };
                self.tell(slot, dci, &[at], 0, Some(Fault::Error));
                self.set_state(slot, dci, HALTED);
                return;
            }
            if transfers.is_empty() { return; }
            // Entries that do nothing: drivers put them over what they gave up.
            if !transfers.iter().flatten().any(|t| t.carries_data() || t.ty() == TRB_STATUS) {
                if !ep.started.is_empty() {
                    ep.ring = from; // when those before are done
                    return;
                }
                for t in transfers { self.tell(slot, dci, &t, 0, None); }
                continue;
            }
            self.next_id += 1;
            let incoming = if ep.kind == Kind::Control {
                transfers[0][0].param & 0x80 != 0
            } else {
                dci % 2 == 1
            };
            let packets: Vec<u32> = transfers.iter().map(|t| data_len(t) as u32).collect();
            let mut data = vec![0; packets.iter().sum::<u32>() as usize];
            if !incoming {
                let mut at = 0;
                for (t, n) in transfers.iter().zip(&packets) {
                    let to = at + *n as usize;
                    if let Err(e) = copy(&self.mem, t, &mut data[at..to], false) { (self.log)(&format!("usb: reading the guest's data: {e}")); }
                    at = to;
                }
            }
            let bytes = data.len();
            let request = Transfer {
                id, endpoint: (dci / 2) as u8 | if incoming { 0x80 } else { 0 }, kind: ep.kind,
                setup: transfers[0][0].param.to_le_bytes(), data,
                packets: if ep.kind == Kind::Isoch { packets } else { vec![] },
            };
            ep.started.push_back(Started { id, transfers, from, bytes });
            device.submit(request);
        }
    }

    /// Tell the guest about everything its devices have finished.
    pub fn reap(&mut self) {
        for p in 0..PORTS { self.reap_port(p, None); }
        self.flush(false);
    }

    /// `stopping`: an endpoint not to give anything new.
    fn reap_port(&mut self, port: usize, stopping: Option<(usize, usize)>) {
        while let Some(done) = self.ports.get_mut(port).and_then(|d| d.as_mut()?.reap()) {
            let mut found = None;
            for (s, slot) in self.slots.iter().enumerate() {
                let Some(slot) = slot.as_ref().filter(|s| s.port == port) else { continue };
                found = found.or_else(|| slot.endpoints.iter().position(|e| e.as_ref().is_some_and(|e| e.started.front().is_some_and(|f| f.id == done.id))).map(|e| (s, e)));
            }
            // Otherwise it was given up on after an earlier one failed.
            let Some((slot, dci)) = found else { continue };
            if done.fault == Some(Fault::Cancelled) { continue; }
            let Some(ep) = self.endpoint(slot, dci) else { continue };
            let Some(first) = ep.started.pop_front() else { continue };
            self.finish(slot, dci, &first, done);
            if stopping != Some((slot, dci)) { self.fetch(slot, dci); }
        }
    }

    fn finish(&mut self, slot: usize, dci: usize, s: &Started, mut done: Done) {
        let isoch = !done.packets.is_empty();
        let incoming = if dci == 1 { s.transfers[0][0].param & 0x80 != 0 } else { dci % 2 == 1 };
        let mut at = 0;
        for (i, t) in s.transfers.iter().enumerate() {
            let n = data_len(t).min(done.data.len() - at);
            let (actual, fault) = if isoch {
                let (got, good) = done.packets.get(i).copied().unwrap_or((0, false));
                (got as usize, if good { None } else { Some(Fault::Error) })
            } else {
                (done.actual, done.fault)
            };
            let actual = actual.min(n);
            if incoming && let Err(e) = copy(&self.mem, t, &mut done.data[at..at + actual], true) {
                (self.log)(&format!("usb: writing the guest's data: {e}"));
            }
            self.tell(slot, dci, t, actual, fault);
            at += n;
        }
        if done.fault.is_some() && !isoch {
            // The driver says where to go on.
            let port = self.slots[slot].as_ref().map_or(PORTS, |s| s.port);
            if let Some(ep) = self.endpoint(slot, dci) {
                let rest: Vec<u64> = ep.started.drain(..).map(|s| s.id).collect();
                if let Some(Some(d)) = self.ports.get_mut(port) { for id in rest.iter().rev() { d.cancel(*id); } }
            }
            self.set_state(slot, dci, HALTED);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guestmem::fake::FakeMem;
    use std::rc::Rc;

    impl GuestMem for Rc<FakeMem> {
        fn map_frames(&self, gfns: &[u64]) -> io::Result<Region> { (**self).map_frames(gfns) }
    }

    /// Answers by itself, except on endpoint 3, which waits.
    #[derive(Default)]
    struct Echo { done: VecDeque<Done>, waiting: Vec<Transfer>, resets: usize, sent: Vec<Vec<u8>> }

    impl UsbDevice for Echo {
        fn speed(&self) -> Speed { Speed::High }
        fn submit(&mut self, mut t: Transfer) {
            if t.endpoint & 15 == 3 { self.waiting.push(t); return; }
            if t.endpoint & 0x80 == 0 { self.sent.push(t.data.clone()); }
            let mut actual = t.data.len();
            let mut fault = None;
            if t.kind == Kind::Control && t.setup[1] == 6 {
                actual = actual.min(18);
                for (i, b) in t.data.iter_mut().enumerate() { *b = i as u8 + 1; }
            }
            if t.endpoint == 0x84 { (actual, fault) = (0, Some(Fault::Stall)); }
            let packets = t.packets.iter().map(|n| (*n / 2, true)).collect();
            self.done.push_back(Done { id: t.id, data: t.data, actual, fault, packets });
        }
        fn cancel(&mut self, id: u64) {
            if let Some(i) = self.waiting.iter().position(|t| t.id == id) {
                let t = self.waiting.remove(i);
                self.done.push_back(Done { id, data: t.data, actual: 0, fault: Some(Fault::Cancelled), packets: vec![] });
            }
        }
        fn reap(&mut self) -> Option<Done> { self.done.pop_front() }
        fn reset(&mut self) { self.resets += 1; }
    }

    const CONTEXTS: u64 = 0x1000;
    const COMMANDS: u64 = 0x2000;
    const TABLE: u64 = 0x3000;
    const EVENTS: u64 = 0x4000;
    const INPUT: u64 = 0x5000;
    const OUTPUT: u64 = 0x6000;
    const EP0: u64 = 0x7000;
    const RING: u64 = 0x8000;
    const DATA: u64 = 0x9000;

    /// A driver, just able enough.
    struct Rig { mem: Rc<FakeMem>, regs: Arc<Mutex<Regs>>, e: Engine<Rc<FakeMem>, Echo>, command: u64, event: u64, interrupts: Arc<Mutex<usize>> }

    impl Rig {
        fn new() -> Self {
            let mem = FakeMem::new(32);
            let regs = Arc::new(Mutex::new(Regs::new()));
            let interrupts = Arc::new(Mutex::new(0));
            let i = interrupts.clone();
            let e = Engine::new(mem.clone(), regs.clone(), Box::new(move || *i.lock().unwrap() += 1), Box::new(|l| println!("{l}")));
            let mut r = Rig { mem, regs, e, command: COMMANDS, event: EVENTS, interrupts };
            r.write(0x20, 4, 2);
            r.write(0x58, 4, SLOTS as u64);
            r.write(0x50, 8, CONTEXTS);
            r.write(0x38, 8, COMMANDS | 1);
            r.put(TABLE, &[EVENTS as u32, 0, 32, 0]);
            r.write(0x1028, 4, 1);
            r.write(0x1038, 8, EVENTS);
            r.write(0x1030, 8, TABLE);
            r.write(0x1020, 4, 2);
            r.write(0x20, 4, 5);
            r
        }
        fn write(&mut self, off: u64, size: u32, v: u64) {
            let work = lock(&self.regs).write(off, size, v);
            for w in work { self.e.work(&w); }
            self.e.reap();
        }
        fn read(&self, off: u64) -> u32 { lock(&self.regs).read(off, 4) as u32 }
        fn put(&self, at: u64, words: &[u32]) {
            for (i, w) in words.iter().enumerate() { self.mem.write(at + 4 * i as u64, &w.to_le_bytes()).unwrap(); }
        }
        fn get(&self, at: u64) -> [u32; 4] {
            let mut b = [0; 16];
            self.mem.read(at, &mut b).unwrap();
            [word(&b, 0), word(&b, 1), word(&b, 2), word(&b, 3)]
        }
        /// (type, code, the rest) of the next event, taken off the ring.
        fn event(&mut self) -> Option<(u32, u32, [u32; 4])> {
            let e = self.get(self.event);
            if e[3] & 1 == 0 { return None; }
            self.put(self.event + 12, &[0]);
            self.event += 16;
            let at = self.event;
            self.write(0x1038, 8, at | 8);
            Some((e[3] >> 10 & 0x3f, e[2] >> 24, e))
        }
        fn command(&mut self, param: u64, control: u32) -> (u32, usize) {
            self.put(self.command, &[param as u32, 0, 0, control | 1]);
            self.command += 16;
            self.write(DOORBELLS, 4, 0);
            let (ty, code, e) = self.event().expect("a command completes");
            assert_eq!((ty, u64::from(e[0])), (33, self.command - 16));
            (code, (e[3] >> 24) as usize)
        }
        /// Plugged in, addressed, with bulk or other endpoint `dci` set up.
        fn with_device(dci: usize, ty: u32) -> Self {
            let mut r = Rig::new();
            r.e.plug(Echo::default()).ok().unwrap();
            assert_eq!(r.event().unwrap().0, 34);
            r.write(PORT_REGS, 4, u64::from(PORT_PP | PORT_CSC | PORT_PR));
            assert_eq!(r.event().unwrap().0, 34);
            assert_eq!(r.command(0, 9 << 10), (OK, 1));
            r.put(CONTEXTS + 8, &[OUTPUT as u32, 0]);
            r.put(INPUT, &[0, 3]);
            r.put(INPUT + 32, &[3 << 20 | 1 << 27, 1 << 16]);
            r.put(INPUT + 64, &[0, 4 << 3 | 64 << 16, EP0 as u32 | 1, 0]);
            assert_eq!(r.command(INPUT, 11 << 10 | 1 << 24).0, OK);
            assert_eq!(r.get(OUTPUT)[3], 2 << 27 | 1);
            r.put(INPUT, &[0, 1 | 1 << dci]);
            r.put(INPUT + 32 * (dci as u64 + 1), &[0, ty << 3 | 512 << 16, RING as u32 | 1, 0]);
            assert_eq!(r.command(INPUT, 12 << 10 | 1 << 24).0, OK);
            r
        }
        fn state(&self, dci: u64) -> (u32, u32) { let c = self.get(OUTPUT + 32 * dci); (c[0] & 7, c[2]) }
        fn ring(&mut self, dci: u64) { self.write(DOORBELLS + 4, 4, dci); }
    }

    #[test]
    fn says_what_it_is() {
        let r = Regs::new();
        assert_eq!(r.read(0, 1), 0x20);
        assert_eq!(r.read(2, 2), 0x100);
        assert_eq!(r.read(0x04, 4), 0x1000_0120);
        // The two protocols, as a driver walks them.
        let first = r.read(0x10, 4) >> 16 << 2;
        assert_eq!(r.read(first, 4), 0x0200_0402);
        let second = first + (r.read(first, 4) >> 8 & 0xff) * 4;
        assert_eq!(r.read(second, 4) >> 24, 3);
        assert_eq!(r.read(second + 8, 4), 0x809);
        assert_eq!(r.read(second, 4) >> 8 & 0xff, 0);
        assert_eq!(r.read(0x24, 4), 1);
    }

    #[test]
    fn a_device_is_plugged_reset_and_pulled() {
        let mut r = Rig::new();
        r.e.plug(Echo::default()).ok().unwrap();
        let (ty, code, e) = r.event().unwrap();
        assert_eq!((ty, code, e[0]), (34, OK, 1 << 24));
        let sc = r.read(0x420);
        assert_eq!(sc & (PORT_CCS | PORT_PED | PORT_CSC), PORT_CCS | PORT_CSC);
        assert_eq!(sc >> 10 & 15, 3);
        r.write(PORT_REGS, 4, u64::from(PORT_PP | PORT_CSC));
        assert_eq!(r.read(0x420) & PORT_CSC, 0);
        r.write(PORT_REGS, 4, u64::from(PORT_PP | PORT_PR));
        assert_eq!(r.event().unwrap().0, 34);
        assert_eq!(r.read(0x420) & (PORT_PED | PORT_PR | PORT_PRC | PORT_PLS), PORT_PED | PORT_PRC);
        assert_eq!(r.e.unplug(|_| true).pop().unwrap().resets, 1);
        assert_eq!(r.event().unwrap().0, 34);
        assert_eq!(r.read(0x420) & (PORT_CCS | PORT_PED | PORT_CSC), PORT_CSC);
    }

    #[test]
    fn an_interrupt_waits_until_the_driver_wants_them() {
        for (off, on) in [((0x1020, 0), (0x1020, 2)), ((0x20, 1), (0x20, 5))] {
            let mut r = Rig::new();
            r.write(off.0, 4, off.1);
            r.e.plug(Echo::default()).ok().unwrap();
            assert_eq!(*r.interrupts.lock().unwrap(), 0);
            r.write(on.0, 4, on.1);
            assert_eq!(*r.interrupts.lock().unwrap(), 1);
            r.write(on.0, 4, on.1);
            assert_eq!(*r.interrupts.lock().unwrap(), 1, "once");
        }
    }

    #[test]
    fn a_short_answer_to_a_control_request() {
        let mut r = Rig::with_device(4, 2);
        // GET_DESCRIPTOR for 64 bytes; the device has 18.
        r.put(EP0, &[0x0100_0680, 64 << 16, 8, TRB_SETUP << 10 | 1 << 6 | 1]);
        r.put(EP0 + 16, &[DATA as u32, 0, 64, TRB_DATA << 10 | 1 << 16 | 1 << 2 | 1]);
        r.ring(1);
        assert!(r.event().is_none(), "the last part is not there yet");
        r.put(EP0 + 32, &[0, 0, 0, TRB_STATUS << 10 | 1 << 5 | 1]);
        r.ring(1);
        let (ty, code, e) = r.event().unwrap();
        assert_eq!((ty, code, e[2] & 0xff_ffff, u64::from(e[0])), (32, SHORT, 46, EP0 + 16));
        let (_, code, e) = r.event().unwrap();
        assert_eq!((code, u64::from(e[0]), e[3] >> 16), (OK, EP0 + 32, 1 << 8 | 1));
        assert_eq!(r.get(DATA)[0], 0x0403_0201);
        assert_eq!(r.get(DATA + 16)[0] >> 16, 0, "nothing past what came");
    }

    #[test]
    fn a_transfer_in_pieces_over_a_link() {
        let mut r = Rig::with_device(4, 2);
        r.put(DATA, &[0x4433_2211]);
        // The first piece, then a link that turns the cycle, then the rest.
        r.put(RING, &[DATA as u32, 0, 3, TRB_NORMAL << 10 | 1 << 4 | 1]);
        r.put(RING + 16, &[RING as u32 + 0x100, 0, 0, TRB_LINK << 10 | 1 << 4 | 2 | 1]);
        r.put(RING + 0x100, &[0x0000_bbaa, 0, 2, TRB_NORMAL << 10 | 1 << 6 | 1 << 5]);
        r.put(RING + 0x110, &[0, 0, 0, 1]);
        r.ring(4);
        let (_, code, e) = r.event().unwrap();
        assert_eq!((code, u64::from(e[0]), e[2] & 0xff_ffff), (OK, RING + 0x100, 0));
        assert_eq!(r.e.devices().next().unwrap().sent, [[0x11, 0x22, 0x33, 0xaa, 0xbb]]);
        assert!(r.event().is_none());
    }

    #[test]
    fn a_stall_halts_until_the_driver_sorts_it_out() {
        let mut r = Rig::with_device(9, 6);
        r.put(RING, &[DATA as u32, 0, 512, TRB_NORMAL << 10 | 1 << 5 | 1]);
        r.put(RING + 16, &[DATA as u32, 0, 512, TRB_NORMAL << 10 | 1 << 5 | 1]);
        r.ring(9);
        let (_, code, e) = r.event().unwrap();
        assert_eq!((code, u64::from(e[0]), e[2] & 0xff_ffff), (6, RING, 512));
        assert_eq!(r.state(9).0, HALTED);
        r.ring(9);
        assert!(r.event().is_none(), "a halted endpoint does nothing");
        assert_eq!(r.command(RING | 0x21, 16 << 10 | 9 << 16 | 1 << 24).0, WRONG_STATE);
        assert_eq!(r.command(0, 14 << 10 | 9 << 16 | 1 << 24).0, OK);
        assert_eq!(r.command((RING + 16) | 1, 16 << 10 | 9 << 16 | 1 << 24).0, OK);
        assert_eq!(r.state(9), (STOPPED, RING as u32 + 17));
        r.ring(9);
        assert_eq!(r.event().unwrap().1, 6);
    }

    #[test]
    fn stopping_goes_back_to_what_was_not_done() {
        let mut r = Rig::with_device(7, 7);
        for i in 0..2 { r.put(RING + 16 * i, &[DATA as u32, 0, 8, TRB_NORMAL << 10 | 1 << 5 | 1]); }
        r.ring(7);
        assert!(r.event().is_none());
        assert_eq!(r.e.devices().next().unwrap().waiting.len(), 2);
        assert_eq!(r.command(0, 15 << 10 | 7 << 16 | 1 << 24).0, OK);
        assert_eq!(r.state(7), (STOPPED, RING as u32 | 1));
        assert!(r.e.devices().next().unwrap().waiting.is_empty());
        assert!(r.event().is_none());
        r.ring(7);
        assert_eq!(r.e.devices().next().unwrap().waiting.len(), 2);
        // Pulled out in the middle.
        r.e.unplug(|_| true);
        assert_eq!(r.event().unwrap().1, TRANSACTION_ERROR);
        assert_eq!(r.event().unwrap().0, 34);
    }

    #[test]
    fn packets_with_a_schedule_are_batched_and_reported_one_by_one() {
        let mut r = Rig::with_device(5, 5);
        for i in 0..3 { r.put(RING + 16 * i, &[DATA as u32 + 0x100 * i as u32, 0, 100, TRB_ISOCH << 10 | 1 << 31 | 1 << 5 | 1 << 2 | if i < 2 { 1 << 9 } else { 0 } | 1]); }
        let before = *r.interrupts.lock().unwrap();
        r.ring(5);
        assert_eq!(*r.interrupts.lock().unwrap(), before + 1, "only the last may interrupt");
        for i in 0..3 {
            let (_, code, e) = r.event().unwrap();
            assert_eq!((code, u64::from(e[0]), e[2] & 0xff_ffff), (SHORT, RING + 16 * i, 50));
        }
        assert_eq!(r.state(5).0, RUNNING);
    }

    #[test]
    fn a_driver_that_is_behind_loses_no_events() {
        let mut r = Rig::with_device(4, 2);
        for i in 0..60 { r.put(RING + 16 * i, &[DATA as u32, 0, i as u32, TRB_NORMAL << 10 | 1 << 5 | 1]); }
        r.ring(4);
        // The ring has 32 places and is read from where the driver now is.
        for i in 0..60 {
            if r.event == EVENTS + 32 * 16 { r.event = EVENTS; }
            let e = r.get(r.event);
            assert_eq!(u64::from(e[0]), RING + 16 * i);
            r.event += 16;
            let at = if r.event == EVENTS + 32 * 16 { EVENTS } else { r.event };
            r.write(0x1038, 8, at | 8);
        }
    }

    #[test]
    fn a_reset_forgets_the_driver_but_not_the_device() {
        let mut r = Rig::with_device(4, 2);
        r.write(0x20, 4, 2);
        assert_eq!((r.read(0x20), r.read(0x24)), (0, 1));
        assert_eq!(r.read(0x420) & (PORT_CCS | PORT_CSC | PORT_PED), PORT_CCS | PORT_CSC);
        r.ring(4); // not running: ignored
        assert!(r.e.slots.iter().all(Option::is_none));
    }

    #[test]
    fn nonsense_from_the_guest_is_only_an_error() {
        let mut r = Rig::with_device(4, 2);
        assert_eq!(r.command(0, 12 << 10 | 7 << 24).0, NO_SUCH_SLOT);
        assert_eq!(r.command(0, 63 << 10 | 1 << 24).0, TRB_ERROR);
        assert_eq!(r.command(!0xf, 12 << 10 | 1 << 24).0, PARAMETER);
        // A ring that is a link to itself.
        r.put(RING, &[RING as u32, 0, 0, TRB_LINK << 10 | 1]);
        r.ring(4);
        assert_eq!(r.event().unwrap().1, TRANSACTION_ERROR);
        assert_eq!(r.state(4).0, HALTED);
        r.ring(200);
        r.write(DOORBELLS + 4 * 32, 4, 31);
        for off in (0..u64::from(BAR_SIZE)).step_by(4) { lock(&r.regs).read(off, 4); }
    }
}
