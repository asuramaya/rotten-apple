//! A virtio device on the guest's PCI bus, over Xen's ioreq interface: what
//! our screen and our sound card have in common.
//!
//! Three parties (the first and last are [`crate::server`]):
//!
//! - **The calling thread** answers the guest's register accesses. A vCPU is
//!   stopped until each one is answered, so nothing slow happens here.
//! - **The device thread** owns the virtqueues and does the work.
//! - **The reaper**, a forked child. If this process dies with an access
//!   unanswered, that vCPU would hang for ever, and the registered device
//!   would keep catching new ones. The child outlives us, answers what is
//!   outstanding and removes the device. The child is the reaper, rather than
//!   the worker as in [`crate::probe`], so that the pid our supervisor started
//!   is the one doing the work and receiving its signals.

use crate::guestmem::{GuestMem, Region, PAGE};
use crate::ioreq::{self, DecodedIoreq, IoreqType};
use crate::pciconfig::{self, MsixOutcome, PciFunction};
use crate::server::Server;
use crate::sys;
use crate::virtqueue::{Queue, QueueLayout};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

/// Guest memory through Xen's foreign mapping.
pub(crate) struct ForeignMem {
    fmem: *mut sys::xenforeignmemory_handle,
    domid: u32,
}

// SAFETY: a file descriptor and its buffers, used by one thread at a time.
unsafe impl Send for ForeignMem {}

impl ForeignMem {
    pub(crate) fn open(domid: u32) -> Result<Self, String> {
        // SAFETY: a null logger is allowed.
        let fmem = unsafe { sys::xenforeignmemory_open(std::ptr::null_mut(), 0) };
        if fmem.is_null() {
            return Err(format!("xenforeignmemory_open: {}", std::io::Error::last_os_error()));
        }
        Ok(ForeignMem { fmem, domid })
    }
}

struct Unmap(*mut sys::xenforeignmemory_handle, *mut std::os::raw::c_void, usize);

impl Drop for Unmap {
    fn drop(&mut self) {
        // SAFETY: made by a successful map of exactly this many pages. The
        // handle outlives every region: the device thread owns both and drops
        // the handle last.
        unsafe { sys::xenforeignmemory_unmap(self.0, self.1, self.2) };
    }
}

impl GuestMem for ForeignMem {
    fn map_frames(&self, gfns: &[u64]) -> std::io::Result<Region> {
        let mut err = vec![0i32; gfns.len()];
        // SAFETY: both arrays hold `gfns.len()` entries.
        let addr = unsafe {
            sys::xenforeignmemory_map(
                self.fmem, self.domid, libc::PROT_READ | libc::PROT_WRITE, gfns.len(), gfns.as_ptr(), err.as_mut_ptr(),
            )
        };
        if addr.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let unmap = Unmap(self.fmem, addr, gfns.len());
        // With an error array the call succeeds even when single pages failed;
        // touching one of those would be a SIGBUS.
        if let Some(e) = err.iter().find(|e| **e != 0) {
            return Err(std::io::Error::from_raw_os_error(e.abs()));
        }
        // SAFETY: mapped until `unmap` drops.
        Ok(unsafe { Region::new(addr as *mut u8, gfns.len() * PAGE as usize, Box::new(unmap)) })
    }
}

/// Message-signalled interrupts: the only kind a PVH guest can receive.
pub(crate) struct Injector {
    dmod: *mut sys::xendevicemodel_handle,
    domid: u32,
}

// SAFETY: as `ForeignMem`.
unsafe impl Send for Injector {}

impl Injector {
    pub(crate) fn open(domid: u32) -> Result<Self, String> {
        // SAFETY: a null logger is allowed.
        let dmod = unsafe { sys::xendevicemodel_open(std::ptr::null_mut(), 0) };
        if dmod.is_null() {
            return Err(format!("xendevicemodel_open: {}", std::io::Error::last_os_error()));
        }
        Ok(Injector { dmod, domid })
    }

    pub(crate) fn send(&self, o: MsixOutcome) {
        if let MsixOutcome::Sent { address, data } = o {
            // SAFETY: a live handle.
            let rc = unsafe { sys::xendevicemodel_inject_msi(self.dmod, self.domid as sys::domid_t, address, data) };
            if rc != 0 { eprintln!("interrupt {address:#x} {data:#x} was refused: {}", std::io::Error::last_os_error()); }
        }
    }
}

impl Drop for ForeignMem {
    fn drop(&mut self) {
        // SAFETY: opened in `open`, closed once.
        unsafe { sys::xenforeignmemory_close(self.fmem) };
    }
}

pub(crate) enum Work {
    Start(Vec<Option<QueueLayout>>),
    Kick,
    /// Answered once nothing of the old driver's is in use any more.
    Reset(Sender<()>),
}

pub(crate) fn lock(f: &Mutex<PciFunction>) -> MutexGuard<'_, PciFunction> {
    f.lock().unwrap_or_else(|e| e.into_inner())
}

struct Registers {
    bridge: PciFunction,
    slot: u8,
    device: Arc<Mutex<PciFunction>>,
    bar0: u64,
    injector: Injector,
    work: Sender<Work>,
}

impl Registers {
    fn respond(&mut self, d: &DecodedIoreq, is_config_address: bool, lane: u32, latch: u32) -> u64 {
        let ones = ioreq::all_ones_response(d.size);
        match d.ty {
            IoreqType::PciConfig => {
                let a = ioreq::decode_pci_config_addr(d.addr);
                let mut device;
                let f = match (a.segment, a.bus, a.device, a.function) {
                    (0, 0, 0, 0) => &mut self.bridge,
                    (0, 0, slot, 0) if slot == self.slot => {
                        device = lock(&self.device);
                        &mut *device
                    }
                    _ => return if d.dir { ones } else { d.data },
                };
                if d.dir {
                    return u64::from(f.config.read(a.offset as u8, d.size));
                }
                for o in f.config_write(a.offset as u8, d.size, d.data as u32) {
                    self.injector.send(o);
                }
                d.data
            }
            IoreqType::Copy => self.mmio(d),
            _ if d.dir && is_config_address => ioreq::read_lane(latch, lane, d.size),
            _ if d.dir => ones,
            _ => d.data,
        }
    }

    fn mmio(&mut self, d: &DecodedIoreq) -> u64 {
        let ones = ioreq::all_ones_response(d.size);
        let mut f = lock(&self.device);
        let off = d.addr.wrapping_sub(self.bar0);
        if off >= u64::from(pciconfig::BAR0_SIZE) || !f.config.decode_enabled().memory {
            return if d.dir { ones } else { d.data };
        }
        if d.dir {
            return f.mmio_read(off, d.size);
        }
        let before = f.common_cfg.device_status();
        for o in f.mmio_write(off, d.size, d.data) {
            self.injector.send(o);
        }
        let after = f.common_cfg.device_status();
        const DRIVER_OK: u8 = pciconfig::VIRTIO_STATUS_DRIVER_OK;
        if (pciconfig::BAR0_NOTIFY_CFG_OFFSET..pciconfig::BAR0_DEVICE_CFG_OFFSET).contains(&off) {
            let _ = self.work.send(Work::Kick);
        } else if before & DRIVER_OK == 0 && after & DRIVER_OK != 0 {
            let _ = self.work.send(Work::Start(f.common_cfg.layouts()));
        } else if before != 0 && after == 0 {
            // The driver may reuse its memory as soon as it sees status 0, so
            // the device thread has to let go first. Unlocked: that thread
            // takes this lock to raise interrupts.
            drop(f);
            let (tx, rx) = std::sync::mpsc::channel();
            let _ = self.work.send(Work::Reset(tx));
            let _ = rx.recv_timeout(Duration::from_secs(2));
        }
        d.data
    }
}

/// The device thread's side.
pub(crate) struct Device {
    // Dropped in this order: mappings go before the handle they came from.
    pub queues: Vec<Option<Queue>>,
    pub mem: ForeignMem,
    pub work: Receiver<Work>,
    injector: Injector,
    function: Arc<Mutex<PciFunction>>,
    name: &'static str,
}

impl Device {
    /// The driver is up: use the queues it set up.
    pub fn start(&mut self, layouts: Vec<Option<QueueLayout>>, log: &impl Fn(&str)) {
        self.queues = layouts.into_iter().enumerate().map(|(q, l)| {
            Queue::new(&self.mem, l?).map_err(|e| log(&format!("{}: queue {q}: {e}", self.name))).ok()
        }).collect();
        log(&format!("{}: the guest's driver is up ({} queues)", self.name, self.queues.iter().flatten().count()));
    }

    fn raise(&self, vector: impl Fn(&PciFunction) -> Option<usize>) {
        let o = {
            let mut f = lock(&self.function);
            match vector(&f).filter(|v| *v < pciconfig::MSIX_VECTOR_COUNT) {
                Some(v) if f.msix.enabled => f.msix.raise(v),
                _ => return,
            }
        };
        self.injector.send(o);
    }

    pub fn interrupt(&self, q: usize) {
        self.raise(|f| f.common_cfg.queue_vector(q));
    }

    /// See [`PciFunction::config_event`].
    pub fn config_event(&self, bits: u8) {
        lock(&self.function).config_event(bits);
        self.raise(|f| f.common_cfg.config_vector());
    }

    /// The guest broke queue `q`. Stop serving it and ask for a reset.
    pub fn give_up(&mut self, q: usize, e: &std::io::Error, log: &impl Fn(&str)) {
        log(&format!("{}: queue {q} stopped: {e}", self.name));
        self.queues[q] = None;
        lock(&self.function).common_cfg.set_needs_reset();
    }
}

/// Attached to a guest that has not started yet.
pub(crate) struct Attached {
    server: Server,
    slot: u8,
    pub bar0: u32,
    name: &'static str,
}

/// Register the device. See [`Server::attach`] for when to call this.
/// `at` is where its registers go: this far into the first 32 MiB of device
/// memory, which no real PCI function gets (see [`crate::passthrough::place`]).
pub(crate) fn attach(domid: u32, slot: u8, at: u32, name: &'static str, log: &mut dyn FnMut(&str)) -> Result<Attached, String> {
    let bar0 = sys::HVM_BELOW_4G_MMIO_START + at;
    let mmio = [(u64::from(bar0), u64::from(pciconfig::BAR0_SIZE))];
    let server = Server::attach(domid, slot, &mmio, name, log)?;
    log(&format!("{name}: attached to domain {domid} at PCI 00:0{slot}.0"));
    Ok(Attached { server, slot, bar0, name })
}

impl Attached {
    /// Serve until `quit` or the guest is gone. Its vCPUs depend on this
    /// running. `device` is the device thread; it ends when `work` does.
    pub fn run(
        self,
        function: PciFunction,
        device: impl FnOnce(Device) -> Result<(), String> + Send + 'static,
        quit: impl Fn() -> bool,
        log: impl Fn(&str),
    ) -> Result<(), String> {
        let domid = self.server.domid;
        let function = Arc::new(Mutex::new(function));
        let (tx, work) = std::sync::mpsc::channel();
        let mut regs = Registers {
            bridge: pciconfig::host_bridge_function(),
            slot: self.slot,
            device: function.clone(),
            bar0: u64::from(self.bar0),
            injector: Injector::open(domid)?,
            work: tx,
        };
        let side = Device {
            queues: Vec::new(), mem: ForeignMem::open(domid)?, work,
            injector: Injector::open(domid)?, function, name: self.name,
        };
        let thread = std::thread::spawn(move || device(side));
        let result = self.server.serve(|| quit() || thread.is_finished(), &log,
            |d, is_ca, lane, latch| regs.respond(d, is_ca, lane, latch));
        drop(regs); // ends the device thread
        match thread.join() {
            Ok(r) => result.and(r),
            Err(_) => Err(format!("the {} device thread panicked", self.name)),
        }
    }
}
