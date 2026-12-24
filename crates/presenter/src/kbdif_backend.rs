//! The kbdif (vkbd) backend — dom0's physical keyboard, pointer and
//! touchscreen, forwarded into the guest.
//!
//! Pixels without input is a picture, not a desktop: the operator cannot
//! even type a password. This is the other half of the presentation
//! authority. dom0 owns all hardware (the hardware-ownership doctrine), so
//! the guest gets input the same way it gets pixels — over a PV ring.
//!
//! The protocol is refreshingly small next to displif: ONE granted page,
//! ONE event channel, and a back→front ring of 40-octet events. Better
//! still, kbdif keycodes ARE Linux input-event keycodes, so evdev codes
//! pass through untranslated — no keymap, no layout guessing, and the
//! operator's own layout (whatever it is) is preserved end to end.
//!
//! Covers all three input classes the hardware can offer:
//!   * keyboard      → XENKBD_TYPE_KEY (keycode passthrough)
//!   * pointer       → XENKBD_TYPE_MOTION (relative) + KEY for BTN_*,
//!                     with the wheel riding rel_z
//!   * touchscreen   → XENKBD_TYPE_MTOUCH (slot/contact tracking)
//!
//! GRABBING: while forwarding, the devices are EVIOCGRAB'd so dom0's own
//! console does not also act on the keystrokes — the guest must not have
//! to share the operator's typing with a login prompt behind it. The
//! escape chord (Ctrl+]) is intercepted BEFORE forwarding and never
//! reaches the guest, so the way out survives the grab; the grab itself
//! dies with the process, so a crash cannot wedge the keyboard.

use std::os::raw::{c_int, c_uint, c_void};

use crate::metal::RealXenStore;
use crate::protocol::XenbusState;
use crate::{XenStore, XenStoreError};

// ------------------------------------------------------------- kbdif wire

const XENKBD_TYPE_MOTION: u8 = 1;
const XENKBD_TYPE_KEY: u8 = 3;
const XENKBD_TYPE_MTOUCH: u8 = 5;

const XENKBD_MT_EV_DOWN: u8 = 0;
const XENKBD_MT_EV_UP: u8 = 1;
const XENKBD_MT_EV_MOTION: u8 = 2;
const XENKBD_MT_EV_SYN: u8 = 3;

/// Event slot size and the back→front ring's geometry (kbdif.h).
const EVT: usize = 40;
const IN_RING_OFFS: usize = 1024;
const IN_RING_LEN: u32 = 2048 / 40; // 51

const PROT_READ: c_int = 1;
const PROT_WRITE: c_int = 2;

// evdev
const EV_SYN: u16 = 0x00;
const EV_SW: u16 = 0x05;
const SW_LID: u16 = 0;
const KEY_POWER: u16 = 116;
const KEY_BRIGHTNESSDOWN: u16 = 224;
const KEY_BRIGHTNESSUP: u16 = 225;
const EV_KEY: u16 = 0x01;
const EV_REL: u16 = 0x02;
const EV_ABS: u16 = 0x03;
const REL_X: u16 = 0x00;
const REL_Y: u16 = 0x01;
const REL_WHEEL: u16 = 0x08;
const ABS_MT_SLOT: u16 = 0x2f;
const ABS_MT_POSITION_X: u16 = 0x35;
const ABS_MT_POSITION_Y: u16 = 0x36;
const ABS_MT_TRACKING_ID: u16 = 0x39;
// linux/input.h: the kernel's own discriminator between a touchscreen
// (INPUT_PROP_DIRECT — you touch what you're pointing at) and an indirect
// pointing device like a touchpad (INPUT_PROP_POINTER, or no prop at all).
// Bit position, same convention as EV_*/ABS_MT_* above (used with `1 <<`).
const INPUT_PROP_DIRECT: u16 = 0x01;
// linux/input-event-codes.h: BTN_TOOL_PEN..BTN_TOOL_QUADTAP, a contiguous
// block of tool/stylus/multi-finger STATE codes (not buttons) that still
// arrive as EV_KEY. xen_kbdfront has no mapping for any of them — see the
// filter at the EV_KEY dispatch site below.
const BTN_TOOL_RANGE: std::ops::RangeInclusive<u16> = 0x140..=0x14f;
// The break-glass chord (ruling 58b0d7e3): Super+Shift+Esc, chosen because
// nothing inside a guest uses it — unlike Ctrl+], which telnet/screen do.
const KEY_ESC: u16 = 1;
const KEY_LEFTSHIFT: u16 = 42;
const KEY_RIGHTSHIFT: u16 = 54;
const KEY_LEFTCTRL: u16 = 29;
const KEY_RIGHTCTRL: u16 = 97;
const KEY_LEFTALT: u16 = 56;
const KEY_LEFTMETA: u16 = 125;
const KEY_RIGHTMETA: u16 = 126;
const EVIOCGRAB: c_ulong = 0x4004_4590;

// Lock-key codes (input-event-codes.h) and the LED-class event they should
// drive back onto the physical keyboard (operator report 2026-07-21: while
// EVIOCGRAB'd, the kernel's own LED handling is suppressed and the guest
// only toggles a virtual vkbd LED the operator can't see — so dom0 must
// mirror the lock state onto the real hardware LED itself while forwarding).
const KEY_CAPSLOCK: u16 = 58;
const KEY_NUMLOCK: u16 = 69;
const KEY_SCROLLLOCK: u16 = 70;
const EV_LED: u16 = 0x11;
const LED_NUML: u16 = 0x00;
const LED_CAPSL: u16 = 0x01;
const LED_SCROLLL: u16 = 0x02;

use std::os::raw::c_ulong;

#[repr(C)]
struct GnttabHandle {
    _o: [u8; 0],
}
#[repr(C)]
struct EvtchnHandle {
    _o: [u8; 0],
}

#[link(name = "xengnttab")]
unsafe extern "C" {
    fn xengnttab_open(logger: *mut c_void, flags: c_uint) -> *mut GnttabHandle;
    fn xengnttab_map_grant_ref(
        h: *mut GnttabHandle, domid: c_uint, gref: c_uint, prot: c_int,
    ) -> *mut c_void;
    fn xengnttab_unmap(h: *mut GnttabHandle, start: *mut c_void, count: c_uint) -> c_int;
}

#[link(name = "xenevtchn")]
unsafe extern "C" {
    fn xenevtchn_open(logger: *mut c_void, flags: c_uint) -> *mut EvtchnHandle;
    fn xenevtchn_bind_interdomain(
        h: *mut EvtchnHandle, domid: c_uint, remote_port: c_uint,
    ) -> c_int;
    fn xenevtchn_notify(h: *mut EvtchnHandle, port: c_uint) -> c_int;
}

/// The back→front event ring on the shared vkbd page.
struct InRing {
    page: *mut u8,
    in_prod: u32,
}

impl InRing {
    /// Resync to the page's own producer index — same lesson as the displif
    /// ring: a restarting backend that assumes 0 replays the ring.
    fn new(page: *mut u8) -> Self {
        let in_prod = unsafe { std::ptr::read_volatile(page.add(4) as *const u32) };
        InRing { page, in_prod }
    }

    fn post(&mut self, evt: &[u8; EVT]) {
        let slot = (self.in_prod % IN_RING_LEN) as usize;
        let off = IN_RING_OFFS + slot * EVT;
        // Safety: bounded slot inside the mapped 4K page.
        unsafe {
            std::ptr::copy_nonoverlapping(evt.as_ptr(), self.page.add(off), EVT);
        }
        self.in_prod = self.in_prod.wrapping_add(1);
        std::sync::atomic::fence(std::sync::atomic::Ordering::Release);
        // Publish in_prod (octet 4).
        unsafe { std::ptr::write_volatile(self.page.add(4) as *mut u32, self.in_prod) };
    }
}

/// The 24-byte `struct input_event` (the same layout the read loop below
/// parses: 16 bytes of timestamp, then type/code u16, then value i32) for
/// an EV_LED report — the wire format for setting a keyboard's own LED via
/// `write()` on its evdev node. Timestamp is zeroed; the kernel doesn't
/// need caller-supplied timing to actuate a LED. Pure and unit-testable —
/// the part of this fix that doesn't need a real evdev fd or a keyboard.
fn led_event(led_code: u16, on: bool) -> [u8; 24] {
    let mut e = [0u8; 24];
    e[16..18].copy_from_slice(&EV_LED.to_ne_bytes());
    e[18..20].copy_from_slice(&led_code.to_ne_bytes());
    e[20..24].copy_from_slice(&(on as i32).to_ne_bytes());
    e
}

pub fn key_event(keycode: u16, pressed: bool) -> [u8; EVT] {
    let mut e = [0u8; EVT];
    e[0] = XENKBD_TYPE_KEY;
    e[1] = pressed as u8;
    e[4..8].copy_from_slice(&(keycode as u32).to_le_bytes());
    e
}

pub fn motion_event(rel_x: i32, rel_y: i32, rel_z: i32) -> [u8; EVT] {
    let mut e = [0u8; EVT];
    e[0] = XENKBD_TYPE_MOTION;
    e[4..8].copy_from_slice(&rel_x.to_le_bytes());
    e[8..12].copy_from_slice(&rel_y.to_le_bytes());
    e[12..16].copy_from_slice(&rel_z.to_le_bytes());
    e
}

pub fn mtouch_event(ev_type: u8, contact_id: u8, abs_x: i32, abs_y: i32) -> [u8; EVT] {
    let mut e = [0u8; EVT];
    e[0] = XENKBD_TYPE_MTOUCH;
    e[1] = ev_type;
    e[2] = contact_id;
    // union begins at octet 8 (after type/event_type/contact_id/reserved[5])
    e[8..12].copy_from_slice(&abs_x.to_le_bytes());
    e[12..16].copy_from_slice(&abs_y.to_le_bytes());
    e
}

// ------------------------------------------------------------- discovery

/// An input device dom0 can forward, classified by what it reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputDev {
    pub path: String,
    pub name: String,
    pub keyboard: bool,
    pub pointer: bool,
    pub touch: bool,
    /// Not a keyboard, but it has the power button, the brightness keys or
    /// the lid: we listen to those, and leave the device to others too.
    pub buttons: bool,
}

/// Plain-language reason a device matched none of keyboard/pointer/touch,
/// for someone who does not know the bitmask conventions (Ra XXXI,
/// 2026-07-22: the classifier fix above added a new SILENT fall-through —
/// a touchscreen whose driver never sets INPUT_PROP_DIRECT is now dropped
/// entirely rather than caught by the old MT-axis-only test — and a device
/// that silently fails to forward is exactly the shape this codebase keeps
/// paying for: four swallowed-error bugs in the seal path, three unbounded
/// log writers, an EPERM reported as "check dmesg", all the same disease).
///
/// Only called from the `else` of `if keyboard || has_rel || touch` in
/// `parse_input_devices` below, so `has_rel` is ALREADY known false at
/// every real call site (Ra XXXI, 2026-07-22: a `has_key && has_rel` arm
/// here was dead code for exactly that reason — unreachable in a function
/// whose entire point is that nothing should fail silently, which is its
/// own kind of contradiction. No `has_rel` parameter; nothing to prove
/// false twice).
fn skip_reason(has_key: bool, has_abs: bool, has_mt_axes: bool, is_direct: bool) -> &'static str {
    if has_abs && has_mt_axes && !is_direct {
        "reports absolute multi-touch axes but not the kernel's \
         \"this is a touchscreen\" marker — looks like a touchpad/trackpad, \
         not a touchscreen"
    } else if has_key {
        "reports a small set of keys without the keyboard's repeat \
         capability (e.g. a lid or power button)"
    } else {
        "no keyboard, pointer, or touchscreen capability recognized"
    }
}

/// Classify `/proc/bus/input/devices` blocks into forwardable devices.
///
/// Pure over the file's text so the parsing is testable: the EV bitmask
/// says what a device can emit — 0x120013-style masks (SYN|KEY|MSC|LED|REP)
/// are keyboards, EV_REL (bit 2) means a pointer. EV_ABS (bit 3) with
/// multitouch axes is necessary but NOT sufficient for a touchscreen — a
/// touchpad reports ABS_MT_POSITION_X too, since it is an absolute device
/// within its own pad even though it is an INDIRECT pointer (metal
/// 2026-07-22: a Dell touchpad got classified as a touchscreen this way,
/// forwarding its tool-state codes — BTN_TOOL_FINGER, BTN_TOOL_DOUBLETAP —
/// down the KEY channel, where xen_kbdfront has no mapping for them:
/// "unhandled keycode 0x145"). The kernel's own discriminator is
/// INPUT_PROP_DIRECT (`B: PROP=`, always present, same convention as
/// `B: EV=`) — set for a genuine touchscreen, absent (or POINTER) for a
/// touchpad/trackpad. Both axes AND the DIRECT prop are required.
///
/// `log` is called once per SKIPPED device (a real /dev/input/eventN node
/// that matched none of keyboard/pointer/touch) — this runs once per
/// device at classification time, not per event, so there is no
/// rate-limiting question here (do not reach for e2e9316's trace-gating
/// pattern). A device that silently fails to forward should never again
/// need a fresh debugging session to explain — it should already be one
/// line in a log dom0 writes anyway.
pub fn parse_input_devices(text: &str, log: impl Fn(&str)) -> Vec<InputDev> {
    let mut out = Vec::new();
    for block in text.split("\n\n") {
        let mut name = String::new();
        let mut handler = None;
        let mut ev: u64 = 0;
        let mut abs: u64 = 0;
        let mut prop: u64 = 0;
        let mut lid = false;
        let mut keys: Vec<u64> = Vec::new();
        for line in block.lines() {
            if let Some(n) = line.strip_prefix("N: Name=") {
                name = n.trim().trim_matches('"').to_string();
            } else if let Some(h) = line.strip_prefix("H: Handlers=") {
                for tok in h.split_whitespace() {
                    if let Some(n) = tok.strip_prefix("event") {
                        handler = Some(format!("/dev/input/event{n}"));
                    }
                }
            } else if let Some(b) = line.strip_prefix("B: EV=") {
                ev = u64::from_str_radix(b.trim(), 16).unwrap_or(0);
            } else if let Some(b) = line.strip_prefix("B: PROP=") {
                prop = u64::from_str_radix(b.trim(), 16).unwrap_or(0);
            } else if let Some(b) = line.strip_prefix("B: KEY=") {
                // Highest word first.
                keys = b.split_whitespace().rev().map(|w| u64::from_str_radix(w, 16).unwrap_or(0)).collect();
            } else if let Some(b) = line.strip_prefix("B: SW=") {
                lid = u64::from_str_radix(b.trim(), 16).unwrap_or(0) & 1 << SW_LID != 0;
            } else if let Some(b) = line.strip_prefix("B: ABS=") {
                // The last word is the low 64 bits of the ABS bitmask.
                abs = b.split_whitespace().last()
                    .and_then(|w| u64::from_str_radix(w, 16).ok())
                    .unwrap_or(0);
            }
        }
        let Some(path) = handler else { continue };
        let has_key = ev & (1 << EV_KEY) != 0;
        let has_rel = ev & (1 << EV_REL) != 0;
        let has_abs = ev & (1 << EV_ABS) != 0;
        let has_mt_axes = has_abs && abs & (1 << ABS_MT_POSITION_X) != 0;
        let is_direct = prop & (1 << INPUT_PROP_DIRECT) != 0;
        let touch = has_mt_axes && is_direct;
        // Buttons+relative motion = pointer. Lid/power buttons have EV_KEY
        // but a tiny mask, so require the full keyboard signature for
        // `keyboard` (REP bit 0x14 set) to avoid grabbing a power button.
        let keyboard = has_key && ev & (1 << 0x14) != 0 && !has_rel;
        let has = |k: u16| keys.get(usize::from(k / 64)).is_some_and(|w| w & 1 << (k % 64) != 0);
        let other = keyboard || has_rel || touch;
        let buttons = !other && (lid || [KEY_POWER, KEY_BRIGHTNESSUP, KEY_BRIGHTNESSDOWN].into_iter().any(has));
        if other || buttons {
            out.push(InputDev {
                path, name, keyboard, pointer: has_rel, touch, buttons,
            });
        } else {
            let reason = skip_reason(has_key, has_abs, has_mt_axes, is_direct);
            log(&format!(
                "vkbd: not forwarding \"{name}\" ({path}) — {reason} \
                 (EV={ev:#x} ABS={abs:#x} PROP={prop:#x})"
            ));
        }
    }
    out
}

// ------------------------------------------------------------- handshake

/// One poll tick of the handshake (the serve loop sleeps this long between
/// `advance` calls). All the bounds below are counted in ticks so the state
/// machine stays pure — no clocks, unit-testable with the fake store.
pub const TICK_MS: u64 = 200;
/// How long we wait for the frontend to reach Closed after we write Closing
/// before we write Closed anyway. An orphaned frontend never answers.
const FORCE_CLOSE_TICKS: u32 = 10;
/// A live frontend answers our InitWait by going Connected at once. One that
/// sits at Initialised or Closed this long has no driver behind it.
const STUCK_TICKS: u32 = 15;
/// The frontend state node must be absent this many ticks in a row before we
/// call the domain gone for good.
const GONE_TICKS: u32 = 50;
/// Backoff after a map/bind failure: BASE << (failures-1), capped.
const BACKOFF_BASE_TICKS: u32 = 5;
const BACKOFF_MAX_TICKS: u32 = 50;

/// What `KbdHandshake::advance` asks the caller to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KbdStep {
    /// Nothing for the caller to do; poll again after a tick.
    Waiting,
    /// We wrote a backend state this tick (informational).
    Progressed(XenbusState),
    /// Fresh, trusted ring refs: try to map + bind, then call
    /// [`KbdHandshake::connected`] or [`KbdHandshake::connect_failed`].
    Connect { gref: u32, port: u32 },
    /// The frontend left the connection (Closing/Closed/reinit): release
    /// everything held. The backend states have already been mirrored.
    Teardown,
    /// The frontend dir is gone for good (domain destroyed).
    FrontendGone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Force {
    /// We wrote Closing and are waiting (n ticks so far) for frontend Closed.
    Closing(u32),
    /// We wrote Closed; the next tick publishes InitWait (one tick of dwell so
    /// the frontend's watch actually observes Closed).
    ClosedHold,
}

/// The backend half of the kbdif XenBus handshake, as a pure state machine
/// over [`XenStore`]. It MIRRORS the frontend's reset (Closing→Closing,
/// Closed→Closed, Initialising→InitWait) and believes ring refs only once
/// the frontend has ANSWERED our InitWait by going Connected, which only a
/// live driver does (xen-kbdfront, `xenkbd_backend_changed`).
///
/// Why (metal 2026-12-05): Linux `xenbus_dev_changed` reads the frontend's
/// state, then compares it with `dev->state`. If the probing driver switches
/// to Initialised in between, the kernel logs "state reset occurred,
/// reconnecting" and unregisters the device it just probed. The node stays
/// at Initialised, so `xenbus_probe_node` ignores it, and its gref/evtchn
/// (1415/106) are freed and reused by vdispl. Nothing in the guest will ever
/// recover it. The cure is what a toolstack does for a new device: put the
/// frontend's state node back to Initialising, and the guest probes afresh.
pub struct KbdHandshake {
    fe_dir: String,
    be_dir: String,
    /// Last backend state we wrote (None until the first write).
    be: Option<XenbusState>,
    /// Last frontend state we acted on (edge detection).
    last_fe: Option<XenbusState>,
    /// The frontend was seen short of Connected with our InitWait up (or we
    /// reset it), so a later Connected is an answer to us, not a leftover.
    fresh: bool,
    force: Option<Force>,
    connected: bool,
    gone_ticks: u32,
    stuck_ticks: u32,
    failures: u32,
    cooldown: u32,
}

impl KbdHandshake {
    pub fn new(fe_dir: &str, be_dir: &str) -> Self {
        KbdHandshake {
            fe_dir: fe_dir.to_string(),
            be_dir: be_dir.to_string(),
            be: None,
            last_fe: None,
            fresh: false,
            force: None,
            connected: false,
            gone_ticks: 0,
            stuck_ticks: 0,
            failures: 0,
            cooldown: 0,
        }
    }

    fn frontend_state(&self, xs: &impl XenStore) -> Option<XenbusState> {
        xs.read(&format!("{}/state", self.fe_dir))
            .map(|s| XenbusState::from_wire(&s).unwrap_or(XenbusState::Unknown))
    }

    fn read_refs(&self, xs: &impl XenStore) -> Option<(u32, u32)> {
        let rd = |k: &str| xs.read(&format!("{}/{k}", self.fe_dir)).and_then(|s| s.trim().parse::<u32>().ok());
        let g = rd("page-gref").or_else(|| rd("page-ref"))?;
        let p = rd("event-channel")?;
        Some((g, p))
    }

    fn set_be(
        &mut self,
        xs: &mut impl XenStore,
        st: XenbusState,
        fe: Option<XenbusState>,
        log: &impl Fn(&str),
    ) -> Result<(), XenStoreError> {
        if self.be == Some(st) {
            return Ok(());
        }
        xs.write(&format!("{}/state", self.be_dir), st.as_wire())?;
        self.be = Some(st);
        log(&format!(
            "vkbd: frontend {:?} -> backend {:?}",
            fe.unwrap_or(XenbusState::Unknown), st
        ));
        Ok(())
    }

    /// Begin the forced reconnect cycle: Closing now, Closed when the
    /// frontend gets there (bounded), then InitWait plus a frontend reset.
    fn begin_force(
        &mut self,
        xs: &mut impl XenStore,
        fe: Option<XenbusState>,
        log: &impl Fn(&str),
    ) -> Result<(), XenStoreError> {
        self.fresh = false;
        self.stuck_ticks = 0;
        self.force = Some(Force::Closing(0));
        // Make the Closing write unconditional even if we were already there.
        if self.be == Some(XenbusState::Closing) {
            self.be = None;
        }
        self.set_be(xs, XenbusState::Closing, fe, log)
    }

    /// The caller mapped the page and bound the event channel.
    pub fn connected(
        &mut self,
        xs: &mut impl XenStore,
        gref: u32,
        port: u32,
        log: &impl Fn(&str),
    ) -> Result<(), XenStoreError> {
        let fe = self.last_fe;
        self.set_be(xs, XenbusState::Connected, fe, log)?;
        self.connected = true;
        self.failures = 0;
        log(&format!("vkbd: connected gref={gref} evtchn={port}"));
        Ok(())
    }

    /// Mapping or binding failed: not fatal. Force the reconnect cycle and
    /// back off before believing refs again.
    pub fn connect_failed(
        &mut self,
        xs: &mut impl XenStore,
        log: &impl Fn(&str),
    ) -> Result<(), XenStoreError> {
        self.failures += 1;
        let shift = (self.failures - 1).min(8);
        self.cooldown = (BACKOFF_BASE_TICKS << shift).min(BACKOFF_MAX_TICKS);
        self.connected = false;
        let fe = self.last_fe;
        self.begin_force(xs, fe, log)
    }

    /// One poll step. Cheap; call every [`TICK_MS`].
    pub fn advance(
        &mut self,
        xs: &mut impl XenStore,
        log: &impl Fn(&str),
    ) -> Result<KbdStep, XenStoreError> {
        use XenbusState as S;
        self.cooldown = self.cooldown.saturating_sub(1);
        let fe_raw = self.frontend_state(xs);
        match fe_raw {
            None => {
                self.gone_ticks += 1;
                if self.gone_ticks >= GONE_TICKS {
                    return Ok(KbdStep::FrontendGone);
                }
            }
            Some(_) => self.gone_ticks = 0,
        }
        let fe = fe_raw.unwrap_or(S::Unknown);
        let edge = self.last_fe != Some(fe);
        let first = self.last_fe.is_none();
        self.last_fe = Some(fe);

        // ---- Connected: only a frontend leaving the connection matters.
        if self.connected {
            match fe {
                S::Closing | S::Closed | S::Initialising => {
                    self.connected = false;
                    self.fresh = false;
                    self.stuck_ticks = 0;
                    self.force = None;
                    self.mirror(xs, fe, log)?;
                    return Ok(KbdStep::Teardown);
                }
                _ => return Ok(KbdStep::Waiting),
            }
        }

        // ---- Forced reconnect in progress.
        if let Some(f) = self.force {
            match f {
                Force::Closing(n) => {
                    if fe == S::Closed || n + 1 >= FORCE_CLOSE_TICKS {
                        self.set_be(xs, S::Closed, Some(fe), log)?;
                        self.force = Some(Force::ClosedHold);
                        return Ok(KbdStep::Progressed(S::Closed));
                    }
                    self.force = Some(Force::Closing(n + 1));
                }
                Force::ClosedHold => {
                    self.force = None;
                    // InitWait FIRST: a re-probed driver that still saw our
                    // Closed would close itself again.
                    self.set_be(xs, S::InitWait, Some(fe), log)?;
                    // Never recreate the node of a domain that is gone.
                    if fe_raw.is_some() && fe != S::Initialising {
                        xs.write(&format!("{}/state", self.fe_dir), S::Initialising.as_wire())?;
                        log("vkbd: frontend reset to Initialising — the guest re-probes it");
                    }
                    self.last_fe = Some(S::Initialising);
                    self.fresh = true;
                    return Ok(KbdStep::Progressed(S::InitWait));
                }
            }
            return Ok(KbdStep::Waiting);
        }

        // ---- First look: Connected already means connected to an earlier
        // backend. (Initialised is fine: a live driver may be waiting for us.)
        if first && fe == S::Connected {
            log("vkbd: frontend still Connected to an earlier backend — forcing reconnect");
            self.begin_force(xs, Some(fe), log)?;
            return Ok(KbdStep::Progressed(S::Closing));
        }

        // ---- Mirror frontend edges.
        if edge || first {
            if let Some(st) = self.mirror(xs, fe, log)? {
                return Ok(KbdStep::Progressed(st));
            }
        }

        if fe == S::Connected && self.fresh {
            self.stuck_ticks = 0;
            if self.cooldown == 0
                && let Some((gref, port)) = self.read_refs(xs)
            {
                return Ok(KbdStep::Connect { gref, port });
            }
        } else if matches!(fe, S::Initialised | S::Connected | S::Closed) {
            // ---- Nobody is answering: an orphan, or a driver parked at
            // Closed (kbdfront never leaves Closed by itself).
            self.stuck_ticks += 1;
            if self.stuck_ticks >= STUCK_TICKS {
                log(&format!("vkbd: frontend stuck at {fe:?} with no driver answering — forcing reconnect"));
                self.begin_force(xs, Some(fe), log)?;
                return Ok(KbdStep::Progressed(S::Closing));
            }
        } else {
            self.stuck_ticks = 0;
        }
        Ok(KbdStep::Waiting)
    }

    /// Mirror one frontend state onto the backend. Returns the state we
    /// wrote, if any.
    fn mirror(
        &mut self,
        xs: &mut impl XenStore,
        fe: XenbusState,
        log: &impl Fn(&str),
    ) -> Result<Option<XenbusState>, XenStoreError> {
        use XenbusState as S;
        let before = self.be;
        let target = match fe {
            S::Closing => Some(S::Closing),
            S::Closed => Some(S::Closed),
            S::Initialising | S::Initialised => {
                self.fresh = true;
                Some(S::InitWait)
            }
            S::Unknown => {
                // Absent/zero: after a close we go back to waiting; at the
                // very start we publish InitWait too.
                if matches!(self.be, None | Some(S::Closing) | Some(S::Closed)) {
                    Some(S::InitWait)
                } else {
                    None
                }
            }
            // 2/4/7/8: the frontend is ahead of us; make sure we have
            // published InitWait at least once this session.
            _ => {
                if self.be.is_none() { Some(S::InitWait) } else { None }
            }
        };
        if let Some(t) = target {
            self.set_be(xs, t, Some(fe), log)?;
        }
        Ok(if self.be != before { self.be } else { None })
    }
}

// ------------------------------------------------------------- serve

#[link(name = "xengnttab")]
unsafe extern "C" {
    fn xengnttab_close(h: *mut GnttabHandle) -> c_int;
}

#[link(name = "xenevtchn")]
unsafe extern "C" {
    fn xenevtchn_unbind(h: *mut EvtchnHandle, port: c_uint) -> c_int;
    fn xenevtchn_close(h: *mut EvtchnHandle) -> c_int;
}

/// One live connection's grant-map + event-channel handles. Dropping it
/// releases every one of them, on every path (reset, quit, error).
struct Session {
    gt: *mut GnttabHandle,
    ev: *mut EvtchnHandle,
    page: *mut c_void,
    local_port: c_int,
}

impl Session {
    /// Map the shared page and bind the event channel. Failure is reported
    /// (not fatal) and leaves nothing open.
    fn open(domid: u32, gref: u32, port: u32) -> Result<Session, String> {
        // Safety: plain libxen* open/map/bind; every failure path closes
        // what was opened before it.
        unsafe {
            let gt = xengnttab_open(std::ptr::null_mut(), 0);
            let ev = xenevtchn_open(std::ptr::null_mut(), 0);
            if gt.is_null() || ev.is_null() {
                if !gt.is_null() { xengnttab_close(gt); }
                if !ev.is_null() { xenevtchn_close(ev); }
                return Err("xengnttab_open/xenevtchn_open failed".into());
            }
            let page = xengnttab_map_grant_ref(gt, domid, gref, PROT_READ | PROT_WRITE);
            if page.is_null() {
                xengnttab_close(gt);
                xenevtchn_close(ev);
                return Err(format!("cannot map grant {gref}"));
            }
            let local_port = xenevtchn_bind_interdomain(ev, domid, port);
            if local_port < 0 {
                xengnttab_unmap(gt, page, 1);
                xengnttab_close(gt);
                xenevtchn_close(ev);
                return Err(format!("cannot bind event channel {port}"));
            }
            Ok(Session { gt, ev, page, local_port })
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // Safety: handles/page were obtained in `open` and are released once.
        unsafe {
            xenevtchn_unbind(self.ev, self.local_port as c_uint);
            xengnttab_unmap(self.gt, self.page, 1);
            xenevtchn_close(self.ev);
            xengnttab_close(self.gt);
        }
    }
}

/// Why `forward_session` returned.
enum SessionEnd {
    Quit,
    /// The frontend left the connection; handshake already mirrored it.
    Reset,
    Gone,
}

/// Drive the vkbd XenBus handshake, then forward dom0's input into the
/// guest until `quit`, across any number of frontend reconnects.
///
/// `want` is panel possession (ruling 58b0d7e3): input goes exactly where
/// the pixels go. While set, the devices are EVIOCGRAB'd and forwarded;
/// when it clears (Super+Shift+Esc, the break-glass chord) they are
/// ungrabbed and the console gets its keyboard back, but the connection
/// keeps serving so SIGUSR1 re-takes instantly.
pub fn serve_input(
    domid: u32,
    devid: u32,
    want: std::sync::Arc<std::sync::atomic::AtomicBool>,
    quit: std::sync::Arc<std::sync::atomic::AtomicBool>,
    tap: Tap,
    log: impl Fn(&str),
) -> Result<(), String> {
    use std::sync::atomic::Ordering;
    let mut xs = RealXenStore::open().map_err(|e| e.to_string())?;
    let fe_dir = format!("/local/domain/{domid}/device/vkbd/{devid}");

    if !crate::wait_for_device(&xs, domid, "vkbd", devid, || quit.load(Ordering::Relaxed), &log) {
        return Ok(());
    }
    // Take the backend path from the FRONTEND rather than composing it:
    // this Xen names the backend `vinput` while the frontend lives under
    // `vkbd`, and older toolstacks used `vkbd` for both. The frontend's
    // own `backend` node is the only non-guessing answer.
    let be_dir = xs
        .read(&format!("{fe_dir}/backend"))
        .ok_or_else(|| format!("{fe_dir}/backend is missing — cannot find the backend dir"))?
        .trim()
        .to_string();

    // Advertise what we can drive. Absolute pointer stays OFF: dom0
    // forwards a relative mouse, and claiming abs without sending POS
    // events would strand the cursor.
    let _ = xs.write(&format!("{be_dir}/feature-abs-pointer"), "0");
    let _ = xs.write(&format!("{be_dir}/feature-multi-touch"), "1");

    let mut hs = KbdHandshake::new(&fe_dir, &be_dir);
    let tick = std::time::Duration::from_millis(TICK_MS);
    let mut warned_err = false;
    let mut waited = 0u32;
    loop {
        if quit.load(Ordering::Relaxed) {
            return Ok(());
        }
        let step = match hs.advance(&mut xs, &log) {
            Ok(s) => s,
            Err(e) => {
                // A xenstore write failing mid-reset is not fatal.
                if !warned_err {
                    log(&format!("vkbd: {e} — retrying"));
                    warned_err = true;
                }
                std::thread::sleep(tick);
                continue;
            }
        };
        warned_err = false;
        match step {
            KbdStep::FrontendGone => {
                log("vkbd: frontend dir is gone — input service ends");
                return Ok(());
            }
            KbdStep::Connect { gref, port } => {
                let sess = match Session::open(domid, gref, port) {
                    Ok(s) => s,
                    Err(why) => {
                        log(&format!("vkbd: {why} (gref={gref} evtchn={port}) — reconnecting"));
                        if let Err(e) = hs.connect_failed(&mut xs, &log) {
                            log(&format!("vkbd: {e}"));
                        }
                        continue;
                    }
                };
                if let Err(e) = hs.connected(&mut xs, gref, port, &log) {
                    // Cannot publish Connected: drop the session and retry.
                    log(&format!("vkbd: {e} — reconnecting"));
                    let _ = hs.connect_failed(&mut xs, &log);
                    continue;
                }
                waited = 0;
                let end = forward_session(&sess, &mut hs, &mut xs, &want, &quit, tap, &log);
                drop(sess);
                log("vkbd: input forwarding stopped");
                match end {
                    SessionEnd::Quit => return Ok(()),
                    SessionEnd::Gone => {
                        log("vkbd: frontend dir is gone — input service ends");
                        return Ok(());
                    }
                    SessionEnd::Reset => log("vkbd: frontend reset — waiting for a fresh connection"),
                }
            }
            KbdStep::Waiting | KbdStep::Progressed(_) | KbdStep::Teardown => {
                std::thread::sleep(tick);
                waited += 1;
                if waited == 25 {
                    log("vkbd: frontend has not published its ring yet — still waiting");
                }
            }
        }
    }
}

/// Keys pressed with Ctrl and Alt held are offered here first. True: it was
/// for dom0, and the guest does not get it.
pub type Tap<'a> = &'a dyn Fn(u16) -> bool;

/// Open the forwardable devices in `text` that are not open yet.
fn open_new(text: &str, have: &[(InputDev, std::fs::File)], log: &impl Fn(&str)) -> Vec<(InputDev, std::fs::File)> {
    use std::os::unix::io::AsRawFd;
    let quiet = |l: &str| if have.is_empty() { log(l) };
    let mut new = Vec::new();
    for d in parse_input_devices(text, quiet) {
        if have.iter().any(|(h, _)| h.path == d.path) { continue; }
        // evclone owns pointers/touch when enabled (see crate::evclone): kbdif
        // carries keyboards only, so the guest never gets double input.
        if crate::evclone::EVCLONE_ENABLED && !d.buttons && !crate::evclone::kbdif_should_forward(d.keyboard, true) {
            quiet(&format!("vkbd: leaving \"{}\" ({}) to evclone", d.name, d.path));
            continue;
        }
        match std::fs::File::open(&d.path) {
            Ok(f) => {
                // NON-BLOCKING IS LOAD-BEARING. The drain loop reads until a
                // short read; on a blocking fd that final read parks the
                // thread inside the loop forever, so it never reaches the
                // notify at the bottom — events land in the ring and the
                // guest is never told they are there. Metal 2026-07-19: the
                // desktop came up and swallowed every keystroke, with both
                // ends reporting state Connected.
                unsafe {
                    let fl = libc::fcntl(f.as_raw_fd(), libc::F_GETFL, 0);
                    libc::fcntl(f.as_raw_fd(), libc::F_SETFL, fl | libc::O_NONBLOCK);
                }
                log(&format!(
                    "vkbd: forwarding {} ({}{}{})", d.path, d.name,
                    if d.keyboard { ", keyboard" } else if d.buttons { ", buttons" } else { "" },
                    if d.touch { ", touch" } else if d.pointer { ", pointer" } else { "" },
                ));
                new.push((d, f));
            }
            Err(e) => log(&format!("vkbd: cannot open {}: {e}", d.path)),
        }
    }
    new
}

/// The connected half: forward devices into the ring until quit, a frontend
/// reset, or the domain vanishing. Releases nothing itself — `Session`'s
/// Drop does, and the device fds (hence their EVIOCGRABs) close on return.
fn forward_session(
    sess: &Session,
    hs: &mut KbdHandshake,
    xs: &mut RealXenStore,
    want: &std::sync::atomic::AtomicBool,
    quit: &std::sync::atomic::AtomicBool,
    tap: Tap,
    log: &impl Fn(&str),
) -> SessionEnd {
    use std::sync::atomic::Ordering;
    let (ev, local_port) = (sess.ev, sess.local_port);
    let mut ring = InRing::new(sess.page as *mut u8);
    let mut last_watch = std::time::Instant::now();
    let watch_every = std::time::Duration::from_millis(TICK_MS);

    // Opened by the first look below, like those plugged in later.
    use std::os::unix::io::AsRawFd;
    let mut files: Vec<(InputDev, std::fs::File)> = Vec::new();
    let mut known = String::new();
    let mut looked: Option<std::time::Instant> = None;
    let backlight = crate::backlight::Backlight::find();
    let mut grabbed = false;
    // While the devices are grabbed.
    let mut _held = None;
    let (mut meta, mut shift, mut ctrl, mut alt) = (false, false, false, false);
    // Pressed keys the tap took: their release is not the guest's either.
    let mut taken: Vec<u16> = Vec::new();
    let mut down: Vec<u16> = Vec::new();
    // Locally-tracked lock state, mirrored onto the physical keyboard's own
    // LED while grabbed (see the EV_KEY arm below). Best-effort visibility,
    // not a source of truth: it starts false regardless of the keyboard's
    // actual LED state at grab time, and while ungrabbed the kernel drives
    // the LED itself again (console is fully back in control) without this
    // code being told, so a toggle made while ungrabbed is invisible to it
    // until the NEXT toggle while grabbed flips it back in sync. Simple on
    // purpose — this is visibility, not correctness (operator report
    // 2026-07-21: the caps LED doesn't light and lock-state desyncs under
    // the grab).
    let (mut caps_lock, mut num_lock, mut scroll_lock) = (false, false, false);
    let (mut rel_x, mut rel_y, mut rel_z) = (0i32, 0i32, 0i32);
    let mut slot: u8 = 0;
    let (mut mt_x, mut mt_y) = (0i32, 0i32);
    let mut mt_dirty = false;
    let mut buf = [0u8; 24]; // struct input_event on 64-bit
    let mut sent: u64 = 0;

    while !quit.load(Ordering::Relaxed) {
        if last_watch.elapsed() >= watch_every {
            last_watch = std::time::Instant::now();
            match hs.advance(xs, log) {
                Ok(KbdStep::Teardown) => return SessionEnd::Reset,
                Ok(KbdStep::FrontendGone) => return SessionEnd::Gone,
                _ => {}
            }
        }
        if looked.is_none_or(|t| t.elapsed() >= std::time::Duration::from_secs(1)) {
            let first = looked.is_none();
            looked = Some(std::time::Instant::now());
            let text = std::fs::read_to_string("/proc/bus/input/devices").unwrap_or_default();
            if first || text != known {
                for (d, f) in open_new(&text, &files, log) {
                    if grabbed && !d.buttons { unsafe { libc::ioctl(f.as_raw_fd(), EVIOCGRAB, 1 as c_long) }; }
                    files.push((d, f));
                }
                known = text;
            }
            if first && files.iter().all(|(d, _)| d.buttons) {
                log("vkbd: dom0 has NO forwardable input devices — the guest will \
                     have no keyboard (load psmouse / i2c-hid in dom0)");
            }
        }
        // Possession transition: grab exactly while the panel is wanted.
        let pass = crate::front::pass(want);
        let want_now = pass.is_some();
        if want_now != grabbed {
            for (_, f) in files.iter().filter(|(d, _)| !d.buttons) {
                let arg: c_long = if want_now { 1 } else { 0 };
                unsafe { libc::ioctl(f.as_raw_fd(), EVIOCGRAB, arg) };
            }
            if want_now {
                log("vkbd: input grabbed — forwarding to the guest");
            } else {
                // The guest saw the chord's modifiers go down; release
                // them so it is not left holding stuck keys.
                let any = !down.is_empty();
                for code in down.drain(..) { ring.post(&key_event(code, false)); }
                taken.clear();
                if any {
                    unsafe { xenevtchn_notify(ev, local_port as c_uint) };
                }
                (rel_x, rel_y, rel_z) = (0, 0, 0);
                mt_dirty = false;
                log("vkbd: input released to the console (SIGUSR1 re-takes)");
            }
            grabbed = want_now;
            _held = pass;
        }
        let mut pfds: Vec<libc::pollfd> = files.iter()
            .map(|(_, f)| libc::pollfd { fd: f.as_raw_fd(), events: libc::POLLIN, revents: 0 })
            .collect();
        if pfds.is_empty() {
            std::thread::sleep(std::time::Duration::from_millis(200));
            continue;
        }
        let n = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, 200) };
        if n <= 0 {
            continue;
        }
        let mut posted = false;
        for i in 0..pfds.len() {
            if pfds[i].revents & libc::POLLIN == 0 {
                continue;
            }
            // Drain what's ready from this device.
            loop {
                let got = unsafe {
                    libc::read(pfds[i].fd, buf.as_mut_ptr() as *mut c_void, 24)
                };
                if got != 24 {
                    break;
                }
                let etype = u16::from_ne_bytes([buf[16], buf[17]]);
                let code = u16::from_ne_bytes([buf[18], buf[19]]);
                let value = i32::from_ne_bytes([buf[20], buf[21], buf[22], buf[23]]);
                match etype {
                    EV_KEY => {
                        // Track the break-glass chord and swallow it — the
                        // ONLY key dom0 ever takes from the guest (ruling
                        // 58b0d7e3; Ctrl+] retired: it is a real chord
                        // inside guest terminals and the grab was stealing
                        // it from the operator's own sessions).
                        match code {
                            KEY_LEFTMETA | KEY_RIGHTMETA => meta = value != 0,
                            KEY_LEFTSHIFT | KEY_RIGHTSHIFT => shift = value != 0,
                            KEY_LEFTCTRL | KEY_RIGHTCTRL => ctrl = value != 0,
                            KEY_LEFTALT => alt = value != 0,
                            _ => {}
                        }
                        if meta && shift && code == KEY_ESC && value == 1 {
                            log("vkbd: Super+Shift+Esc — panel and input \
                                 return to the console (SIGUSR1 re-takes)");
                            want.store(false, Ordering::Relaxed);
                            continue;
                        }
                        if grabbed && value == 1 && ctrl && alt && tap(code) { taken.push(code); }
                        if taken.contains(&code) {
                            if value == 0 { taken.retain(|c| *c != code); }
                            continue;
                        }
                        if let KEY_BRIGHTNESSUP | KEY_BRIGHTNESSDOWN = code {
                            if value != 0 && let Some(b) = &backlight { b.step(code == KEY_BRIGHTNESSUP); }
                            continue;
                        }
                        // The rest of such a device is for whoever owns it.
                        if files[i].0.buttons && code != KEY_POWER { continue; }
                        if value == 2 {
                            continue; // autorepeat: the frontend repeats
                        }
                        if BTN_TOOL_RANGE.contains(&code) {
                            // Tool/stylus/multi-finger STATE (BTN_TOOL_*,
                            // BTN_TOUCH, BTN_STYLUS*) — not a button,
                            // xen_kbdfront has no mapping for it (metal
                            // 2026-07-22: "unhandled keycode 0x145" etc).
                            // A genuine touchscreen's touch/release already
                            // travels via ABS_MT_TRACKING_ID → MTOUCH below;
                            // this channel is not that device's job either.
                            continue;
                        }
                        // Caps/Num/Scroll Lock LED sync: while grabbed, the
                        // kernel's own LED handling is suppressed for this
                        // device, and the guest only has a virtual vkbd LED
                        // the operator can never see — so dom0 must drive
                        // the physical LED itself to match what it just
                        // forwarded. Toggle on the press (value==1), same
                        // as the kernel's own lock semantics. Best-effort:
                        // a failed LED write must never break forwarding,
                        // so the write()'s result is discarded.
                        if grabbed && value == 1 {
                            let lock_led = match code {
                                KEY_CAPSLOCK => { caps_lock = !caps_lock; Some((LED_CAPSL, caps_lock)) }
                                KEY_NUMLOCK => { num_lock = !num_lock; Some((LED_NUML, num_lock)) }
                                KEY_SCROLLLOCK => {
                                    scroll_lock = !scroll_lock;
                                    Some((LED_SCROLLL, scroll_lock))
                                }
                                _ => None,
                            };
                            if let Some((led, on)) = lock_led {
                                let ev_bytes = led_event(led, on);
                                for (d, f) in &files {
                                    if d.keyboard {
                                        unsafe {
                                            libc::write(
                                                f.as_raw_fd(),
                                                ev_bytes.as_ptr() as *const c_void,
                                                24,
                                            );
                                        }
                                    }
                                }
                            }
                        }
                        if grabbed {
                            down.retain(|c| *c != code);
                            if value == 1 { down.push(code); }
                            ring.post(&key_event(code, value == 1));
                            posted = true;
                        }
                    }
                    EV_SW if code == SW_LID => {
                        if let Some(b) = &backlight { b.lid(value != 0); }
                    }
                    EV_REL => {
                        match code {
                            REL_X => rel_x += value,
                            REL_Y => rel_y += value,
                            REL_WHEEL => rel_z += value,
                            _ => {}
                        }
                    }
                    EV_ABS => match code {
                        ABS_MT_SLOT => slot = value as u8,
                        ABS_MT_POSITION_X => { mt_x = value; mt_dirty = true }
                        ABS_MT_POSITION_Y => { mt_y = value; mt_dirty = true }
                        ABS_MT_TRACKING_ID => {
                            if grabbed {
                                let e = if value < 0 {
                                    mtouch_event(XENKBD_MT_EV_UP, slot, 0, 0)
                                } else {
                                    mtouch_event(XENKBD_MT_EV_DOWN, slot, mt_x, mt_y)
                                };
                                ring.post(&e);
                                posted = true;
                            }
                        }
                        _ => {}
                    },
                    EV_SYN => {
                        if rel_x != 0 || rel_y != 0 || rel_z != 0 {
                            if grabbed {
                                ring.post(&motion_event(rel_x, rel_y, rel_z));
                                posted = true;
                            }
                            rel_x = 0; rel_y = 0; rel_z = 0;
                        }
                        if mt_dirty {
                            if grabbed {
                                ring.post(&mtouch_event(XENKBD_MT_EV_MOTION, slot, mt_x, mt_y));
                                ring.post(&mtouch_event(XENKBD_MT_EV_SYN, slot, 0, 0));
                                posted = true;
                            }
                            mt_dirty = false;
                        }
                    }
                    _ => {}
                }
            }
        }
        // Otherwise poll would return at once, for ever. What it held down is
        // let go: its release will never come.
        for i in (0..pfds.len()).rev() {
            if pfds[i].revents & (libc::POLLERR | libc::POLLHUP) == 0 { continue; }
            let (d, _) = files.remove(i);
            log(&format!("vkbd: {} ({}) was unplugged", d.path, d.name));
            known.clear();
            if d.keyboard && grabbed {
                for code in down.drain(..) { ring.post(&key_event(code, false)); }
                (meta, shift, ctrl, alt) = (false, false, false, false);
                posted = true;
            }
        }
        if posted {
            unsafe { xenevtchn_notify(ev, local_port as c_uint) };
            sent += 1;
            // Proof the path is live, without spamming: the first few
            // batches, then a heartbeat. "Wired" is not "working".
            if sent <= 3 || sent.is_multiple_of(200) {
                log(&format!("vkbd: forwarded input batch #{sent} to the guest"));
            }
        }
    }
    SessionEnd::Quit
}

use std::os::raw::c_long;

#[cfg(test)]
mod tests {
    use super::*;

    const FE: &str = "/local/domain/1/device/vkbd/0";
    const BE: &str = "/local/domain/0/backend/vinput/1/0";

    /// What the guest kernel does between our ticks.
    #[derive(Clone, Copy, PartialEq)]
    enum Guest {
        /// A live xen-kbdfront; a reset re-probes it with new refs.
        Live(u32),
        /// Device unregistered by the xenbus race; only a reset to
        /// Initialising brings it back.
        Orphan,
        /// No kernel at all.
        Dead,
    }

    struct Rig {
        xs: crate::FakeXenStore,
        hs: KbdHandshake,
        guest: Guest,
        /// The driver's own idea of its state.
        dev: &'static str,
        next_gref: u32,
        log: std::cell::RefCell<Vec<String>>,
    }

    impl Rig {
        fn new(guest: Guest, fe: &'static str, be: &str, refs: Option<u32>) -> Self {
            let mut xs = crate::FakeXenStore::default();
            xs.write(&format!("{FE}/state"), fe).unwrap();
            xs.write(&format!("{BE}/state"), be).unwrap();
            if let Some(g) = refs {
                xs.write(&format!("{FE}/page-gref"), &g.to_string()).unwrap();
                xs.write(&format!("{FE}/event-channel"), "106").unwrap();
            }
            Rig { xs, hs: KbdHandshake::new(FE, BE), guest, dev: fe, next_gref: 2000,
                  log: Default::default() }
        }
        fn fe(&self) -> String { self.xs.read(&format!("{FE}/state")).unwrap() }
        fn be(&self) -> String { self.xs.read(&format!("{BE}/state")).unwrap() }
        fn set_fe(&mut self, st: &'static str) {
            self.dev = st;
            self.xs.write(&format!("{FE}/state"), st).unwrap();
        }
        fn probe(&mut self) {
            self.next_gref += 1;
            let g = self.next_gref;
            self.guest = Guest::Live(g);
            self.xs.write(&format!("{FE}/page-gref"), &g.to_string()).unwrap();
            self.xs.write(&format!("{FE}/event-channel"), "107").unwrap();
            self.set_fe("3");
        }
        /// v7.0 xenbus_dev_changed + xenkbd_backend_changed.
        fn guest_runs(&mut self) {
            if self.guest == Guest::Dead { return; }
            if self.fe() == "1" { self.probe(); }
            if let Guest::Live(_) = self.guest {
                match self.be().as_str() {
                    "2" | "4" if self.dev != "4" => self.set_fe("4"),
                    "5" | "6" if self.dev != "6" => self.set_fe("6"),
                    _ => {}
                }
            }
        }
        fn step(&mut self) -> KbdStep {
            let log = &self.log;
            let s = self.hs.advance(&mut self.xs, &|l: &str| log.borrow_mut().push(l.into())).unwrap();
            self.guest_runs();
            s
        }
        /// Ticks until the machine offers refs.
        fn connect(&mut self, max: u32) -> Option<u32> {
            for _ in 0..max {
                if let KbdStep::Connect { gref, .. } = self.step() { return Some(gref); }
            }
            None
        }
        fn accept(&mut self, gref: u32) {
            self.hs.connected(&mut self.xs, gref, 107, &|_: &str| {}).unwrap();
        }
    }

    #[test]
    fn fresh_boot_connects() {
        let mut r = Rig::new(Guest::Live(0), "1", "1", None);
        assert_eq!(r.connect(10), Some(2001));
        r.accept(2001);
        assert_eq!(r.be(), "4");
        assert_eq!(r.step(), KbdStep::Waiting);
    }

    #[test]
    fn a_live_frontend_already_waiting_keeps_its_refs() {
        // The guest booted first and is parked at Initialised: no reset needed.
        let mut r = Rig::new(Guest::Live(1500), "3", "1", Some(1500));
        assert_eq!(r.connect(5), Some(1500));
        assert!(!r.log.borrow().iter().any(|l| l.contains("forcing")));
    }

    #[test]
    fn orphaned_frontend_is_reset_and_its_stale_refs_never_offered() {
        // Metal 2026-12-05: state 3, gref 1415 (by then vdispl's), backend 2.
        let mut r = Rig::new(Guest::Orphan, "3", "2", Some(1415));
        assert_eq!(r.connect(60), Some(2001));
        assert!(r.log.borrow().iter().any(|l| l.contains("stuck at Initialised")));
    }

    #[test]
    fn presenter_restart_reconnects_a_connected_frontend() {
        let mut r = Rig::new(Guest::Live(1300), "4", "4", Some(1300));
        assert_eq!(r.connect(60), Some(2001));
    }

    #[test]
    fn frontend_parked_at_closed_is_recovered() {
        let mut r = Rig::new(Guest::Live(1300), "6", "6", Some(1300));
        assert_eq!(r.connect(60), Some(2001));
    }

    #[test]
    fn frontend_initiated_reset_is_mirrored_step_by_step() {
        // xenbus_reset_frontend: 5 (wait 5), 6 (wait 6), 1 (wait 2).
        let mut r = Rig::new(Guest::Dead, "5", "4", None);
        r.step();
        assert_eq!(r.be(), "5");
        r.set_fe("6");
        r.step();
        assert_eq!(r.be(), "6");
        r.set_fe("1");
        r.step();
        assert_eq!(r.be(), "2");
        r.guest = Guest::Live(0);
        assert_eq!(r.connect(10), Some(2001));
    }

    #[test]
    fn map_failure_reconnects_with_new_refs() {
        let mut r = Rig::new(Guest::Live(0), "1", "1", None);
        assert_eq!(r.connect(10), Some(2001));
        r.hs.connect_failed(&mut r.xs, &|_: &str| {}).unwrap();
        assert_eq!(r.connect(60), Some(2002));
    }

    #[test]
    fn connected_then_closing_tears_down_and_reconnects() {
        let mut r = Rig::new(Guest::Live(0), "1", "1", None);
        let g = r.connect(10).unwrap();
        r.accept(g);
        r.step();
        r.set_fe("5");
        assert_eq!(r.step(), KbdStep::Teardown);
        assert_eq!(r.connect(60), Some(2002));
    }

    #[test]
    fn a_destroyed_domain_ends_service_and_is_not_recreated() {
        let mut r = Rig::new(Guest::Dead, "3", "2", Some(1415));
        r.step();
        r.xs.nodes.remove(&format!("{FE}/state"));
        let gone = (0..200).any(|_| r.step_raw() == KbdStep::FrontendGone);
        assert!(gone);
        assert!(r.xs.read(&format!("{FE}/state")).is_none());
    }

    impl Rig {
        fn step_raw(&mut self) -> KbdStep {
            self.hs.advance(&mut self.xs, &|_: &str| {}).unwrap()
        }
    }

    #[test]
    fn events_are_wire_exact() {
        // KEY: type, pressed, keycode at octet 4 (KEY_A = 30).
        let e = key_event(30, true);
        assert_eq!(e[0], XENKBD_TYPE_KEY);
        assert_eq!(e[1], 1);
        assert_eq!(u32::from_le_bytes([e[4], e[5], e[6], e[7]]), 30);
        assert_eq!(e.len(), 40);
        // MOTION: rel_x/rel_y/rel_z at 4/8/12, signed.
        let e = motion_event(-3, 7, -1);
        assert_eq!(e[0], XENKBD_TYPE_MOTION);
        assert_eq!(i32::from_le_bytes([e[4], e[5], e[6], e[7]]), -3);
        assert_eq!(i32::from_le_bytes([e[8], e[9], e[10], e[11]]), 7);
        assert_eq!(i32::from_le_bytes([e[12], e[13], e[14], e[15]]), -1);
        // MTOUCH: union starts at octet 8, after the 5 reserved bytes.
        let e = mtouch_event(XENKBD_MT_EV_DOWN, 2, 100, 200);
        assert_eq!(e[0], XENKBD_TYPE_MTOUCH);
        assert_eq!(e[1], XENKBD_MT_EV_DOWN);
        assert_eq!(e[2], 2);
        assert_eq!(i32::from_le_bytes([e[8], e[9], e[10], e[11]]), 100);
        assert_eq!(i32::from_le_bytes([e[12], e[13], e[14], e[15]]), 200);
    }

    #[test]
    fn led_event_matches_the_input_event_wire_layout() {
        // Same 24-byte struct input_event the read loop parses above —
        // type/code at 16/18, value at 20, all native-endian — just built
        // instead of read. Zeroed timestamp (octets 0..16).
        let e = led_event(LED_CAPSL, true);
        assert_eq!(&e[0..16], &[0u8; 16], "timestamp is zeroed, not garbage");
        assert_eq!(u16::from_ne_bytes([e[16], e[17]]), EV_LED);
        assert_eq!(u16::from_ne_bytes([e[18], e[19]]), LED_CAPSL);
        assert_eq!(i32::from_ne_bytes([e[20], e[21], e[22], e[23]]), 1);
        assert_eq!(e.len(), 24);

        let e = led_event(LED_NUML, false);
        assert_eq!(u16::from_ne_bytes([e[18], e[19]]), LED_NUML);
        assert_eq!(i32::from_ne_bytes([e[20], e[21], e[22], e[23]]), 0);

        let e = led_event(LED_SCROLLL, true);
        assert_eq!(u16::from_ne_bytes([e[18], e[19]]), LED_SCROLLL);
        assert_eq!(i32::from_ne_bytes([e[20], e[21], e[22], e[23]]), 1);
    }

    #[test]
    fn classifies_dom0s_real_input_devices() {
        // Verbatim shapes from the operator's dom0 (2026-07-19), a
        // synthetic ELAN-shaped touchscreen (now carrying its real
        // PROP=2/INPUT_PROP_DIRECT — metal 2026-07-22), and a synthetic
        // Dell-shaped touchpad pair: the absolute multitouch node (ABS_MT
        // present, PROP=1/INPUT_PROP_POINTER, NOT direct) plus its
        // synthesized relative companion (EV_REL, the actual motion
        // source once the pad is correctly NOT classified as touch).
        let text = "\
I: Bus=0019 Vendor=0000 Product=0005 Version=0000
N: Name=\"Lid Switch\"
H: Handlers=event0
B: EV=21
B: SW=1

I: Bus=0019 Vendor=0000 Product=0003 Version=0000
N: Name=\"Power Button\"
H: Handlers=kbd event1
B: EV=3
B: KEY=8000 10000000000000 0

I: Bus=0019 Vendor=0000 Product=0000 Version=0000
N: Name=\"Video Bus\"
H: Handlers=kbd event28
B: EV=3
B: KEY=3e000b00000000 0 0 0

I: Bus=0019 Vendor=0000 Product=0000 Version=0000
N: Name=\"Dell Privacy Driver\"
H: Handlers=kbd event22
B: EV=13
B: KEY=101000000000000 0 0 0

I: Bus=0011 Vendor=0001 Product=0001 Version=ab54
N: Name=\"AT Translated Set 2 keyboard\"
H: Handlers=sysrq kbd event3
B: EV=120013

I: Bus=0011 Vendor=0002 Product=0001 Version=0000
N: Name=\"PS/2 Generic Mouse\"
H: Handlers=mouse0 event6
B: EV=7

I: Bus=0018 Vendor=04f3 Product=0033 Version=0100
N: Name=\"ELAN2097:00 04F3:2A15\"
H: Handlers=event7
B: PROP=2
B: EV=b
B: ABS=260800000000003

I: Bus=0018 Vendor=06cb Product=ce7e Version=0100
N: Name=\"VEN_06CB:00 06CB:CE7E Touchpad\"
H: Handlers=event10
B: PROP=1
B: EV=b
B: ABS=260800000000003

I: Bus=0018 Vendor=06cb Product=ce7e Version=0100
N: Name=\"VEN_06CB:00 06CB:CE7E Mouse\"
H: Handlers=mouse2 event9
B: PROP=0
B: EV=7";
        let devs = parse_input_devices(text, |_| {});
        let by = |n: &str| devs.iter().find(|d| d.name == n).cloned();
        // The keyboard is forwarded. Lid, power and brightness are listened
        // to as "buttons", which are never grabbed (a stray power button grab
        // would be a very bad day).
        let kbd = by("AT Translated Set 2 keyboard").expect("keyboard forwarded");
        assert!(kbd.keyboard && !kbd.pointer);
        assert_eq!(kbd.path, "/dev/input/event3");
        for n in ["Lid Switch", "Power Button", "Video Bus"] {
            let d = by(n).unwrap_or_else(|| panic!("{n}"));
            assert!(d.buttons && !d.keyboard && !d.pointer && !d.touch, "{n}");
        }
        assert!(!kbd.buttons && by("Dell Privacy Driver").is_none());
        // Pointer: EV_REL present.
        let mouse = by("PS/2 Generic Mouse").expect("mouse forwarded");
        assert!(mouse.pointer && !mouse.keyboard);
        // Touch: EV_ABS with the multi-touch X axis AND INPUT_PROP_DIRECT.
        let ts = by("ELAN2097:00 04F3:2A15").expect("touchscreen forwarded");
        assert!(ts.touch);
        // THE REGRESSION: a touchpad reports the SAME multi-touch axes as
        // a touchscreen but is PROP=POINTER, not DIRECT — it must NOT be
        // classified as touch, and since it has neither REL nor the full
        // keyboard signature either, it must not be forwarded AT ALL (the
        // relative companion below is what actually drives the cursor).
        assert!(
            by("VEN_06CB:00 06CB:CE7E Touchpad").is_none(),
            "an ABS_MT device without INPUT_PROP_DIRECT must not be treated \
             as a touchscreen, and must not be forwarded on any other basis"
        );
        // The touchpad's synthesized relative node is the real motion +
        // button source and must still work.
        let pad_mouse = by("VEN_06CB:00 06CB:CE7E Mouse")
            .expect("the touchpad's relative companion must still forward");
        assert!(pad_mouse.pointer && !pad_mouse.touch);
    }

    #[test]
    fn btn_tool_range_excludes_mouse_buttons() {
        // The filter that keeps BTN_TOOL_FINGER (0x145) etc. off the KEY
        // channel must not also eat BTN_LEFT/RIGHT/MIDDLE (0x110-0x112) —
        // those still need to reach the guest as real clicks.
        for code in [0x110u16, 0x111, 0x112, 0x113, 0x114] {
            assert!(!BTN_TOOL_RANGE.contains(&code),
                    "mouse button {code:#x} must not fall in the tool range");
        }
        // The actual codes seen in the operator's dmesg, plus the rest of
        // the contiguous tool/stylus/multi-finger block they belong to.
        for code in [0x140u16, 0x145, 0x14a, 0x14d, 0x14f] {
            assert!(BTN_TOOL_RANGE.contains(&code),
                    "{code:#x} must be filtered off the KEY channel");
        }
    }

    #[test]
    fn skipped_devices_are_logged_once_in_plain_language() {
        // Ra XXXI, 2026-07-22: the classifier fix introduced a new SILENT
        // fall-through (a touchscreen missing INPUT_PROP_DIRECT now drops
        // entirely instead of being caught by the old MT-axis-only test).
        // A device that fails to forward must never again need a fresh
        // debugging session — it must already be one readable line here.
        let text = "\
I: Bus=0019 Vendor=0000 Product=0005 Version=0000
N: Name=\"Lid Switch\"
H: Handlers=event0
B: EV=21

I: Bus=0018 Vendor=06cb Product=ce7e Version=0100
N: Name=\"VEN_06CB:00 06CB:CE7E Touchpad\"
H: Handlers=event10
B: PROP=1
B: EV=b
B: ABS=260800000000003

I: Bus=0011 Vendor=0001 Product=0001 Version=ab54
N: Name=\"AT Translated Set 2 keyboard\"
H: Handlers=sysrq kbd event3
B: EV=120013";
        let lines = std::cell::RefCell::new(Vec::new());
        let devs = parse_input_devices(text, |m: &str| lines.borrow_mut().push(m.to_string()));
        let lines = lines.into_inner();
        // The keyboard forwarded cleanly — no line for it.
        assert!(!lines.iter().any(|l| l.contains("AT Translated Set 2 keyboard")),
                "a forwarded device must not also be logged as skipped: {lines:?}");
        assert_eq!(devs.len(), 1, "only the keyboard should have forwarded: {devs:?}");
        // Lid Switch: named, plain-language reason, no hex dump required
        // to understand it, but the raw bits are still there for a deeper
        // look.
        let lid = lines.iter().find(|l| l.contains("Lid Switch"))
            .unwrap_or_else(|| panic!("Lid Switch must be logged as skipped: {lines:?}"));
        assert!(lid.contains("no keyboard, pointer, or touchscreen"), "{lid}");
        assert!(lid.contains("EV=0x21"), "raw bits still present for deep debugging: {lid}");
        // The touchpad: named, and the reason must be understandable
        // WITHOUT knowing what INPUT_PROP_DIRECT or ABS_MT_POSITION_X are.
        let pad = lines.iter().find(|l| l.contains("VEN_06CB:00 06CB:CE7E Touchpad"))
            .unwrap_or_else(|| panic!("touchpad must be logged as skipped: {lines:?}"));
        assert!(pad.contains("looks like a touchpad/trackpad, not a touchscreen"), "{pad}");
        assert!(!pad.to_lowercase().contains("input_prop"),
                "the headline reason must not require knowing the property name: {pad}");
    }
}
