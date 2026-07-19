//! The displif backend serve loop — the metal increment that turns a
//! Connected handshake into pixels on the panel (#19, ruling 26fd8f59).
//!
//! Once [`crate::metal::run_backend`] drives the XenBus handshake to
//! Connected, the guest's `drm_xen_front` starts issuing displif requests
//! over a grant-shared ring. This module maps that ring (libxengnttab),
//! wakes on its event channel (libxenevtchn), and services the request
//! sequence a DRM/KMS frontend emits:
//!
//!   DBUF_CREATE  — the guest granted us its framebuffer pages; grant-map
//!                  them into a contiguous view.
//!   FB_ATTACH    — bind an fb cookie (a FOURCC + geometry) to that dbuf.
//!   SET_CONFIG   — modeset: this fb is now the active scanout.
//!   PG_FLIP      — show this fb NOW; then post a flip-done event back so
//!                  the compositor releases the frame and draws the next.
//!
//! The sink is fbdev: blit the mapped guest framebuffer to `/dev/fb0` on a
//! KD_GRAPHICS VT — the same panel path fbview proved, so no DRM-master
//! fight with dom0's own fbcon. A zero-copy KMS atomic-flip sink is a later
//! optimization behind the same [`Sink`] seam; correctness first.
//!
//! Everything Xen-facing is `unsafe` FFI; the ring index arithmetic and
//! request parsing are pure and unit-tested below.

use std::os::raw::{c_int, c_uint, c_void};
use std::os::unix::io::AsRawFd;

use crate::metal::RealXenStore;
use crate::protocol;
use crate::XenStore;

// ---------------------------------------------------------------- displif ops

const OP_DBUF_CREATE: u8 = 0x10;
const OP_DBUF_DESTROY: u8 = 0x11;
const OP_FB_ATTACH: u8 = 0x12;
const OP_FB_DETACH: u8 = 0x13;
const OP_SET_CONFIG: u8 = 0x14;
const OP_PG_FLIP: u8 = 0x15;
const OP_GET_EDID: u8 = 0x16;

const EVT_PG_FLIP: u8 = 0x00;

// Shared request/response ring: 64-octet packets, header then a
// power-of-two slot array. (4096 - 64) / 64 = 63 → 32 slots.
const PKT: usize = 64;
const RING_HDR: usize = 64;
const RING_SLOTS: u32 = 32;

// Event page: same 64-octet header, then 63 event slots.
const EVT_HDR: usize = 64;
const EVT_SLOTS: u32 = 63;

const PAGE: usize = 4096;
const GREFS_PER_DIR_PAGE: usize = (PAGE - 4) / 4; // next-page ptr eats one gref

const PROT_READ: c_int = 1;
const PROT_WRITE: c_int = 2;

// ------------------------------------------------------------------- Xen FFI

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
    fn xengnttab_close(h: *mut GnttabHandle) -> c_int;
    fn xengnttab_map_grant_ref(
        h: *mut GnttabHandle,
        domid: c_uint,
        gref: c_uint,
        prot: c_int,
    ) -> *mut c_void;
    fn xengnttab_map_domain_grant_refs(
        h: *mut GnttabHandle,
        count: c_uint,
        domid: c_uint,
        refs: *const c_uint,
        prot: c_int,
    ) -> *mut c_void;
    fn xengnttab_unmap(h: *mut GnttabHandle, start: *mut c_void, count: c_uint) -> c_int;
}

#[link(name = "xenevtchn")]
unsafe extern "C" {
    fn xenevtchn_open(logger: *mut c_void, flags: c_uint) -> *mut EvtchnHandle;
    fn xenevtchn_close(h: *mut EvtchnHandle) -> c_int;
    fn xenevtchn_fd(h: *mut EvtchnHandle) -> c_int;
    fn xenevtchn_bind_interdomain(
        h: *mut EvtchnHandle,
        domid: c_uint,
        remote_port: c_uint,
    ) -> c_int;
    fn xenevtchn_unbind(h: *mut EvtchnHandle, port: c_uint) -> c_int;
    fn xenevtchn_pending(h: *mut EvtchnHandle) -> c_int;
    fn xenevtchn_unmask(h: *mut EvtchnHandle, port: c_uint) -> c_int;
    fn xenevtchn_notify(h: *mut EvtchnHandle, port: c_uint) -> c_int;
}

// --------------------------------------------------------------- wire helpers

fn rd_u16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn rd_u32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn rd_u64(b: &[u8], o: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(a)
}

/// The fields the backend cares about, decoded from a 64-byte request.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Req {
    DbufCreate {
        dbuf_cookie: u64,
        width: u32,
        height: u32,
        bpp: u32,
        buffer_sz: u32,
        flags: u32,
        gref_directory: u32,
        data_ofs: u32,
    },
    DbufDestroy { dbuf_cookie: u64 },
    FbAttach { dbuf_cookie: u64, fb_cookie: u64, width: u32, height: u32, pixel_format: u32 },
    FbDetach { fb_cookie: u64 },
    SetConfig { fb_cookie: u64, x: u32, y: u32, width: u32, height: u32, bpp: u32 },
    PgFlip { fb_cookie: u64 },
    GetEdid { buffer_sz: u32, gref_directory: u32 },
    Unknown(u8),
}

/// Parse a raw 64-octet request packet. Field offsets are transcribed from
/// the C structs in `displif.h` (the union begins at octet 8).
fn parse_req(p: &[u8; PKT]) -> (u16, Req) {
    let id = rd_u16(p, 0);
    let op = p[2];
    let req = match op {
        OP_DBUF_CREATE => Req::DbufCreate {
            dbuf_cookie: rd_u64(p, 8),
            width: rd_u32(p, 16),
            height: rd_u32(p, 20),
            bpp: rd_u32(p, 24),
            buffer_sz: rd_u32(p, 28),
            flags: rd_u32(p, 32),
            gref_directory: rd_u32(p, 36),
            data_ofs: rd_u32(p, 40),
        },
        OP_DBUF_DESTROY => Req::DbufDestroy { dbuf_cookie: rd_u64(p, 8) },
        OP_FB_ATTACH => Req::FbAttach {
            dbuf_cookie: rd_u64(p, 8),
            fb_cookie: rd_u64(p, 16),
            width: rd_u32(p, 24),
            height: rd_u32(p, 28),
            pixel_format: rd_u32(p, 32),
        },
        OP_FB_DETACH => Req::FbDetach { fb_cookie: rd_u64(p, 8) },
        OP_SET_CONFIG => Req::SetConfig {
            fb_cookie: rd_u64(p, 8),
            x: rd_u32(p, 16),
            y: rd_u32(p, 20),
            width: rd_u32(p, 24),
            height: rd_u32(p, 28),
            bpp: rd_u32(p, 32),
        },
        OP_PG_FLIP => Req::PgFlip { fb_cookie: rd_u64(p, 8) },
        OP_GET_EDID => Req::GetEdid { buffer_sz: rd_u32(p, 8), gref_directory: rd_u32(p, 12) },
        other => Req::Unknown(other),
    };
    (id, req)
}

/// Build a 64-octet response: id echoed, operation echoed, status (0 = ok,
/// negative = -errno). `get_edid` responses also carry edid_sz at octet 12.
fn make_resp(id: u16, op: u8, status: i32, edid_sz: Option<u32>) -> [u8; PKT] {
    let mut r = [0u8; PKT];
    r[0..2].copy_from_slice(&id.to_le_bytes());
    r[2] = op;
    // r[3] reserved
    r[4..8].copy_from_slice(&status.to_le_bytes());
    if let Some(sz) = edid_sz {
        r[8..12].copy_from_slice(&sz.to_le_bytes());
    }
    r
}

/// Standard Xen ring notify test, in wrapping u32 arithmetic:
/// notify iff the consumer's event index falls within (old, new].
fn needs_notify(new: u32, old: u32, event: u32) -> bool {
    new.wrapping_sub(event) < new.wrapping_sub(old)
}

// ----------------------------------------------------------------- the ring

/// A grant-mapped request/response ring page. The frontend is the producer
/// of requests and consumer of responses; we are the mirror.
struct Ring {
    page: *mut u8,
    req_cons: u32,
    rsp_prod_pvt: u32,
}

impl Ring {
    fn new(page: *mut u8) -> Self {
        Ring { page, req_cons: 0, rsp_prod_pvt: 0 }
    }

    #[inline]
    fn hdr(&self, off: usize) -> *mut u32 {
        // Safety: off is a fixed header offset (< 16) inside the 4K page.
        unsafe { self.page.add(off) as *mut u32 }
    }

    fn req_prod(&self) -> u32 {
        // Safety: reading the shared producer index; acquire fence pairs
        // with the frontend's release when it published the requests.
        let v = unsafe { std::ptr::read_volatile(self.hdr(0)) };
        std::sync::atomic::fence(std::sync::atomic::Ordering::Acquire);
        v
    }

    fn rsp_event(&self) -> u32 {
        unsafe { std::ptr::read_volatile(self.hdr(12)) }
    }

    /// Pull the next request, or None when caught up. Advances req_cons.
    fn next_request(&mut self) -> Option<[u8; PKT]> {
        let prod = self.req_prod();
        if self.req_cons == prod {
            return None;
        }
        let slot = (self.req_cons % RING_SLOTS) as usize;
        let off = RING_HDR + slot * PKT;
        let mut pkt = [0u8; PKT];
        // Safety: slot lies within the ring array of the mapped page.
        unsafe {
            std::ptr::copy_nonoverlapping(self.page.add(off), pkt.as_mut_ptr(), PKT);
        }
        self.req_cons = self.req_cons.wrapping_add(1);
        Some(pkt)
    }

    /// Place a response in the current slot and advance rsp_prod_pvt.
    fn push_response(&mut self, resp: &[u8; PKT]) {
        let slot = (self.rsp_prod_pvt % RING_SLOTS) as usize;
        let off = RING_HDR + slot * PKT;
        // Safety: same bounded ring slot.
        unsafe {
            std::ptr::copy_nonoverlapping(resp.as_ptr(), self.page.add(off), PKT);
        }
        self.rsp_prod_pvt = self.rsp_prod_pvt.wrapping_add(1);
    }

    /// Publish produced responses; returns whether to kick the event channel.
    fn flush_responses(&mut self) -> bool {
        let old = unsafe { std::ptr::read_volatile(self.hdr(8)) };
        let new = self.rsp_prod_pvt;
        std::sync::atomic::fence(std::sync::atomic::Ordering::Release);
        // Safety: publishing rsp_prod after the response bytes are written.
        unsafe { std::ptr::write_volatile(self.hdr(8), new) };
        std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
        needs_notify(new, old, self.rsp_event())
    }
}

/// The back→front event page (flip-completion notifications).
struct EventRing {
    page: *mut u8,
    in_prod: u32,
}

impl EventRing {
    fn new(page: *mut u8) -> Self {
        // in_prod/in_cons live at octets 0/4; a fresh page is zeroed by the
        // frontend, so starting from the page's own in_prod keeps us in sync
        // even if the frontend pre-advanced (it won't, but be exact).
        let in_prod = unsafe { std::ptr::read_volatile(page.add(4) as *const u32) };
        EventRing { page, in_prod }
    }

    /// Emit a PG_FLIP-complete event for `fb_cookie`.
    fn post_pg_flip(&mut self, id: u16, fb_cookie: u64) {
        let slot = (self.in_prod % EVT_SLOTS) as usize;
        let off = EVT_HDR + slot * PKT;
        let mut evt = [0u8; PKT];
        evt[0..2].copy_from_slice(&id.to_le_bytes());
        evt[2] = EVT_PG_FLIP;
        evt[8..16].copy_from_slice(&fb_cookie.to_le_bytes());
        // Safety: bounded event slot in the mapped page.
        unsafe {
            std::ptr::copy_nonoverlapping(evt.as_ptr(), self.page.add(off), PKT);
        }
        self.in_prod = self.in_prod.wrapping_add(1);
        std::sync::atomic::fence(std::sync::atomic::Ordering::Release);
        // Publish in_prod (octet 4).
        unsafe { std::ptr::write_volatile(self.page.add(4) as *mut u32, self.in_prod) };
    }
}

// -------------------------------------------------------------- dbuf / fb maps

struct Dbuf {
    cookie: u64,
    va: *mut c_void,
    num_pages: u32,
    buffer_sz: u32,
    data_ofs: u32,
    height: u32,
}

struct Fb {
    cookie: u64,
    dbuf_cookie: u64,
    width: u32,
    height: u32,
}

// --------------------------------------------------------------- fbdev sink

/// Where a presented frame goes. Trait so the serve loop is testable and the
/// KMS atomic-flip sink can replace fbdev later without touching protocol.
pub trait Sink {
    fn present(&mut self, src: &[u8], src_stride: usize, width: u32, height: u32);
}

/// Blits to `/dev/fb0` on a KD_GRAPHICS VT (fbview's proven panel path).
///
/// SAFETY INVARIANT (metal 2026-07-19, the black-screen incident): the panel
/// is seized LAZILY — on the first real frame, never at open(). An eager
/// takeover meant that when the guest produced no frames the operator got a
/// black screen with no console, no cockpit and no escape, and had to
/// power-cycle. A presenter that never receives a frame must cost the
/// operator nothing.
pub struct FbdevSink {
    mem: *mut u8,
    len: usize,
    fb_stride: usize,
    fb_w: u32,
    fb_h: u32,
    vt: std::fs::File,
    target_vt: i32,
    prev_vt: i32,
    /// Whether we currently hold the panel (VT switched + KD_GRAPHICS).
    holding: bool,
}

const KDSETMODE: c_ulong = 0x4B3A;
const KD_TEXT: c_int = 0x00;
const KD_GRAPHICS: c_int = 0x01;
const VT_ACTIVATE: c_ulong = 0x5606;
const VT_WAITACTIVE: c_ulong = 0x5607;
use std::os::raw::c_ulong;

impl FbdevSink {
    /// Take over `target_vt` for graphics and map the panel framebuffer.
    pub fn open(target_vt: i32) -> std::io::Result<Self> {
        let read1 = |p: &str| -> std::io::Result<String> {
            Ok(std::fs::read_to_string(p)?.trim().to_string())
        };
        let vs = read1("/sys/class/graphics/fb0/virtual_size")?;
        let (w, h) = vs
            .split_once(',')
            .ok_or_else(|| std::io::Error::other("bad fb0 virtual_size"))?;
        let fb_w: u32 = w.trim().parse().map_err(std::io::Error::other)?;
        let fb_h: u32 = h.trim().parse().map_err(std::io::Error::other)?;
        let fb_stride: usize = read1("/sys/class/graphics/fb0/stride")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(fb_w as usize * 4);

        // Remember the VT we came from so we can hand the panel back.
        let prev_vt = {
            let tty0 = std::fs::File::open("/dev/tty0")?;
            #[repr(C)]
            struct VtStat {
                v_active: u16,
                v_signal: u16,
                v_state: u16,
            }
            const VT_GETSTATE: c_ulong = 0x5603;
            let mut st = VtStat { v_active: 1, v_signal: 0, v_state: 0 };
            unsafe { libc::ioctl(tty0.as_raw_fd(), VT_GETSTATE, &mut st) };
            st.v_active as i32
        };

        // Open the target VT but DO NOT switch to it — see the type's
        // safety invariant. take_panel() does that on the first frame.
        let vt = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(format!("/dev/tty{target_vt}"))?;

        let file = std::fs::OpenOptions::new().read(true).write(true).open("/dev/fb0")?;
        let len = fb_stride * fb_h as usize;
        // Safety: mmap the fbdev scanout; checked against MAP_FAILED.
        let mem = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if mem == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error());
        }
        Ok(FbdevSink {
            mem: mem as *mut u8, len, fb_stride, fb_w, fb_h, vt,
            target_vt, prev_vt, holding: false,
        })
    }

    /// Seize the panel: switch to the target VT and put it in graphics mode
    /// so fbcon stops compositing text over our pixels. Called on the FIRST
    /// frame only — never speculatively.
    fn take_panel(&mut self) {
        if self.holding {
            return;
        }
        // Safety: activate + wait for the target VT, then claim it.
        unsafe {
            if let Ok(tty0) = std::fs::File::open("/dev/tty0") {
                libc::ioctl(tty0.as_raw_fd(), VT_ACTIVATE, self.target_vt as c_ulong);
                libc::ioctl(tty0.as_raw_fd(), VT_WAITACTIVE, self.target_vt as c_ulong);
            }
            libc::ioctl(self.vt.as_raw_fd(), KDSETMODE, KD_GRAPHICS as c_ulong);
        }
        self.holding = true;
    }

    /// Give the panel back to the console. Idempotent.
    pub fn release_panel(&mut self) {
        if !self.holding {
            return;
        }
        // Safety: restore text mode on our VT and switch back.
        unsafe {
            libc::ioctl(self.vt.as_raw_fd(), KDSETMODE, KD_TEXT as c_ulong);
            if let Ok(tty0) = std::fs::File::open("/dev/tty0") {
                libc::ioctl(tty0.as_raw_fd(), VT_ACTIVATE, self.prev_vt as c_ulong);
            }
        }
        self.holding = false;
    }

    /// True once real pixels have been shown (and the panel is held).
    pub fn holding_panel(&self) -> bool {
        self.holding
    }
}

impl Sink for FbdevSink {
    fn present(&mut self, src: &[u8], src_stride: usize, width: u32, height: u32) {
        // First real frame earns the panel.
        self.take_panel();
        let w = (width as usize).min(self.fb_w as usize);
        let h = (height as usize).min(self.fb_h as usize);
        let row_bytes = w * 4;
        for y in 0..h {
            let s = y * src_stride;
            let d = y * self.fb_stride;
            if s + row_bytes > src.len() || d + row_bytes > self.len {
                break;
            }
            // Safety: both ranges bounds-checked above.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    src.as_ptr().add(s),
                    self.mem.add(d),
                    row_bytes,
                );
            }
        }
    }
}

impl Drop for FbdevSink {
    fn drop(&mut self) {
        // Hand the panel back to the console, so a dying presenter never
        // black-holes the screen. Only touches the VT if we ever took it.
        self.release_panel();
        // Safety: unmap the scanout we mapped in open().
        unsafe { libc::munmap(self.mem as *mut c_void, self.len) };
    }
}

/// Watch dom0's keyboard for the Ctrl+] detach chord and set `quit`.
///
/// Reads evdev WITHOUT EVIOCGRAB on purpose: grabbing would starve whatever
/// else needs keys, and an escape hatch must never be able to wedge the
/// keyboard it is protecting. Spawns a detached thread; failure to find a
/// keyboard is logged, never fatal.
pub fn spawn_escape_watcher(
    quit: std::sync::Arc<std::sync::atomic::AtomicBool>,
    log: impl Fn(&str) + Send + 'static,
) {
    std::thread::spawn(move || {
        // The full-keyboard evdev node: EV mask 120013 (SYN|KEY|MSC|LED|REP)
        // distinguishes a real keyboard from power buttons and lid switches.
        let dev = (|| {
            let text = std::fs::read_to_string("/proc/bus/input/devices").ok()?;
            for block in text.split("\n\n") {
                if !block.lines().any(|l| {
                    l.starts_with("B: EV=") && l.trim_end().ends_with("120013")
                }) {
                    continue;
                }
                for line in block.lines() {
                    if let Some(h) = line.strip_prefix("H: Handlers=") {
                        for tok in h.split_whitespace() {
                            if let Some(n) = tok.strip_prefix("event") {
                                return Some(format!("/dev/input/event{n}"));
                            }
                        }
                    }
                }
            }
            None
        })();
        let Some(dev) = dev else {
            log("no keyboard evdev found — Ctrl+] detach unavailable \
                 (use: ssh root@dom0 pkill -TERM rotten-apple)");
            return;
        };
        let Ok(file) = std::fs::File::open(&dev) else {
            log(&format!("cannot open {dev} — Ctrl+] detach unavailable"));
            return;
        };
        log(&format!("Ctrl+] detaches the desktop (watching {dev})"));
        let mut f = std::io::BufReader::new(file);
        let mut ev = [0u8; 24]; // struct input_event, 64-bit
        let mut ctrl = false;
        loop {
            use std::io::Read as _;
            if f.read_exact(&mut ev).is_err() {
                return;
            }
            let etype = u16::from_ne_bytes([ev[16], ev[17]]);
            let code = u16::from_ne_bytes([ev[18], ev[19]]);
            let value = i32::from_ne_bytes([ev[20], ev[21], ev[22], ev[23]]);
            if etype != 1 || value == 2 {
                continue; // not a key, or autorepeat
            }
            match code {
                29 | 97 => ctrl = value == 1,          // Ctrl_L / Ctrl_R
                27 if ctrl && value == 1 => {          // ']'
                    log("Ctrl+] — detaching, panel returns to the console");
                    quit.store(true, std::sync::atomic::Ordering::Relaxed);
                    return;
                }
                _ => {}
            }
        }
    });
}

// ----------------------------------------------------------------- serve loop

/// Read the four ring/evtchn keys the frontend published for connector 0.
struct ConnKeys {
    req_ring_ref: u32,
    req_evtchn: u32,
    evt_ring_ref: u32,
    evt_evtchn: u32,
    width: u32,
    height: u32,
}

fn read_conn_keys(xs: &RealXenStore, fe_dir: &str) -> Result<ConnKeys, String> {
    let get = |k: &str| -> Result<String, String> {
        xs.read(&format!("{fe_dir}/0/{k}"))
            .ok_or_else(|| format!("missing connector key {k}"))
    };
    let num = |k: &str| -> Result<u32, String> {
        get(k)?.trim().parse::<u32>().map_err(|e| format!("{k}: {e}"))
    };
    let res = get("resolution")?;
    let (w, h) = res.split_once('x').ok_or("bad resolution")?;
    Ok(ConnKeys {
        req_ring_ref: num("req-ring-ref")?,
        req_evtchn: num("req-event-channel")?,
        evt_ring_ref: num("evt-ring-ref")?,
        evt_evtchn: num("evt-event-channel")?,
        width: w.trim().parse().map_err(|e| format!("width: {e}"))?,
        height: h.trim().parse().map_err(|e| format!("height: {e}"))?,
    })
}

/// Serve displif requests for a connected device until the frontend closes
/// or `should_quit` fires. `domid` is the frontend; connector 0 only (the
/// control connector — a single-head desktop).
pub fn serve(
    domid: u32,
    devid: u32,
    mut sink: impl Sink,
    should_quit: impl Fn() -> bool,
    log: impl Fn(&str),
) -> Result<(), String> {
    let xs = RealXenStore::open().map_err(|e| e.to_string())?;
    let fe_dir = protocol::frontend_dir(domid, devid);
    let keys = read_conn_keys(&xs, &fe_dir)?;
    log(&format!(
        "connector 0: {}x{} req(ring={},evtchn={}) evt(ring={},evtchn={})",
        keys.width, keys.height, keys.req_ring_ref, keys.req_evtchn,
        keys.evt_ring_ref, keys.evt_evtchn
    ));

    // Safety: open the grant + event-channel devices; NULL logger.
    let (gt, ev) = unsafe { (xengnttab_open(std::ptr::null_mut(), 0), xenevtchn_open(std::ptr::null_mut(), 0)) };
    if gt.is_null() || ev.is_null() {
        return Err("xengnttab_open/xenevtchn_open failed (root? /dev/xen present?)".into());
    }

    // Map both ring pages and bind both event channels.
    let req_page = unsafe {
        xengnttab_map_grant_ref(gt, domid, keys.req_ring_ref, PROT_READ | PROT_WRITE)
    };
    let evt_page = unsafe {
        xengnttab_map_grant_ref(gt, domid, keys.evt_ring_ref, PROT_READ | PROT_WRITE)
    };
    if req_page.is_null() || evt_page.is_null() {
        return Err("failed to grant-map a ring page".into());
    }
    let req_port = unsafe { xenevtchn_bind_interdomain(ev, domid, keys.req_evtchn) };
    let evt_port = unsafe { xenevtchn_bind_interdomain(ev, domid, keys.evt_evtchn) };
    if req_port < 0 || evt_port < 0 {
        return Err("failed to bind an interdomain event channel".into());
    }

    let mut ring = Ring::new(req_page as *mut u8);
    let mut event_ring = EventRing::new(evt_page as *mut u8);
    let mut dbufs: Vec<Dbuf> = Vec::new();
    let mut fbs: Vec<Fb> = Vec::new();
    let mut active_fb: Option<u64> = None;
    let mut flips: u64 = 0;

    // Prime: unmask so the first request wakes us.
    unsafe {
        xenevtchn_unmask(ev, req_port as c_uint);
        xenevtchn_notify(ev, req_port as c_uint);
    }

    let evfd = unsafe { xenevtchn_fd(ev) };
    log("serving — waiting for the guest's first frame");

    let result = (|| -> Result<(), String> {
        loop {
            if should_quit() {
                return Ok(());
            }
            // Wait for an event-channel kick, but wake periodically so
            // should_quit and a missed notify can't stall us forever.
            let mut pfd = libc::pollfd { fd: evfd, events: libc::POLLIN, revents: 0 };
            let n = unsafe { libc::poll(&mut pfd, 1, 200) };
            if n > 0 {
                let port = unsafe { xenevtchn_pending(ev) };
                if port >= 0 {
                    unsafe { xenevtchn_unmask(ev, port as c_uint) };
                }
            }

            // Frontend closing? (state 5/6) → stop.
            if let Some(s) = xs.read(&format!("{fe_dir}/state"))
                && matches!(s.trim(), "5" | "6")
            {
                log("frontend closing — stopping");
                return Ok(());
            }

            let mut produced = false;
            let mut present_after = false;
            let mut flip_ids: Vec<(u16, u64)> = Vec::new();

            while let Some(pkt) = ring.next_request() {
                let (id, req) = parse_req(&pkt);
                match req {
                    Req::DbufCreate {
                        dbuf_cookie, width: _, height, bpp: _, buffer_sz, flags: _,
                        gref_directory, data_ofs,
                    } => {
                        match map_dbuf(gt, domid, gref_directory, buffer_sz) {
                            Ok((va, num_pages)) => {
                                dbufs.push(Dbuf {
                                    cookie: dbuf_cookie, va, num_pages, buffer_sz,
                                    data_ofs, height,
                                });
                                ring.push_response(&make_resp(id, OP_DBUF_CREATE, 0, None));
                                log(&format!(
                                    "DBUF_CREATE cookie={dbuf_cookie:#x} {buffer_sz}B \
                                     {num_pages}pg mapped"
                                ));
                            }
                            Err(e) => {
                                ring.push_response(&make_resp(id, OP_DBUF_CREATE, -22, None));
                                log(&format!("DBUF_CREATE map failed: {e}"));
                            }
                        }
                        produced = true;
                    }
                    Req::DbufDestroy { dbuf_cookie } => {
                        if let Some(pos) = dbufs.iter().position(|d| d.cookie == dbuf_cookie) {
                            let d = dbufs.remove(pos);
                            unsafe { xengnttab_unmap(gt, d.va, d.num_pages) };
                        }
                        ring.push_response(&make_resp(id, OP_DBUF_DESTROY, 0, None));
                        produced = true;
                    }
                    Req::FbAttach { dbuf_cookie, fb_cookie, width, height, pixel_format: _ } => {
                        fbs.push(Fb { cookie: fb_cookie, dbuf_cookie, width, height });
                        ring.push_response(&make_resp(id, OP_FB_ATTACH, 0, None));
                        produced = true;
                    }
                    Req::FbDetach { fb_cookie } => {
                        fbs.retain(|f| f.cookie != fb_cookie);
                        ring.push_response(&make_resp(id, OP_FB_DETACH, 0, None));
                        produced = true;
                    }
                    Req::SetConfig { fb_cookie, .. } => {
                        active_fb = if fb_cookie == 0 { None } else { Some(fb_cookie) };
                        ring.push_response(&make_resp(id, OP_SET_CONFIG, 0, None));
                        produced = true;
                        present_after = true;
                        log(&format!("SET_CONFIG fb={fb_cookie:#x} (modeset)"));
                    }
                    Req::PgFlip { fb_cookie } => {
                        active_fb = Some(fb_cookie);
                        ring.push_response(&make_resp(id, OP_PG_FLIP, 0, None));
                        produced = true;
                        present_after = true;
                        // The flip-done event is posted after we actually blit.
                        flip_ids.push((id, fb_cookie));
                    }
                    Req::GetEdid { .. } => {
                        // Unsupported: size 0 → frontend falls back to the
                        // xenstore resolution. Never stall the ring.
                        ring.push_response(&make_resp(id, OP_GET_EDID, 0, Some(0)));
                        produced = true;
                    }
                    Req::Unknown(op) => {
                        ring.push_response(&make_resp(id, op, -38, None));
                        produced = true;
                        log(&format!("unknown displif op {op:#x} — replied ENOSYS"));
                    }
                }
            }

            if present_after && let Some(fbc) = active_fb {
                present_fb(&mut sink, &fbs, &dbufs, fbc);
                flips += 1;
                if flips <= 3 || flips.is_multiple_of(300) {
                    log(&format!("presented frame #{flips}"));
                }
            }

            if produced && ring.flush_responses() {
                unsafe { xenevtchn_notify(ev, req_port as c_uint) };
            }
            // Post flip-completion events and kick the evt channel.
            if !flip_ids.is_empty() {
                for (id, fbc) in &flip_ids {
                    event_ring.post_pg_flip(*id, *fbc);
                }
                unsafe { xenevtchn_notify(ev, evt_port as c_uint) };
            }
        }
    })();

    // Teardown: unbind, unmap, close. (Dbuf maps freed by process exit; be
    // tidy for the long-running case.)
    unsafe {
        for d in &dbufs {
            xengnttab_unmap(gt, d.va, d.num_pages);
        }
        xenevtchn_unbind(ev, req_port as c_uint);
        xenevtchn_unbind(ev, evt_port as c_uint);
        xengnttab_unmap(gt, req_page, 1);
        xengnttab_unmap(gt, evt_page, 1);
        xenevtchn_close(ev);
        xengnttab_close(gt);
    }
    result
}

/// Blit the active fb's dbuf to the sink.
fn present_fb(sink: &mut impl Sink, fbs: &[Fb], dbufs: &[Dbuf], fb_cookie: u64) {
    let Some(fb) = fbs.iter().find(|f| f.cookie == fb_cookie) else { return };
    let Some(dbuf) = dbufs.iter().find(|d| d.cookie == fb.dbuf_cookie) else { return };
    let total = dbuf.buffer_sz as usize;
    let data_ofs = dbuf.data_ofs as usize;
    if data_ofs >= total {
        return;
    }
    // Stride: the buffer minus its data offset, spread over the rows.
    let stride = (total - data_ofs) / (dbuf.height.max(1) as usize);
    // Safety: the dbuf VA spans num_pages*4096 ≥ buffer_sz bytes, mapped RW.
    let src = unsafe {
        std::slice::from_raw_parts((dbuf.va as *const u8).add(data_ofs), total - data_ofs)
    };
    sink.present(src, stride, fb.width, fb.height);
}

/// Walk the frontend's page directory and grant-map every buffer page into
/// one contiguous view. `be-alloc=0`, so the directory arrives pre-filled.
fn map_dbuf(
    gt: *mut GnttabHandle,
    domid: u32,
    gref_directory: u32,
    buffer_sz: u32,
) -> Result<(*mut c_void, u32), String> {
    let num_pages = buffer_sz.div_ceil(PAGE as u32);
    let mut grefs: Vec<c_uint> = Vec::with_capacity(num_pages as usize);
    let mut dir_ref = gref_directory;

    while grefs.len() < num_pages as usize {
        if dir_ref == 0 {
            return Err("page directory ended before all buffer grefs collected".into());
        }
        // Safety: map one directory page, read next-ptr + gref array.
        let dir = unsafe { xengnttab_map_grant_ref(gt, domid, dir_ref, PROT_READ) };
        if dir.is_null() {
            return Err("failed to map a page-directory page".into());
        }
        let next = unsafe { std::ptr::read_volatile(dir as *const u32) };
        let want = (num_pages as usize - grefs.len()).min(GREFS_PER_DIR_PAGE);
        for i in 0..want {
            let g = unsafe { std::ptr::read_volatile((dir as *const u32).add(1 + i)) };
            grefs.push(g);
        }
        unsafe { xengnttab_unmap(gt, dir, 1) };
        dir_ref = next;
    }

    // Safety: map all collected buffer grefs contiguously, RW so the sink
    // reads and (harmlessly) the mapping is writable.
    let va = unsafe {
        xengnttab_map_domain_grant_refs(
            gt, num_pages, domid, grefs.as_ptr(), PROT_READ | PROT_WRITE,
        )
    };
    if va.is_null() {
        return Err(format!("map_domain_grant_refs({num_pages}) failed"));
    }
    Ok((va, num_pages))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkt_with(op: u8, fill: &[(usize, &[u8])]) -> [u8; PKT] {
        let mut p = [0u8; PKT];
        p[0..2].copy_from_slice(&0x1234u16.to_le_bytes());
        p[2] = op;
        for (off, bytes) in fill {
            p[*off..*off + bytes.len()].copy_from_slice(bytes);
        }
        p
    }

    #[test]
    fn parses_dbuf_create_fields_at_the_right_octets() {
        let p = pkt_with(OP_DBUF_CREATE, &[
            (8, &0xdead_beef_u32.to_le_bytes()),       // cookie low
            (16, &3840u32.to_le_bytes()),              // width
            (20, &2400u32.to_le_bytes()),              // height
            (24, &32u32.to_le_bytes()),                // bpp
            (28, &36_864_000u32.to_le_bytes()),        // buffer_sz
            (36, &974u32.to_le_bytes()),               // gref_directory
            (40, &0u32.to_le_bytes()),                 // data_ofs
        ]);
        let (id, req) = parse_req(&p);
        assert_eq!(id, 0x1234);
        assert_eq!(req, Req::DbufCreate {
            dbuf_cookie: 0xdead_beef, width: 3840, height: 2400, bpp: 32,
            buffer_sz: 36_864_000, flags: 0, gref_directory: 974, data_ofs: 0,
        });
    }

    #[test]
    fn parses_fb_attach_and_set_config_and_pg_flip() {
        let p = pkt_with(OP_FB_ATTACH, &[
            (8, &1u64.to_le_bytes()), (16, &2u64.to_le_bytes()),
            (24, &800u32.to_le_bytes()), (28, &600u32.to_le_bytes()),
            (32, &0x3432_5258u32.to_le_bytes()), // 'XR24'
        ]);
        assert_eq!(parse_req(&p).1, Req::FbAttach {
            dbuf_cookie: 1, fb_cookie: 2, width: 800, height: 600,
            pixel_format: 0x3432_5258,
        });
        let p = pkt_with(OP_SET_CONFIG, &[
            (8, &7u64.to_le_bytes()), (24, &640u32.to_le_bytes()),
            (28, &480u32.to_le_bytes()), (32, &32u32.to_le_bytes()),
        ]);
        assert_eq!(parse_req(&p).1, Req::SetConfig {
            fb_cookie: 7, x: 0, y: 0, width: 640, height: 480, bpp: 32,
        });
        let p = pkt_with(OP_PG_FLIP, &[(8, &9u64.to_le_bytes())]);
        assert_eq!(parse_req(&p).1, Req::PgFlip { fb_cookie: 9 });
    }

    #[test]
    fn response_echoes_id_and_op_and_sets_status() {
        let r = make_resp(0x1234, OP_PG_FLIP, 0, None);
        assert_eq!(rd_u16(&r, 0), 0x1234);
        assert_eq!(r[2], OP_PG_FLIP);
        assert_eq!(rd_u32(&r, 4), 0);
        let r = make_resp(1, OP_GET_EDID, 0, Some(0));
        assert_eq!(rd_u32(&r, 8), 0); // edid_sz
        let neg = make_resp(1, 0x99, -38, None);
        assert_eq!(i32::from_le_bytes([neg[4], neg[5], neg[6], neg[7]]), -38);
    }

    #[test]
    fn notify_test_matches_xen_semantics() {
        // consumer waiting exactly at new → notify.
        assert!(needs_notify(5, 3, 5));
        // consumer already past new → no notify.
        assert!(!needs_notify(5, 3, 6));
        // consumer within (old,new] → notify.
        assert!(needs_notify(5, 3, 4));
        // wrap: new=1, old=0xffffffff, event=0 → 1-0=1 < 1-0xffffffff=2.
        assert!(needs_notify(1, u32::MAX, 0));
    }

    #[test]
    fn grefs_per_dir_page_leaves_room_for_the_next_pointer() {
        // A 4K directory page: one next-page gref + 1023 buffer grefs.
        assert_eq!(GREFS_PER_DIR_PAGE, 1023);
    }

    /// A sink that records the frames it was asked to present.
    struct RecordSink {
        frames: Vec<(usize, u32, u32, u8)>, // stride, w, h, first pixel byte
    }
    impl Sink for RecordSink {
        fn present(&mut self, src: &[u8], stride: usize, w: u32, h: u32) {
            self.frames.push((stride, w, h, src.first().copied().unwrap_or(0)));
        }
    }

    #[test]
    fn present_fb_computes_stride_and_finds_the_dbuf() {
        // 4x2 32bpp buffer, no data offset: stride = 32 / 2 = 16 bytes.
        let mut buf = vec![0u8; 32];
        buf[0] = 0xAB;
        let dbufs = vec![Dbuf {
            cookie: 100, va: buf.as_mut_ptr() as *mut c_void, num_pages: 1,
            buffer_sz: 32, data_ofs: 0, height: 2,
        }];
        let fbs = vec![Fb { cookie: 200, dbuf_cookie: 100, width: 4, height: 2 }];
        let mut sink = RecordSink { frames: Vec::new() };
        present_fb(&mut sink, &fbs, &dbufs, 200);
        assert_eq!(sink.frames, vec![(16, 4, 2, 0xAB)]);
        // Unknown fb cookie → no present, no panic.
        present_fb(&mut sink, &fbs, &dbufs, 999);
        assert_eq!(sink.frames.len(), 1);
    }
}
