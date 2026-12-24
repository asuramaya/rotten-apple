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
    /// Attach to a ring page, resyncing to whatever a PREVIOUS backend left
    /// behind. Starting both indices at 0 is only correct for a freshly
    /// attached device; against a live guest it replays ancient slots as if
    /// they were new requests, and a stale slot decodes as a DBUF_CREATE of
    /// size 0 → `map_domain_grant_refs(0) failed` (metal 2026-07-19, on the
    /// first presenter restart against a running desktop).
    ///
    /// `rsp_prod` is the honest resync point: this protocol answers every
    /// request with exactly one response, so responses-produced equals
    /// requests-consumed. Any request the old backend consumed without
    /// answering is dropped — the frontend retries, which is far better
    /// than interpreting garbage.
    fn new(page: *mut u8) -> Self {
        // Safety: rsp_prod lives at octet 8 of the mapped ring header.
        let rsp_prod = unsafe { std::ptr::read_volatile(page.add(8) as *const u32) };
        Ring { page, req_cons: rsp_prod, rsp_prod_pvt: rsp_prod }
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

    /// Arm the frontend's request doorbell: req_event = req_cons + 1 tells
    /// the frontend "notify me for the next request at or after this index".
    /// A backend that never writes req_event is only ever notified ONCE —
    /// the frontend's RING_PUSH_REQUESTS_AND_CHECK_NOTIFY test
    /// (`new - req_event < new - old`) goes permanently false once req_prod
    /// passes the initial req_event of 1, and from then on every request
    /// sits unannounced until the poll timeout (metal 2026-07-19: one wake
    /// for a 30-request run, every op 200ms, three ops per frame = the
    /// "frozen" greeter; any >15-op burst pushed the queue tail past the
    /// frontend's 3s deadline → fb_create -110 → swapchain rebuild →
    /// cascade). Mirrors RING_FINAL_CHECK_FOR_REQUESTS: arm, then re-check
    /// for a request that raced in before the arm; caller drains again on
    /// true.
    fn arm_req_notify(&mut self) -> bool {
        // Safety: req_event lives at octet 4 of the mapped ring header.
        unsafe { std::ptr::write_volatile(self.hdr(4), self.req_cons.wrapping_add(1)) };
        std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
        self.req_prod() != self.req_cons
    }

    /// Raw header snapshot for wire tracing:
    /// (req_prod, req_event, rsp_prod, rsp_event). rsp_event is written by
    /// the GUEST's irq handler — it moving is proof the frontend actually
    /// woke and consumed our responses.
    fn snap(&self) -> (u32, u32, u32, u32) {
        // Safety: fixed header offsets inside the mapped 4K ring page.
        unsafe {
            (
                std::ptr::read_volatile(self.hdr(0)),
                std::ptr::read_volatile(self.hdr(4)),
                std::ptr::read_volatile(self.hdr(8)),
                std::ptr::read_volatile(self.hdr(12)),
            )
        }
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
    fn post_pg_flip(&mut self, fb_cookie: u64) {
        let slot = (self.in_prod % EVT_SLOTS) as usize;
        let off = EVT_HDR + slot * PKT;
        let mut evt = [0u8; PKT];
        // The event id is NOT the request id — it is a free-running counter
        // the frontend validates against its own (`event->id !=
        // evtchnl->evt_id++` → skip). Echoing the request id makes every
        // event silently discarded and every flip stall on the frontend's
        // 3s "Frame done timed-out" (metal 2026-07-19: frames presented
        // correctly, guest still crawled). in_prod already counts exactly
        // one per event, so it IS that sequence.
        evt[0..2].copy_from_slice(&(self.in_prod as u16).to_le_bytes());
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

    /// The guest's consumer index (octet 0) — it moving is proof the
    /// frontend's evt irq handler ran.
    fn in_cons(&self) -> u32 {
        // Safety: fixed header offset inside the mapped event page.
        unsafe { std::ptr::read_volatile(self.page as *const u32) }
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
    /// The frontend's domain and the buffer's grant refs, kept so a sink can
    /// re-export the same pages (zero-copy KMS: gntdev dma-buf).
    domid: u32,
    grefs: Vec<u32>,
}

struct Fb {
    cookie: u64,
    dbuf_cookie: u64,
    width: u32,
    height: u32,
    /// displif pixel_format (a DRM fourcc).
    pixel_format: u32,
}

/// Everything a sink needs to scan a guest buffer out without copying it.
/// `grefs` is the buffer's page list (`ceil(buffer_sz/4096)` refs); the
/// pixels start `data_ofs` bytes in; `stride` is bytes per row.
pub struct DbufView<'a> {
    pub domid: u32,
    pub cookie: u64,
    pub grefs: &'a [u32],
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub fourcc: u32,
    pub data_ofs: u32,
}

// --------------------------------------------------------------- fbdev sink

/// Where a presented frame goes. Trait so the serve loop is testable and the
/// KMS atomic-flip sink can replace fbdev later without touching protocol.
pub trait Sink {
    fn present(&mut self, src: &[u8], src_stride: usize, width: u32, height: u32);
    /// Called once per serve-loop pass (~200ms) regardless of guest traffic.
    /// Panel-owning sinks honor possession changes here, so a release does
    /// not wait for the next frame of an idle desktop.
    fn tick(&mut self) {}
    /// Zero-copy path: scan the guest's buffer out by its grant refs, without
    /// the CPU ever touching the pixels. Return true if the frame is on the
    /// panel (or deliberately not painted, e.g. panel not wanted); false makes
    /// the serve loop fall back to `present` with the mapped bytes.
    fn present_dbuf(&mut self, _d: &DbufView) -> bool { false }
    /// A dbuf was destroyed or its fb detached: drop anything cached for it.
    fn release_dbuf(&mut self, _cookie: u64) {}
}

/// A sink that CANNOT touch the panel: it counts frames, measures whether
/// they carry real content, and dumps the first few to disk as PPM.
///
/// This exists because "the handshake connected" and "the guest is actually
/// drawing" are different claims, and only the second one justifies taking
/// the operator's screen (ruling: debug until pixels are guaranteed, metal
/// 2026-07-19). Run the presenter with `--capture <dir>` to answer, offline
/// and risk-free: are frames arriving, what size, and are they black?
pub struct CaptureSink {
    dir: std::path::PathBuf,
    frames: u64,
    dumps: u64,
    max_dumps: u64,
    log: Box<dyn Fn(&str) + Send>,
}

impl CaptureSink {
    pub fn new(
        dir: impl Into<std::path::PathBuf>,
        max_dumps: u64,
        log: impl Fn(&str) + Send + 'static,
    ) -> std::io::Result<Self> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir)?;
        Ok(CaptureSink { dir, frames: 0, dumps: 0, max_dumps, log: Box::new(log) })
    }

    pub fn frames(&self) -> u64 {
        self.frames
    }
}

/// Fraction of sampled pixels whose RGB is not pure black, ×1000. Sampling
/// (not a full scan) keeps a 36 MB frame cheap to characterize; the answer
/// we need is coarse — "is anything actually drawn?".
fn ink_per_mille(src: &[u8], stride: usize, w: u32, h: u32) -> u32 {
    let (mut seen, mut inked) = (0u32, 0u32);
    let step_y = (h / 64).max(1);
    let step_x = (w / 64).max(1);
    let mut y = 0;
    while y < h {
        let row = y as usize * stride;
        let mut x = 0;
        while x < w {
            let o = row + x as usize * 4;
            if o + 3 <= src.len() {
                seen += 1;
                if src[o] != 0 || src[o + 1] != 0 || src[o + 2] != 0 {
                    inked += 1;
                }
            }
            x += step_x;
        }
        y += step_y;
    }
    if seen == 0 { 0 } else { inked * 1000 / seen }
}

/// Write a frame as binary PPM (P6). BGRX on the wire → RGB on disk.
fn write_ppm(
    path: &std::path::Path,
    src: &[u8],
    stride: usize,
    w: u32,
    h: u32,
) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut out = std::io::BufWriter::new(std::fs::File::create(path)?);
    write!(out, "P6\n{w} {h}\n255\n")?;
    let mut row = vec![0u8; w as usize * 3];
    for y in 0..h as usize {
        let base = y * stride;
        for x in 0..w as usize {
            let o = base + x * 4;
            let (b, g, r) = if o + 3 <= src.len() {
                (src[o], src[o + 1], src[o + 2])
            } else {
                (0, 0, 0)
            };
            row[x * 3] = r;
            row[x * 3 + 1] = g;
            row[x * 3 + 2] = b;
        }
        out.write_all(&row)?;
    }
    out.flush()
}

impl Sink for CaptureSink {
    fn present(&mut self, src: &[u8], src_stride: usize, width: u32, height: u32) {
        self.frames += 1;
        let ink = ink_per_mille(src, src_stride, width, height);
        if self.dumps < self.max_dumps {
            self.dumps += 1;
            let path = self.dir.join(format!("frame-{:03}.ppm", self.dumps));
            match write_ppm(&path, src, src_stride, width, height) {
                Ok(()) => (self.log)(&format!(
                    "frame #{} {}x{} stride={} ink={}‰ → {}",
                    self.frames, width, height, src_stride, ink, path.display()
                )),
                Err(e) => (self.log)(&format!("frame #{}: dump failed: {e}", self.frames)),
            }
        } else if self.frames.is_multiple_of(60) {
            (self.log)(&format!(
                "frame #{} {}x{} ink={}‰ (capture quota reached; still counting)",
                self.frames, width, height, ink
            ));
        }
    }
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
    /// While holding the panel.
    pass: crate::front::Pass,
    /// The fbdev node, written with pwrite — NEVER mmap. On a DRM fbdev
    /// emulation (simpledrm/shmem, this dom0's panel), an mmap of /dev/fb0
    /// hits the shadow buffer with NO damage tracking: pages flush to the
    /// real scanout only on the first fault or a VT switch, so a blit that
    /// rewrites already-faulted pixels is invisible until something else
    /// refreshes the screen (metal 2026-07-19: greeter clock frozen on the
    /// minute, typed password dots appearing only in the Ctrl+] teardown
    /// flash — 223 frames blitted, none shown). fb_write() is the
    /// documented damage-generating path; write, don't map.
    fb: std::fs::File,
    len: usize,
    fb_stride: usize,
    fb_w: u32,
    fb_h: u32,
    vt: std::fs::File,
    target_vt: i32,
    prev_vt: i32,
    /// Whether we currently hold the panel (VT switched + KD_GRAPHICS).
    holding: bool,
    /// Panel POSSESSION, not process lifetime (ruling 58b0d7e3): cleared by
    /// Super+Shift+Esc, raised by SIGUSR1/cockpit. While false the sink
    /// neither blits nor holds the VT — but the serve loop keeps answering
    /// the guest, so the dbuf maps survive and re-entry is instant.
    want: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Last frame presented, kept so a re-take can repaint an IDLE desktop
    /// immediately — without it the panel shows console leftovers until the
    /// guest happens to redraw. (src bytes, stride, w, h)
    last: Option<(Vec<u8>, usize, u32, u32)>,
    /// NO ESCAPE, NO TAKEOVER (ruling 1b3c4cfa). Set only when a
    /// Super+Shift+Esc watcher is proven armed on at least one real
    /// keyboard. While false the panel is NEVER seized, no matter how many
    /// frames arrive — a screen the operator cannot dismiss costs them a
    /// power cycle, and that has now happened twice.
    escape_armed: bool,
    /// Log the refusal once, not once per frame.
    warned_no_escape: bool,
    /// Per-band output buffers, reused across frames (see `blit`).
    scratch: Vec<Vec<u8>>,
}

const KDSETMODE: c_ulong = 0x4B3A;
const KD_TEXT: c_int = 0x00;
const KD_GRAPHICS: c_int = 0x01;
const VT_ACTIVATE: c_ulong = 0x5606;
const VT_WAITACTIVE: c_ulong = 0x5607;
use std::os::raw::c_ulong;

/// The VT currently on screen, from sysfs ("tty3" -> 3). None when it
/// cannot be read -- callers treat that as "assume we still own it", so a
/// missing sysfs never blanks a working panel.
fn active_vt() -> Option<i32> {
    std::fs::read_to_string("/sys/class/tty/tty0/active")
        .ok()
        .and_then(|s| s.trim().strip_prefix("tty")?.parse().ok())
}

/// Where release hands the screen back to. The VT we started on, unless
/// that WAS our own VT (a presenter started while its VT was showing),
/// which would hand the panel straight back to ourselves; then tty1, where
/// the cockpit lives.
fn return_vt(prev_vt: i32, target_vt: i32) -> i32 {
    if prev_vt == target_vt || prev_vt <= 0 { 1 } else { prev_vt }
}

impl FbdevSink {
    /// Take over `target_vt` for graphics and map the panel framebuffer.
    /// `want` gates panel possession — see the field's doc.
    pub fn open(
        target_vt: i32,
        want: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> std::io::Result<Self> {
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

        let fb = std::fs::OpenOptions::new().read(true).write(true).open("/dev/fb0")?;
        let len = fb_stride * fb_h as usize;
        Ok(FbdevSink {
            fb, len, fb_stride, fb_w, fb_h, vt,
            target_vt, prev_vt, holding: false,
            want, pass: Default::default(), last: None,
            // Refuses the panel until arm_escape() proves a hatch exists.
            escape_armed: false,
            warned_no_escape: false,
            scratch: Vec::new(),
        })
    }

    /// Declare that a Super+Shift+Esc watcher is armed on `keyboards` real
    /// keyboards. Until this is called with a non-zero count the sink will
    /// not take the panel (see `escape_armed`).
    pub fn arm_escape(&mut self, keyboards: usize) {
        self.escape_armed = keyboards > 0;
    }

    /// Seize the panel: switch to the target VT and put it in graphics mode
    /// so fbcon stops compositing text over our pixels. Called on the FIRST
    /// frame only — never speculatively.
    fn take_panel(&mut self) {
        if self.holding {
            return;
        }
        let Some(pass) = crate::front::pass(&self.want) else { return };
        // NO ESCAPE, NO TAKEOVER (ruling 1b3c4cfa). Without a proven chord
        // watcher the operator's only exit is a power cycle — refuse.
        if !self.escape_armed {
            if !self.warned_no_escape {
                self.warned_no_escape = true;
                eprintln!(
                    "    [presenter] REFUSING the panel: no Super+Shift+Esc \
                     watcher is armed, so the screen could not be dismissed. \
                     Frames are being served but the console is left alone."
                );
            }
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
        self.pass = pass;
    }

    /// Give the panel back to the console. Idempotent.
    ///
    /// The console must be REPAINTED, not just reactivated. On metal
    /// (2026-11-16) the active VT was already the cockpit's tty1 when the
    /// chord fired, so VT_ACTIVATE(prev) was a no-op, fbcon never redrew,
    /// and the last guest frame stayed frozen on the panel over a cockpit
    /// the operator could not see. Activating our VT and then the return VT
    /// forces fbcon to repaint the return VT's text.
    pub fn release_panel(&mut self) {
        if !self.holding {
            return;
        }
        let back = return_vt(self.prev_vt, self.target_vt);
        // Safety: restore text mode on our VT and switch back.
        unsafe {
            libc::ioctl(self.vt.as_raw_fd(), KDSETMODE, KD_TEXT as c_ulong);
            if let Ok(tty0) = std::fs::File::open("/dev/tty0") {
                if active_vt() == Some(back) {
                    libc::ioctl(tty0.as_raw_fd(), VT_ACTIVATE, self.target_vt as c_ulong);
                    libc::ioctl(tty0.as_raw_fd(), VT_WAITACTIVE, self.target_vt as c_ulong);
                }
                libc::ioctl(tty0.as_raw_fd(), VT_ACTIVATE, back as c_ulong);
            }
        }
        self.lose();
    }

    /// Not ours any more. Only now may the next desktop have it.
    fn lose(&mut self) {
        self.holding = false;
        self.pass = Default::default();
    }

    /// Do we still own the screen? Something else can switch VTs under us
    /// (the cockpit, a respawn, a console key). Painting /dev/fb0 while
    /// another VT is active draws the guest OVER that console -- which is
    /// how the panel showed the desktop with tty1 active (metal, 2026-11-16).
    fn still_own_vt(&self) -> bool {
        active_vt().is_none_or(|v| v == self.target_vt)
    }

    /// True once real pixels have been shown (and the panel is held).
    pub fn holding_panel(&self) -> bool {
        self.holding
    }
}

/// Largest whole-number magnification of `w`x`h` that still fits `fb_w`x`fb_h`.
///
/// INTEGER only, deliberately: the guest is driven at exactly half the
/// panel (1920x1200 into 3840x2400) precisely so each source pixel becomes
/// a clean 2x2 block. A fractional scale would need filtering and would
/// soften text on a HiDPI panel — the one thing a desktop must not do.
pub(crate) fn integer_scale(w: u32, h: u32, fb_w: u32, fb_h: u32) -> u32 {
    if w == 0 || h == 0 {
        return 1;
    }
    (fb_w / w).min(fb_h / h).max(1)
}

/// How many parallel bands a full-frame blit splits into, at most. The
/// blit is CPU-bound pixel expansion + a pwrite; the guest has 20 vcpus
/// and this used to run on ONE (operator: "draggy", 2026-07-21). 8-way is
/// a strong win on a 37 MB/frame magnify without oversplitting into
/// per-frame thread-spawn or memory-bandwidth contention.
const MAX_BLIT_BANDS: usize = 8;

/// Expand ONE source row (BGRA/XRGB, 4 bytes/px) into `out`, replicating
/// each pixel `scale` times horizontally. Pure — the scaling core, unit-
/// tested without touching /dev/fb0.
fn expand_row(src_row: &[u8], out: &mut [u8], w: usize, scale: usize) {
    if scale == 1 {
        out[..w * 4].copy_from_slice(&src_row[..w * 4]);
        return;
    }
    for x in 0..w {
        let px = &src_row[x * 4..x * 4 + 4];
        let base = x * scale * 4;
        for k in 0..scale {
            out[base + k * 4..base + k * 4 + 4].copy_from_slice(px);
        }
    }
}

/// Fill `out` with the magnified pixels for source rows [y0, y1): each
/// source row becomes `scale` identical output rows. `out` must be sized
/// `(y1-y0) * scale * w * scale * 4`. Pure and testable; the parallel
/// blit calls this once per band into a thread-local buffer.
fn scale_band(
    src: &[u8], src_stride: usize, w: usize, scale: usize,
    y0: usize, y1: usize, out: &mut [u8],
) {
    let out_row_bytes = w * scale * 4;
    for (i, y) in (y0..y1).enumerate() {
        let s = y * src_stride;
        if s + w * 4 > src.len() {
            break;
        }
        let first = i * scale * out_row_bytes;
        expand_row(&src[s..], &mut out[first..first + out_row_bytes], w, scale);
        // The remaining scale-1 output rows are copies of the first.
        for k in 1..scale {
            let dst = first + k * out_row_bytes;
            out.copy_within(first..first + out_row_bytes, dst);
        }
    }
}

impl FbdevSink {
    /// The scaled blit to /dev/fb0. Possession decisions happen in
    /// Sink::present/tick — never call this while not holding the panel.
    ///
    /// Parallel by horizontal band: each worker owns a disjoint range of
    /// source rows, so it writes a disjoint byte range of the framebuffer
    /// — concurrent pwrite to non-overlapping offsets of one fd is safe,
    /// the source is read-only shared. In the common full-width case
    /// (1920x1200 -> 3840x2400, off_x=0) a band's output rows are
    /// CONTIGUOUS in fb memory, so each worker emits its whole band in ONE
    /// pwrite instead of one-per-row (2400 syscalls/frame before this).
    fn blit(&mut self, src: &[u8], src_stride: usize, width: u32, height: u32) {
        let scale = integer_scale(width, height, self.fb_w, self.fb_h) as usize;
        let w = (width as usize).min(self.fb_w as usize / scale);
        let h = (height as usize).min(self.fb_h as usize / scale);
        let off_x = (self.fb_w as usize - w * scale) / 2;
        let off_y = (self.fb_h as usize - h * scale) / 2;
        let out_row_bytes = w * scale * 4;
        if out_row_bytes == 0 || h == 0 {
            return;
        }

        use std::os::unix::fs::FileExt;
        let fb = &self.fb;
        let fb_stride = self.fb_stride;
        let fb_len = self.len;

        let bands = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .clamp(1, MAX_BLIT_BANDS)
            .min(h);
        let rows_per_band = h.div_ceil(bands);

        // Full-width fill: output rows are contiguous, so one pwrite/band.
        let contiguous = off_x == 0 && out_row_bytes == fb_stride;

        // Band buffers persist across frames. Allocating them per frame
        // meant a fresh, zero-filled ~37 MB (the whole 3840x2400 panel)
        // on EVERY frame -- page faults plus a memset before any useful
        // work, on a dom0 with one core (metal, 2026-11-16). scale_band
        // overwrites every byte, so a reused buffer needs no clearing.
        let band_bytes = rows_per_band * scale * out_row_bytes;
        let scratch = &mut self.scratch;
        if contiguous {
            scratch.resize_with(bands, Vec::new);
            for s in scratch.iter_mut() {
                if s.len() != band_bytes {
                    s.resize(band_bytes, 0);
                }
            }
        }

        std::thread::scope(|scope| {
            let mut bufs = scratch.iter_mut();
            for b in 0..bands {
                let y0 = b * rows_per_band;
                if y0 >= h {
                    break;
                }
                let y1 = (y0 + rows_per_band).min(h);
                let slot = if contiguous { bufs.next() } else { None };
                scope.spawn(move || {
                    if let Some(slot) = slot {
                        let band_rows = (y1 - y0) * scale;
                        let buf = &mut slot[..band_rows * out_row_bytes];
                        scale_band(src, src_stride, w, scale, y0, y1, buf);
                        let d = (off_y + y0 * scale) * fb_stride;
                        if d + buf.len() <= fb_len {
                            // pwrite, not mmap — see the `fb` field: only the
                            // write path generates fbdev damage on this panel.
                            let _ = fb.write_at(buf, d as u64);
                        }
                    } else {
                        // Letterboxed: rows not contiguous in fb memory, so
                        // one pwrite per output row (still band-parallel).
                        let mut row = vec![0u8; out_row_bytes];
                        for y in y0..y1 {
                            let s = y * src_stride;
                            if s + w * 4 > src.len() {
                                break;
                            }
                            expand_row(&src[s..], &mut row, w, scale);
                            for k in 0..scale {
                                let d = (off_y + y * scale + k) * fb_stride + off_x * 4;
                                if d + out_row_bytes > fb_len {
                                    break;
                                }
                                let _ = fb.write_at(&row, d as u64);
                            }
                        }
                    }
                });
            }
        });
    }
}

impl Sink for FbdevSink {
    fn present(&mut self, src: &[u8], src_stride: usize, width: u32, height: u32) {
        // Remember the frame regardless of possession, so a re-take can
        // repaint an idle desktop without waiting for the guest to redraw.
        match &mut self.last {
            Some((buf, st, w, h)) => {
                buf.clear();
                buf.extend_from_slice(src);
                (*st, *w, *h) = (src_stride, width, height);
            }
            None => self.last = Some((src.to_vec(), src_stride, width, height)),
        }
        if crate::front::pass(&self.want).is_none() {
            self.release_panel(); // idempotent; serve keeps answering
            return;
        }
        if self.holding && !self.still_own_vt() {
            // Switched away under us: stop painting and drop possession, so
            // a re-take (SIGUSR1 / [D]) re-activates our VT instead of
            // blitting blind over another console.
            eprintln!(
                "    [presenter] VT{} lost to tty{} -- not painting over it; \
                 panel released (SIGUSR1 re-takes)",
                self.target_vt, active_vt().unwrap_or(-1));
            self.lose();
            self.want.store(false, std::sync::atomic::Ordering::Relaxed);
            return;
        }
        // First wanted frame earns the panel (safety invariant above).
        self.take_panel();
        if self.still_own_vt() {
            self.blit(src, src_stride, width, height);
        }
    }

    fn tick(&mut self) {
        let want = crate::front::pass(&self.want).is_some();
        if !want && self.holding {
            // Prompt release — an idle desktop produces no frame to carry
            // the decision, so the loop's heartbeat does.
            self.release_panel();
        } else if want && !self.holding
            && let Some((buf, st, w, h)) = self.last.take()
        {
            self.take_panel();
            if self.still_own_vt() {
                self.blit(&buf, st, w, h);
            }
            self.last = Some((buf, st, w, h));
        }
    }
}

impl Drop for FbdevSink {
    fn drop(&mut self) {
        // Hand the panel back to the console, so a dying presenter never
        // black-holes the screen. Only touches the VT if we ever took it.
        self.release_panel();
    }
}

/// The production panel sink: zero-copy KMS when it works, `FbdevSink` always
/// underneath as the automatic CPU fallback.
///
/// COMPOSITION, not inheritance: `FbdevSink` keeps owning possession (VT
/// switch, KD_GRAPHICS, `want`, the escape-armed rule, the lost-VT check,
/// release/repaint) because that discipline was bought with two power
/// cycles; `PanelSink` calls into it rather than re-implementing it. The KMS
/// half ([`crate::kms::KmsSink`]) only ever acts while `FbdevSink` says the
/// panel is held, and is released (CRTC restored, DRM master dropped) BEFORE
/// the VT is handed back, so fbcon's repaint is not blocked by our master.
/// If zero-copy fails at any step it releases itself and `present_dbuf`
/// returns false from then on, so the serve loop's CPU `present` path runs
/// on the same, already-held VT. Super+Shift+Esc semantics are unchanged: it
/// clears `want`, and every entry point here honours that first.
pub struct PanelSink {
    fbdev: FbdevSink,
    kms: Option<crate::kms::KmsSink>,
    /// Monitors besides the main one, for a guest that has several screens.
    /// They follow the main one: no main picture, nothing here either.
    extra: Vec<Option<crate::kms::KmsSink>>,
    /// What is where, the main one first. Empty if we were never told.
    panels: Vec<Option<crate::kms::Panel>>,
    log: std::rc::Rc<dyn Fn(&str)>,
    /// Guest pixel format, noted from `present_dbuf` (the CPU-shaped
    /// `present` does not carry it); the KMS-copy tier needs it for ADDFB2.
    last_fourcc: u32,
}

impl PanelSink {
    pub fn open(
        target_vt: i32,
        want: std::sync::Arc<std::sync::atomic::AtomicBool>,
        log: impl Fn(&str) + Clone + 'static,
    ) -> std::io::Result<Self> {
        Self::with(target_vt, want, crate::kms::KmsSink::open(Box::new(log.clone())), log)
    }

    /// On this monitor; see [`Self::set_panels`] for more.
    pub fn open_panel(
        target_vt: i32,
        want: std::sync::Arc<std::sync::atomic::AtomicBool>,
        main: &crate::kms::Panel,
        log: impl Fn(&str) + Clone + 'static,
    ) -> std::io::Result<Self> {
        let kms = crate::kms::KmsSink::open_panel(main, &[], Box::new(log.clone()));
        let mut sink = Self::with(target_vt, want, kms, log)?;
        sink.panels = vec![Some(main.clone())];
        Ok(sink)
    }

    /// The monitors are now these, screen 0 first. Those that did not change
    /// are not touched.
    pub fn set_panels(&mut self, panels: &[Option<crate::kms::Panel>]) {
        let old = std::mem::replace(&mut self.panels, panels.to_vec());
        self.extra.resize_with(panels.len().max(1) - 1, || None);
        let changed: Vec<usize> = (0..panels.len()).filter(|i| old.get(*i).unwrap_or(&None) != &panels[*i]).collect();
        // First let go of what is gone, so that its hardware can be used again.
        for i in changed.iter().filter(|i| **i > 0) { self.extra[i - 1] = None; }
        for i in changed {
            let Some(p) = &panels[i] else {
                // The main one's place in the machinery stays, showing nothing.
                (self.log)(&format!("screen {i}: monitor unplugged"));
                continue;
            };
            let (log, name) = (self.log.clone(), p.name.clone());
            let named = Box::new(move |l: &str| log(&format!("{name}: {l}")));
            let beside: Vec<_> = self.kms.iter().chain(self.extra.iter().flatten()).collect();
            if beside.is_empty() { continue; } // no KMS here at all
            match crate::kms::KmsSink::open_panel(p, &beside, named) {
                Ok(k) if i == 0 => {
                    let mut k = k;
                    k.become_main();
                    self.kms = Some(k);
                }
                Ok(k) => self.extra[i - 1] = Some(k),
                Err(e) => (self.log)(&format!("{}: stays dark: {e}", p.name)),
            }
        }
    }

    /// Can `screen` show anything? The guest should not think it has a
    /// monitor where it has not.
    pub fn usable(&self, screen: usize) -> bool {
        self.panels.get(screen).is_some_and(Option::is_some) && match screen.checked_sub(1) {
            None => true, // there is always the CPU path
            Some(i) => self.kms_active() && self.extra.get(i).and_then(Option::as_ref).is_some_and(|k| !k.copy_failed()),
        }
    }

    fn with(
        target_vt: i32,
        want: std::sync::Arc<std::sync::atomic::AtomicBool>,
        kms: Result<crate::kms::KmsSink, String>,
        log: impl Fn(&str) + 'static,
    ) -> std::io::Result<Self> {
        let fbdev = FbdevSink::open(target_vt, want)?;
        let kms = kms.inspect_err(|e| {
            log(&format!("KMS unavailable ({e}); CPU fbdev path"));
            log(&crate::kms::Tier::CpuScale.describe());
        }).ok();
        Ok(PanelSink { fbdev, kms, extra: Vec::new(), panels: Vec::new(), log: std::rc::Rc::new(log), last_fourcc: crate::kms::DRM_FORMAT_XRGB8888 })
    }

    /// See [`FbdevSink::arm_escape`].
    pub fn arm_escape(&mut self, keyboards: usize) {
        self.fbdev.arm_escape(keyboards);
    }

    /// Zero-copy has not been given up on.
    fn kms_live(&self) -> bool {
        self.kms.as_ref().is_some_and(|k| !k.failed())
    }

    /// Zero-copy is out but the KMS-copy tier is usable.
    fn kms_copy_live(&self) -> bool {
        self.kms.as_ref().is_some_and(|k| k.copy_live())
    }

    /// Either KMS tier owns the panel (so `tick` runs the KMS possession rules).
    fn kms_active(&self) -> bool {
        self.kms_live() || self.kms_copy_live()
    }

    fn sink(&mut self, screen: usize) -> Option<&mut crate::kms::KmsSink> {
        match screen.checked_sub(1) {
            None => self.kms.as_mut(),
            Some(i) => self.extra.get_mut(i)?.as_mut(),
        }
    }

    /// For a guest that says what it changed (virtio-gpu): `src` is the whole
    /// frame of `screen`, `dirty` the part to update.
    #[allow(clippy::too_many_arguments)] // a frame and where it goes
    pub fn present_region(&mut self, screen: usize, src: &[u8], stride: usize, w: u32, h: u32, fourcc: u32, dirty: crate::kms::Region) {
        if screen > 0 {
            // If it fails it stays dark; the main monitor is not affected.
            if self.kms_active() && self.sink(screen).is_some_and(|k| !k.copy_failed()) {
                let on_panel = self.kms_gate();
                if let Some(k) = self.sink(screen) {
                    k.rule_out_zero_copy("this guest's frames come from its own memory");
                    k.present_region(src, stride, w, h, fourcc, dirty, on_panel);
                }
            }
            return;
        }
        // Zero-copy needs grant references, which this guest has none of.
        if let Some(k) = &mut self.kms { k.rule_out_zero_copy("this guest's frames come from its own memory"); }
        if self.kms_copy_live() {
            let on_panel = self.kms_gate();
            if self.kms.as_mut().is_some_and(|k| k.present_region(src, stride, w, h, fourcc, dirty, on_panel)) {
                return;
            }
        }
        // As in `present`: the last tier takes whole frames.
        self.release_kms();
        self.fbdev.present(src, stride, w, h);
    }

    pub fn blank(&mut self, screen: usize) {
        if let Some(k) = self.sink(screen) { k.blank(); }
    }

    pub fn set_cursor(&mut self, screen: usize, argb: Option<&[u8]>) {
        if let Some(k) = self.sink(screen) { k.set_cursor(argb); }
    }

    /// On the main monitor. See [`crate::kms::ZeroCopy::set_note`].
    pub fn set_note(&mut self, note: Option<crate::note::Note>) {
        if let Some(k) = &mut self.kms { k.set_note(note); }
    }

    /// The panel shows the guest now.
    pub fn is_shown(&self) -> bool { self.fbdev.holding && self.wanted() }

    pub fn move_cursor(&mut self, screen: usize, x: i32, y: i32) {
        if let Some(k) = self.sink(screen) { k.move_cursor(x, y); }
    }

    fn release_kms(&mut self) {
        for k in self.extra.iter_mut().flatten() { k.release(); }
        if let Some(k) = &mut self.kms { k.release(); }
    }

    fn wanted(&self) -> bool {
        crate::front::pass(&self.fbdev.want).is_some()
    }

    /// KMS first (drop master, restore CRTC), then the VT dance.
    fn release_all(&mut self) {
        self.release_kms();
        self.fbdev.release_panel();
    }

    /// FbdevSink's possession rules, applied before any KMS tier acts.
    /// True = the panel is held, wanted and still ours: KMS may paint now.
    /// False = paint nothing (not wanted / VT lost / takeover refused).
    fn kms_gate(&mut self) -> bool {
        if !self.wanted() {
            self.release_all();
            return false;
        }
        if self.fbdev.holding && !self.fbdev.still_own_vt() {
            eprintln!(
                "    [presenter] VT{} lost to tty{} -- not painting over it; \
                 panel released (SIGUSR1 re-takes)",
                self.fbdev.target_vt, active_vt().unwrap_or(-1));
            self.release_kms();
            self.fbdev.lose();
            self.fbdev.want.store(false, std::sync::atomic::Ordering::Relaxed);
            return false;
        }
        self.fbdev.take_panel();
        self.fbdev.holding && self.fbdev.still_own_vt()
    }
}

impl Sink for PanelSink {
    fn present(&mut self, src: &[u8], src_stride: usize, width: u32, height: u32) {
        // Middle tier: zero-copy is out, DRM still works -> one memcpy into a
        // dumb buffer and a hardware-scaled flip, instead of FbdevSink's CPU
        // 2x scale. Possession rules are FbdevSink's, via the gate.
        if self.kms_copy_live() {
            if !self.kms_gate() {
                return; // nothing to paint (kms_gate already released as needed)
            }
            let fourcc = self.last_fourcc;
            if self.kms.as_mut().is_some_and(|k| k.present_copy(src, src_stride, width, height, fourcc)) {
                return;
            }
            // present_copy failed (sticky, self-released): CPU path below.
        }
        // Last tier: make sure KMS is not holding the CRTC under fbdev's pwrite.
        if let Some(k) = &mut self.kms { k.release(); }
        self.fbdev.present(src, src_stride, width, height);
    }

    fn present_dbuf(&mut self, d: &DbufView) -> bool {
        self.last_fourcc = d.fourcc;
        if !self.kms_live() {
            return false;
        }
        if !self.kms_gate() {
            return true; // nothing to paint; do not burn CPU on a copy
        }
        // false (and already self-released) on failure -> next tier.
        self.kms.as_mut().is_some_and(|k| k.present(d))
    }

    fn release_dbuf(&mut self, cookie: u64) {
        if let Some(k) = &mut self.kms { k.detach(cookie); }
    }

    fn tick(&mut self) {
        if !self.kms_active() {
            self.fbdev.tick();
            return;
        }
        let want = self.wanted();
        if !want && self.fbdev.holding {
            self.release_all();
        } else if want && !self.fbdev.holding && self.kms.as_ref().is_some_and(|k| k.has_last()) {
            self.fbdev.take_panel();
            if self.fbdev.holding && self.fbdev.still_own_vt() {
                if let Some(k) = &mut self.kms { k.reshow(); }
                for k in self.extra.iter_mut().flatten().filter(|k| k.has_last()) { k.reshow(); }
            }
        }
    }
}

impl Drop for PanelSink {
    fn drop(&mut self) {
        // KMS gives the CRTC back before FbdevSink's Drop hands over the VT.
        self.release_all();
    }
}

/// Watch dom0's keyboard for the Super+Shift+Esc break-glass chord and
/// CLEAR `want` (release the panel back to the console — it does NOT quit;
/// the presenter keeps serving so the desktop survives, ruling 58b0d7e3).
///
/// Super+Shift+Esc, deliberately absurd: Ctrl+] was a real chord inside the
/// guest (telnet/screen escape) and the grabbed forwarder was stealing it
/// from the operator's own terminals. This is the ONLY key dom0 swallows.
///
/// Reads evdev WITHOUT EVIOCGRAB on purpose: grabbing would starve whatever
/// else needs keys, and an escape hatch must never be able to wedge the
/// keyboard it is protecting.
///
/// ALWAYS SPAWN THIS — unconditionally, even when the input forwarder is
/// also running. Trap incident #2 (2026-07-20, ruling 1b3c4cfa) cost the
/// operator a power cycle precisely because the watcher was spawned only
/// when forwarding was DISABLED: the forwarder was attempted, failed on a
/// missing vkbd device, and left zero escape hatch behind a seized panel.
/// The hatch must be the most INDEPENDENT component, never the most
/// dependent. Coexistence is safe by EVIOCGRAB semantics: while the
/// forwarder holds the grab this watcher is starved and the forwarder owns
/// the chord; if the forwarder never starts or dies, this watcher sees the
/// events and owns it. Both do the same idempotent `want=false`.
///
/// Watches EVERY keyboard-capable device, not just the first — dom0 may
/// have an internal PS/2 keyboard, a dock keyboard, or only one of them.
///
/// Returns the number of keyboards actually armed. ZERO means there is no
/// escape path, and the caller MUST NOT let the panel be seized
/// ("no escape, no takeover").
pub fn spawn_escape_watcher(
    want: std::sync::Arc<std::sync::atomic::AtomicBool>,
    log: impl Fn(&str) + Send + Clone + 'static,
) -> usize {
    let devs = keyboard_evdev_nodes();
    if devs.is_empty() {
        log("NO keyboard evdev found — Super+Shift+Esc unavailable; the panel \
             will NOT be taken (escape out-of-band: ssh root@dom0 \
             pkill -TERM rotten-apple)");
        return 0;
    }
    let mut armed = 0usize;
    for dev in devs {
        let Ok(file) = std::fs::File::open(&dev) else {
            log(&format!("cannot open {dev} — not watching it"));
            continue;
        };
        armed += 1;
        let want = want.clone();
        let log = log.clone();
        log(&format!("Super+Shift+Esc armed on {dev}"));
        std::thread::spawn(move || {
            let mut f = std::io::BufReader::new(file);
            let mut ev = [0u8; 24]; // struct input_event, 64-bit
            let (mut meta, mut shift) = (false, false);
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
                    125 | 126 => meta = value == 1,        // Meta_L / Meta_R
                    42 | 54 => shift = value == 1,         // Shift_L / Shift_R
                    1 if meta && shift && value == 1 => {  // Esc
                        log("Super+Shift+Esc — panel returns to the console \
                             (presenter keeps serving; SIGUSR1 re-takes)");
                        want.store(false, std::sync::atomic::Ordering::Relaxed);
                        // Keep watching: the chord works after a re-take.
                    }
                    _ => {}
                }
            }
        });
    }
    armed
}

/// Every keyboard-capable evdev node in /proc/bus/input/devices.
///
/// EV mask must carry the REP bit (autorepeat) — that is what separates a
/// real keyboard from a power button or lid switch, which also advertise
/// EV_KEY and would otherwise be "armed" while delivering no chord.
fn keyboard_evdev_nodes() -> Vec<String> {
    let mut out = Vec::new();
    let Ok(text) = std::fs::read_to_string("/proc/bus/input/devices") else {
        return out;
    };
    for block in text.split("\n\n") {
        let is_keyboard = block.lines().any(|l| {
            l.strip_prefix("B: EV=")
                .and_then(|m| u64::from_str_radix(m.trim(), 16).ok())
                // bit 0 SYN, 1 KEY, 20 REP — require KEY and REP.
                .is_some_and(|m| m & (1 << 1) != 0 && m & (1 << 20) != 0)
        });
        if !is_keyboard {
            continue;
        }
        for line in block.lines() {
            if let Some(h) = line.strip_prefix("H: Handlers=") {
                for tok in h.split_whitespace() {
                    if let Some(n) = tok.strip_prefix("event") {
                        out.push(format!("/dev/input/event{n}"));
                    }
                }
            }
        }
    }
    out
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

    // Wire trace: timestamped view of every request, flush decision and
    // doorbell, plus the raw ring header. rsp_event/in_cons move only when
    // the GUEST's irq handlers run — the trace shows whether our notifies
    // ever land (metal 2026-07-19: fb_create -110 while every FB_ATTACH
    // was processed and answered on time; which side went deaf?). Still
    // valuable — this is turned DOWN, not deleted.
    //
    // DEFAULT OFF (metal 2026-07-21: measured ~24 MB/hour with an active
    // desktop, unconditional and forever — ~3h to ENOSPC on a 78 MB-free
    // state volume, and ENOSPC there is not just lost logs: a failed
    // `.promoted` marker write is corrupted STATE). Gate by an env var,
    // not a CLI flag or a cmdline token: cockpit spawns the presenter via
    // a plain `sh -c "... presenter <domid> ... &"` that inherits its own
    // environment untouched, so a var flows through with ZERO changes to
    // that spawn command — no new plumbing for cockpit to decide when to
    // pass a flag down. A cmdline token (the rotten_apple.* family /init
    // parses from /proc/cmdline) is fixed at boot; this trace is for the
    // moment the ring already looks wedged, which is exactly when a
    // reboot-to-enable would lose the state you wanted to see. Toggle it
    // live from the [!] break-glass shell: kill the running presenter,
    // then `ROTTEN_APPLE_PRESENTER_TRACE=1 setsid rotten-apple presenter
    // <domid> >>/var/lib/rotten-apple/log/presenter.log 2>&1 &` — no
    // rebuild, no reboot, no cockpit restart.
    //
    // The check happens ONCE here, not inside the closure: `trace(&format!(...))`
    // at each call site would format the string BEFORE trace() ever runs
    // (Rust evaluates call arguments eagerly), so an `if` inside trace's
    // own body cannot make a disabled trace cheap — every call site below
    // guards the format! itself with `if trace_enabled`.
    let t0 = std::time::Instant::now();
    let trace_enabled = std::env::var_os("ROTTEN_APPLE_PRESENTER_TRACE").is_some();
    let trace = |m: &str| log(&format!("[{:>9.3}] {m}", t0.elapsed().as_secs_f64()));
    let mut idle_beats: u32 = 0;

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
                if trace_enabled { trace(&format!("wake port={port}")); }
                idle_beats = 0;
            } else {
                idle_beats += 1;
                if trace_enabled && idle_beats.is_multiple_of(25) {
                    let (rp, re, sp, se) = ring.snap();
                    trace(&format!(
                        "idle hdr req_prod={rp} req_event={re} rsp_prod={sp} \
                         rsp_event={se} req_cons={} flips={flips} \
                         evt_in_prod={} evt_in_cons={}",
                        ring.req_cons, event_ring.in_prod, event_ring.in_cons()
                    ));
                }
            }

            // Possession heartbeat: honor release/re-take even when the
            // guest is idle and no frame will carry the decision.
            sink.tick();

            // Frontend closing? (state 5/6) → stop.
            if let Some(s) = xs.read(&format!("{fe_dir}/state"))
                && matches!(s.trim(), "5" | "6")
            {
                log("frontend closing — stopping");
                return Ok(());
            }

            let mut produced = false;
            let mut present_after = false;
            let mut flip_ids: Vec<u64> = Vec::new();

            // Drain until the ring is empty AND the doorbell is re-armed —
            // the arm closes the race where a request lands between the
            // last next_request() and the req_event write (it would
            // otherwise sit unannounced until the poll timeout).
            loop {
            while let Some(pkt) = ring.next_request() {
                let (id, req) = parse_req(&pkt);
                if trace_enabled { trace(&format!("req id={id} op={:#04x}", pkt[2])); }
                match req {
                    Req::DbufCreate {
                        dbuf_cookie, width: _, height, bpp: _, buffer_sz, flags: _,
                        gref_directory, data_ofs,
                    } => {
                        match map_dbuf(gt, domid, gref_directory, buffer_sz) {
                            Ok((va, num_pages, grefs)) => {
                                dbufs.push(Dbuf {
                                    cookie: dbuf_cookie, va, num_pages, buffer_sz,
                                    data_ofs, height, domid, grefs,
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
                            sink.release_dbuf(d.cookie);
                            unsafe { xengnttab_unmap(gt, d.va, d.num_pages) };
                        }
                        ring.push_response(&make_resp(id, OP_DBUF_DESTROY, 0, None));
                        produced = true;
                    }
                    Req::FbAttach { dbuf_cookie, fb_cookie, width, height, pixel_format } => {
                        // A dbuf we never saw created belongs to a PREVIOUS
                        // backend's lifetime: its grant directory arrived in
                        // a DBUF_CREATE this process never read, so its pages
                        // are unmappable and nothing can be painted from it.
                        //
                        // Accept anyway. Refusing (-EINVAL) was tried on
                        // metal and is worse: drm_xen_front caches the dbuf
                        // and retries the same attach every 200ms forever
                        // rather than recreating it. Only the compositor
                        // building fresh buffers recovers this, so accepting
                        // keeps the guest quiet and healthy until it does —
                        // hence the operational rule that the presenter
                        // starts BEFORE the compositor (2026-07-19).
                        let known = dbufs.iter().any(|d| d.cookie == dbuf_cookie);
                        fbs.push(Fb { cookie: fb_cookie, dbuf_cookie, width, height, pixel_format });
                        ring.push_response(&make_resp(id, OP_FB_ATTACH, 0, None));
                        produced = true;
                        if !known {
                            // The instruction is DE-INDEPENDENT on purpose.
                            // It used to read `systemctl restart gdm3`,
                            // which is correct only on GNOME/Ubuntu: a KDE
                            // guest runs sddm, XFCE lightdm, sway greetd.
                            // The one moment anyone reads this line is the
                            // moment their screen is blank, and a wrong
                            // SPECIFIC instruction is worse than a correct
                            // general one — it sends someone already blind
                            // to a unit that does not exist on their box.
                            //
                            // `display-manager.service` is the alias every
                            // distro links to its real DM, and systemd
                            // resolves it for start/stop/restart. (Only
                            // `mask` refuses to act through that symlink,
                            // which is why boot_mode masks the CANONICAL
                            // unit instead — same alias, different verb,
                            // different requirement.)
                            //
                            // The presenter runs in dom0 and cannot ask the
                            // GUEST's systemd what its DM is, so deriving a
                            // concrete name here is not available. The alias
                            // is what makes one sentence correct everywhere.
                            //
                            // ...FOR GUESTS THAT HAVE A DISPLAY MANAGER AT
                            // ALL, which is the boundary the gdm3 fix never
                            // questioned (Ptah VIII, ruling 2c4d4d72). It
                            // generalised from ONE display manager to ANY
                            // display manager and stopped there. A guest
                            // running sway/Hyprland/cage from a getty
                            // autologin, `startx` from a TTY, or a user-level
                            // unit has no `display-manager.service`, and
                            // systemd answers `LoadState=not-found` /
                            // "Unit display-manager.service could not be
                            // found." — measured.
                            //
                            // So the harm criterion three lines up STILL
                            // APPLIED: "a wrong SPECIFIC instruction ... sends
                            // someone already blind to a unit that does not
                            // exist on their box." Only the reason changed.
                            // And the comment's own example list names `sway
                            // greetd` — sway being among the desktops most
                            // often launched with NO display manager at all,
                            // so it cited the very population its commonest
                            // configuration excluded.
                            //
                            // THE GENERAL LESSON, worth more than this fix:
                            // at every allowlist -> derivation fix, ask
                            // WHETHER THE DERIVED ANSWER HAS A ZERO CASE.
                            // This is the third instance today of a fix that
                            // generalised across a category's members and left
                            // the category's own boundary unexamined
                            // (key_bridge's PAM names, boot_mode's DM
                            // allowlist, this). All three had a zero case;
                            // none of the three fixes considered it.
                            //
                            // Since dom0 cannot interrogate the guest, the
                            // sentence must COVER both cases rather than pick
                            // a better one. Two branches, no guessing.
                            log(&format!(
                                "FB_ATTACH fb={fb_cookie:#x} references a dbuf from \
                                 before this presenter started — cannot paint it. \
                                 The guest's compositor must build fresh buffers. \
                                 INSIDE THE GUEST: if it uses a display manager, \
                                 run `systemctl restart display-manager.service` \
                                 (that alias resolves to whichever it runs — gdm, \
                                 sddm, lightdm, greetd). If it has NO display \
                                 manager — sway, Hyprland or cage started from a \
                                 TTY, `startx`, or a user unit — that command will \
                                 report \"Unit ... could not be found\"; instead log \
                                 out of the desktop session and back in, or restart \
                                 the compositor itself."));
                        } else {
                            // Compositors re-attach framebuffers on every flip:
                            // logged unthrottled this wrote a line per frame to
                            // the state volume (18k lines in 25 min, metal
                            // 2026-11-16). The first few show the setup; after
                            // that, a heartbeat.
                            static ATTACHES: std::sync::atomic::AtomicU64 =
                                std::sync::atomic::AtomicU64::new(0);
                            let n = ATTACHES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if n < 8 || n % 5000 == 0 {
                                log(&format!(
                                    "FB_ATTACH #{n} fb={fb_cookie:#x} dbuf={dbuf_cookie:#x} \
                                     {width}x{height} fourcc={:?}",
                                    std::str::from_utf8(&pixel_format.to_le_bytes())
                                        .unwrap_or("?")));
                            }
                        }
                    }
                    Req::FbDetach { fb_cookie } => {
                        if let Some(f) = fbs.iter().find(|f| f.cookie == fb_cookie) {
                            sink.release_dbuf(f.dbuf_cookie);
                        }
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
                        flip_ids.push(fb_cookie);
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
            if !ring.arm_req_notify() {
                break;
            }
            }

            // ANSWER FIRST, PAINT SECOND. The blit is the slowest thing in
            // this loop — at 2x into a 4K panel it writes ~37 MB into
            // uncached framebuffer memory — and the frontend gives a
            // request only 3 seconds before it gives up (metal 2026-07-19:
            // `fb_create ... Back failed to attach FB: -110`, three frames
            // on the panel and then a stall). Request latency must never
            // include our painting time.
            if produced {
                let notify = ring.flush_responses();
                if trace_enabled {
                    let (rp, re, sp, se) = ring.snap();
                    trace(&format!(
                        "flush notify={notify} hdr req_prod={rp} req_event={re} \
                         rsp_prod={sp} rsp_event={se} req_cons={}",
                        ring.req_cons
                    ));
                }
                if notify {
                    unsafe { xenevtchn_notify(ev, req_port as c_uint) };
                }
            }

            if present_after && let Some(fbc) = active_fb {
                let pt = std::time::Instant::now();
                present_fb(&mut sink, &fbs, &dbufs, fbc);
                flips += 1;
                if trace_enabled {
                    trace(&format!(
                        "present #{flips} fb={fbc:#x} blit={}ms",
                        pt.elapsed().as_millis()
                    ));
                }
            }
            // Post flip-completion events and kick the evt channel.
            if !flip_ids.is_empty() {
                for fbc in &flip_ids {
                    let eid = event_ring.in_prod as u16;
                    event_ring.post_pg_flip(*fbc);
                    if trace_enabled {
                        trace(&format!(
                            "evt pg_flip id={eid} fb={fbc:#x} in_prod={} in_cons={}",
                            event_ring.in_prod, event_ring.in_cons()
                        ));
                    }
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
    // Zero-copy first: a sink that can scan the grant pages out directly
    // never needs the mapped bytes. false = fall back to the CPU path.
    let view = DbufView {
        domid: dbuf.domid, cookie: dbuf.cookie, grefs: &dbuf.grefs,
        width: fb.width, height: fb.height, stride: stride as u32,
        fourcc: fb.pixel_format, data_ofs: dbuf.data_ofs,
    };
    if sink.present_dbuf(&view) {
        return;
    }
    sink.present(src, stride, fb.width, fb.height);
}

/// Walk the frontend's page directory and grant-map every buffer page into
/// one contiguous view. `be-alloc=0`, so the directory arrives pre-filled.
fn map_dbuf(
    gt: *mut GnttabHandle,
    domid: u32,
    gref_directory: u32,
    buffer_sz: u32,
) -> Result<(*mut c_void, u32, Vec<u32>), String> {
    // A zero/absurd size means we decoded a slot that is not a live request
    // (stale ring content, or a frontend bug). Refuse it here rather than
    // handing count=0 to the hypervisor.
    if buffer_sz == 0 {
        return Err("DBUF_CREATE with buffer_sz=0 — refusing (stale ring slot?)".into());
    }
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
    Ok((va, num_pages, grefs))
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
    fn release_never_hands_the_panel_back_to_our_own_vt() {
        assert_eq!(return_vt(1, 2), 1, "normal: back where we came from");
        assert_eq!(return_vt(3, 2), 3);
        assert_eq!(return_vt(2, 2), 1, "started on our own VT: go to the cockpit's tty1");
        assert_eq!(return_vt(0, 2), 1, "VT_GETSTATE failed: tty1");
    }

    #[test]
    fn integer_scale_doubles_a_half_panel_guest_and_never_fractionally() {
        // The whole reason the guest runs at 1920x1200: exactly 2x into
        // the operator's 3840x2400 panel, so every pixel is a clean 2x2.
        assert_eq!(integer_scale(1920, 1200, 3840, 2400), 2);
        // A guest already at panel size is 1:1, not magnified.
        assert_eq!(integer_scale(3840, 2400, 3840, 2400), 1);
        // Odd ratios floor to whole numbers — never fractional blur.
        assert_eq!(integer_scale(1600, 1000, 3840, 2400), 2);
        assert_eq!(integer_scale(1280, 800, 3840, 2400), 3);
        // A guest LARGER than the panel is clamped to 1 (clipped, not shrunk).
        assert_eq!(integer_scale(5120, 2880, 3840, 2400), 1);
        // Degenerate input must not divide by zero.
        assert_eq!(integer_scale(0, 0, 3840, 2400), 1);
    }

    #[test]
    fn expand_row_doubles_every_pixel_for_a_2x_scale() {
        // 2 source pixels (red, green in BGRA) -> 4 output pixels RRGG.
        let src = [0, 0, 255, 255,  0, 255, 0, 255];
        let mut out = [0u8; 16];
        expand_row(&src, &mut out, 2, 2);
        assert_eq!(&out[0..4], &[0, 0, 255, 255], "px0 copy 1");
        assert_eq!(&out[4..8], &[0, 0, 255, 255], "px0 copy 2");
        assert_eq!(&out[8..12], &[0, 255, 0, 255], "px1 copy 1");
        assert_eq!(&out[12..16], &[0, 255, 0, 255], "px1 copy 2");
        // scale 1 is a straight copy.
        let mut one = [0u8; 8];
        expand_row(&src, &mut one, 2, 1);
        assert_eq!(one, src);
    }

    #[test]
    fn scale_band_magnifies_rows_and_columns_together() {
        // A 2x2 source, 2x scale -> 4x4 output where each source pixel is
        // a 2x2 block. This is the exact transform a band worker applies.
        // Source rows: [A B] / [C D], stride 8 bytes.
        let a = [1, 1, 1, 1]; let b = [2, 2, 2, 2];
        let c = [3, 3, 3, 3]; let d = [4, 4, 4, 4];
        let mut src = Vec::new();
        src.extend_from_slice(&a); src.extend_from_slice(&b);
        src.extend_from_slice(&c); src.extend_from_slice(&d);
        // Whole 2-row band, scale 2: out is 4 rows x (2*2*4)=16 bytes = 64.
        let mut out = vec![0u8; 64];
        scale_band(&src, 8, 2, 2, 0, 2, &mut out);
        let row = |r: usize| &out[r * 16..r * 16 + 16];
        // Rows 0 and 1 are both [A A B B]; rows 2 and 3 both [C C D D].
        assert_eq!(row(0), &[1,1,1,1, 1,1,1,1, 2,2,2,2, 2,2,2,2]);
        assert_eq!(row(1), row(0), "each source row emits `scale` copies");
        assert_eq!(row(2), &[3,3,3,3, 3,3,3,3, 4,4,4,4, 4,4,4,4]);
        assert_eq!(row(3), row(2));
        // A sub-band (row 1 only) lands at the buffer start, not offset —
        // the worker's buffer is band-local, the fb offset is applied at write.
        let mut sub = vec![0u8; 32];
        scale_band(&src, 8, 2, 2, 1, 2, &mut sub);
        assert_eq!(&sub[0..16], &[3,3,3,3, 3,3,3,3, 4,4,4,4, 4,4,4,4]);
    }

    #[test]
    fn ring_resyncs_to_a_live_guests_indices_not_zero() {
        // A ring page mid-conversation: the frontend has produced 500
        // requests and a previous backend answered all of them.
        let mut page = vec![0u8; PAGE];
        page[0..4].copy_from_slice(&500u32.to_le_bytes()); // req_prod
        page[8..12].copy_from_slice(&500u32.to_le_bytes()); // rsp_prod
        let ring = Ring::new(page.as_mut_ptr());
        // Starting at 0 would replay 500 ancient slots as new requests.
        assert_eq!(ring.req_cons, 500);
        assert_eq!(ring.rsp_prod_pvt, 500);
        // A genuinely fresh device still starts at zero.
        let mut fresh = vec![0u8; PAGE];
        let ring = Ring::new(fresh.as_mut_ptr());
        assert_eq!(ring.req_cons, 0);
        assert_eq!(ring.rsp_prod_pvt, 0);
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
            buffer_sz: 32, data_ofs: 0, height: 2, domid: 1, grefs: vec![],
        }];
        let fbs = vec![Fb { cookie: 200, dbuf_cookie: 100, width: 4, height: 2, pixel_format: 0 }];
        let mut sink = RecordSink { frames: Vec::new() };
        present_fb(&mut sink, &fbs, &dbufs, 200);
        assert_eq!(sink.frames, vec![(16, 4, 2, 0xAB)]);
        // Unknown fb cookie → no present, no panic.
        present_fb(&mut sink, &fbs, &dbufs, 999);
        assert_eq!(sink.frames.len(), 1);
    }
}
