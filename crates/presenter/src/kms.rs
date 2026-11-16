//! Zero-copy KMS scanout for the displif presenter.
//!
//! # Why
//! The operator wants several guests at once, so no guest may own a GPU:
//! dom0 keeps the Intel iGPU and scans each guest's framebuffer out itself.
//! The CPU path (`FbdevSink`) grant-maps the guest buffer, 2x-expands it and
//! pwrites ~37 MB per frame to `/dev/fb0`, which pinned dom0's CPU on metal.
//! This module instead exports the guest's grant pages as a dma-buf
//! (`gntdev`), imports that into i915 (PRIME), wraps it in a framebuffer
//! (ADDFB2) and puts it on the primary plane with HARDWARE scaling: no
//! per-frame copy, no CPU scaling. Foreign-page scanout under a PV dom0 is
//! UNPROVEN on hardware, so every step is guarded and the first error
//! disables the path for the rest of the process; the CPU path (the caller
//! falls back to `FbdevSink`) is mandatory, not optional.
//!
//! # Shape
//! * Pure helpers (rects, 16.16, fourcc, ioctl numbers) - unit tested.
//! * [`KmsOps`] - the five device operations the pipeline needs.
//! * [`ZeroCopy`] - the pure state machine (cookie->fb cache, sticky
//!   `failed`) over any `KmsOps`; tested with a fake.
//! * [`DrmDevice`] - the real `KmsOps` over raw `libc::ioctl` (no `drm`
//!   crate: it is not in the offline registry, and raw structs are small).
//!   Struct layouts and request numbers are transcribed from
//!   `/usr/include/drm/drm.h`, `drm_mode.h`, `drm_fourcc.h` and
//!   `/usr/include/xen/gntdev.h`, and checked in tests against values
//!   printed by a C program compiled against those headers.
//!
//! Possession (VT switch, `want`, escape-armed rule) is NOT here: it lives in
//! `displif_backend::PanelSink`, which drives [`ZeroCopy::present`] /
//! [`ZeroCopy::reshow`] / [`ZeroCopy::release`] around `FbdevSink`'s own VT
//! discipline so both paths obey one set of rules.
//!
//! # Atomic vs legacy
//! ATOMIC (`DRM_IOCTL_MODE_ATOMIC`): the plane's FB_ID, SRC_* (16.16) and
//! CRTC_* are set in one commit, which is the only way to say "scale this
//! plane" and swap its fb together. The first commit after taking the panel
//! also carries the modeset (connector CRTC_ID, CRTC MODE_ID + ACTIVE) with
//! ALLOW_MODESET; later frames are plane-only. Restoring on release uses the
//! legacy SETCRTC with the CRTC state saved at takeover (the atomic client
//! cap does not disable legacy ioctls).

use std::collections::HashMap;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::raw::c_ulong;

use crate::displif_backend::{integer_scale, DbufView};

// ------------------------------------------------------------- pure helpers

/// DRM fourcc XRGB8888 ('XR24'), drm_fourcc.h.
pub const DRM_FORMAT_XRGB8888: u32 = 0x3432_5258;
/// DRM fourcc ARGB8888 ('AR24'), drm_fourcc.h.
pub const DRM_FORMAT_ARGB8888: u32 = 0x3432_5241;
/// DRM_FORMAT_MOD_LINEAR (drm_fourcc.h: fourcc_mod_code(NONE, 0)).
pub const DRM_FORMAT_MOD_LINEAR: u64 = 0;

/// Map the displif `pixel_format` to a DRM format. displif carries DRM fourcc
/// codes verbatim (the FB_ATTACH log prints them as ASCII, e.g. "XR24"), so
/// the mapping is an allow-list: only the two 32-bit formats the scaler path
/// is meant for. Anything else returns `None` and disables zero-copy.
pub fn drm_format_for(pixel_format: u32) -> Option<u32> {
    match pixel_format {
        DRM_FORMAT_XRGB8888 | DRM_FORMAT_ARGB8888 => Some(pixel_format),
        _ => None,
    }
}

/// Source rect for the plane in 16.16 fixed point (x, y, w, h): the whole
/// buffer, as drm_mode_set_plane / the SRC_* properties expect.
pub fn src_rect_16_16(w: u32, h: u32) -> (u64, u64, u64, u64) {
    (0, 0, (w as u64) << 16, (h as u64) << 16)
}

/// Destination rect on the CRTC (x, y, w, h): the largest integer multiple
/// of the buffer that fits the mode, centred. Reuses `integer_scale`, so a
/// 1920x1200 guest in a 3840x2400 mode is 0,0 3840x2400. A buffer larger than
/// the mode is clamped to the mode (the plane scaler shrinks it).
pub fn dst_rect(w: u32, h: u32, mode_w: u32, mode_h: u32) -> (i32, i32, u32, u32) {
    let s = integer_scale(w, h, mode_w, mode_h);
    let dw = (w.saturating_mul(s)).min(mode_w);
    let dh = (h.saturating_mul(s)).min(mode_h);
    (((mode_w - dw) / 2) as i32, ((mode_h - dh) / 2) as i32, dw, dh)
}

// ------------------------------------------------------- ioctl numbers/layout

const fn ioc(dir: u32, ty: u8, nr: u32, size: usize) -> c_ulong {
    ((dir << 30) | ((size as u32) << 16) | ((ty as u32) << 8) | nr) as c_ulong
}
const fn drm_iowr(nr: u32, size: usize) -> c_ulong { ioc(3, b'd', nr, size) }

/// linux/include/uapi/xen/gntdev.h (installed: /usr/include/xen/gntdev.h):
/// `_IOC(_IOC_NONE, 'G', 9, sizeof(struct ioctl_gntdev_dmabuf_exp_from_refs))`.
/// NOTE the header order is {flags, count, fd, domid, refs[1]} (fd BEFORE
/// domid), which is what is used here.
pub const GNTDEV_HDR_U32S: usize = 4; // flags, count, fd, domid; refs follow
pub const IOCTL_GNTDEV_DMABUF_EXP_FROM_REFS: c_ulong =
    ioc(0, b'G', 9, (GNTDEV_HDR_U32S + 1) * 4);

// drm.h
const DRM_IOCTL_SET_MASTER: c_ulong = ioc(0, b'd', 0x1E, 0);
const DRM_IOCTL_DROP_MASTER: c_ulong = ioc(0, b'd', 0x1F, 0);
const DRM_IOCTL_GEM_CLOSE: c_ulong = ioc(1, b'd', 0x09, 8);
const DRM_IOCTL_SET_CLIENT_CAP: c_ulong = ioc(1, b'd', 0x0D, 16);
const DRM_IOCTL_PRIME_FD_TO_HANDLE: c_ulong = drm_iowr(0x2E, 12);
// drm.h (DRM_IOCTL_BASE 'd', DRM_COMMAND_BASE-independent mode ioctls)
const DRM_IOCTL_MODE_GETRESOURCES: c_ulong = drm_iowr(0xA0, 64);
const DRM_IOCTL_MODE_GETCRTC: c_ulong = drm_iowr(0xA1, 104);
const DRM_IOCTL_MODE_SETCRTC: c_ulong = drm_iowr(0xA2, 104);
const DRM_IOCTL_MODE_GETENCODER: c_ulong = drm_iowr(0xA6, 20);
const DRM_IOCTL_MODE_GETCONNECTOR: c_ulong = drm_iowr(0xA7, 80);
const DRM_IOCTL_MODE_GETPROPERTY: c_ulong = drm_iowr(0xAA, 64);
const DRM_IOCTL_MODE_RMFB: c_ulong = drm_iowr(0xAF, 4);
const DRM_IOCTL_MODE_GETPLANERESOURCES: c_ulong = drm_iowr(0xB5, 16);
const DRM_IOCTL_MODE_GETPLANE: c_ulong = drm_iowr(0xB6, 32);
const DRM_IOCTL_MODE_ADDFB2: c_ulong = drm_iowr(0xB8, 104);
const DRM_IOCTL_MODE_OBJ_GETPROPERTIES: c_ulong = drm_iowr(0xB9, 32);
const DRM_IOCTL_MODE_ATOMIC: c_ulong = drm_iowr(0xBC, 56);
const DRM_IOCTL_MODE_CREATEPROPBLOB: c_ulong = drm_iowr(0xBD, 16);
const DRM_IOCTL_MODE_DESTROYPROPBLOB: c_ulong = drm_iowr(0xBE, 4);

const DRM_CLIENT_CAP_UNIVERSAL_PLANES: u64 = 2;
const DRM_CLIENT_CAP_ATOMIC: u64 = 3;
const DRM_MODE_FB_MODIFIERS: u32 = 2;
const DRM_MODE_ATOMIC_ALLOW_MODESET: u32 = 0x400;
const DRM_MODE_OBJECT_CRTC: u32 = 0xcccc_cccc;
const DRM_MODE_OBJECT_CONNECTOR: u32 = 0xc0c0_c0c0;
const DRM_MODE_OBJECT_PLANE: u32 = 0xeeee_eeee;
const DRM_MODE_CONNECTOR_EDP: u32 = 14;
const DRM_MODE_CONNECTED: u32 = 1;
const DRM_MODE_TYPE_PREFERRED: u32 = 1 << 3;
/// The plane "type" property value for a primary plane (enum Overlay=0,
/// Primary=1, Cursor=2; drm_mode.h / drm_plane.c).
const DRM_PLANE_TYPE_PRIMARY: u64 = 1;

#[repr(C)] #[derive(Default)]
struct CardRes {
    fb_id_ptr: u64, crtc_id_ptr: u64, connector_id_ptr: u64, encoder_id_ptr: u64,
    count_fbs: u32, count_crtcs: u32, count_connectors: u32, count_encoders: u32,
    min_width: u32, max_width: u32, min_height: u32, max_height: u32,
}
#[repr(C)] #[derive(Clone, Copy)]
struct ModeInfo {
    clock: u32,
    hdisplay: u16, hsync_start: u16, hsync_end: u16, htotal: u16, hskew: u16,
    vdisplay: u16, vsync_start: u16, vsync_end: u16, vtotal: u16, vscan: u16,
    vrefresh: u32, flags: u32, type_: u32, name: [u8; 32],
}
#[repr(C)]
struct CrtcCmd {
    set_connectors_ptr: u64, count_connectors: u32, crtc_id: u32, fb_id: u32,
    x: u32, y: u32, gamma_size: u32, mode_valid: u32, mode: ModeInfo,
}
#[repr(C)] #[derive(Default)]
struct GetEncoder { encoder_id: u32, encoder_type: u32, crtc_id: u32, possible_crtcs: u32, possible_clones: u32 }
#[repr(C)] #[derive(Default)]
struct GetConnector {
    encoders_ptr: u64, modes_ptr: u64, props_ptr: u64, prop_values_ptr: u64,
    count_modes: u32, count_props: u32, count_encoders: u32,
    encoder_id: u32, connector_id: u32, connector_type: u32, connector_type_id: u32,
    connection: u32, mm_width: u32, mm_height: u32, subpixel: u32, pad: u32,
}
#[repr(C)] #[derive(Default)]
struct GetPlaneRes { plane_id_ptr: u64, count_planes: u32 }
#[repr(C)] #[derive(Default)]
struct GetPlane {
    plane_id: u32, crtc_id: u32, fb_id: u32, possible_crtcs: u32, gamma_size: u32,
    count_format_types: u32, format_type_ptr: u64,
}
#[repr(C)] #[derive(Default)]
struct FbCmd2 {
    fb_id: u32, width: u32, height: u32, pixel_format: u32, flags: u32,
    handles: [u32; 4], pitches: [u32; 4], offsets: [u32; 4], modifier: [u64; 4],
}
#[repr(C)] #[derive(Default)]
struct ObjGetProps { props_ptr: u64, prop_values_ptr: u64, count_props: u32, obj_id: u32, obj_type: u32 }
#[repr(C)]
struct GetProperty { values_ptr: u64, enum_blob_ptr: u64, prop_id: u32, flags: u32, name: [u8; 32], count_values: u32, count_enum_blobs: u32 }
#[repr(C)] #[derive(Default)]
struct AtomicCmd {
    flags: u32, count_objs: u32, objs_ptr: u64, count_props_ptr: u64,
    props_ptr: u64, prop_values_ptr: u64, reserved: u64, user_data: u64,
}
#[repr(C)] #[derive(Default)]
struct CreateBlob { data: u64, length: u32, blob_id: u32 }
#[repr(C)] #[derive(Default)]
struct PrimeHandle { handle: u32, flags: u32, fd: i32 }
#[repr(C)]
struct SetClientCap { capability: u64, value: u64 }

fn errno() -> i32 { std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO) }

/// drmIoctl semantics: retry EINTR/EAGAIN.
fn dioctl<T>(fd: RawFd, req: c_ulong, arg: &mut T) -> Result<(), i32> {
    loop {
        // Safety: `arg` is a live repr(C) struct matching `req`'s layout.
        let r = unsafe { libc::ioctl(fd, req as _, arg as *mut T) };
        if r == 0 { return Ok(()); }
        let e = errno();
        if e != libc::EINTR && e != libc::EAGAIN { return Err(e); }
    }
}
fn dioctl_none(fd: RawFd, req: c_ulong) -> Result<(), i32> {
    // Safety: argument-less ioctl.
    if unsafe { libc::ioctl(fd, req as _) } == 0 { Ok(()) } else { Err(errno()) }
}

// ----------------------------------------------------------- the abstraction

/// The device operations the pipeline needs. `Err(i32)` is an errno.
pub trait KmsOps {
    fn mode_size(&self) -> (u32, u32);
    /// Become DRM master and save the CRTC's current state for restore.
    fn acquire(&mut self) -> Result<(), i32>;
    /// Restore the saved CRTC state and drop master. Best effort.
    fn release(&mut self);
    /// gntdev dma-buf export of the guest's grant refs; returns the dma-buf fd.
    fn export_dmabuf(&mut self, domid: u32, grefs: &[u32]) -> Result<RawFd, i32>;
    /// PRIME fd -> GEM handle. Takes ownership of (closes) the fd.
    fn prime_import(&mut self, fd: RawFd) -> Result<u32, i32>;
    /// ADDFB2 (LINEAR) -> fb id.
    fn add_fb(&mut self, handle: u32, w: u32, h: u32, fourcc: u32, stride: u32, offset: u32)
        -> Result<u32, i32>;
    fn remove_fb(&mut self, fb: u32, handle: u32);
    /// Scan `fb` out on the primary plane, src full buffer, dst rect.
    fn show(&mut self, fb: u32, src_w: u32, src_h: u32, dst: (i32, i32, u32, u32)) -> Result<(), i32>;
}

struct Entry { fb: u32, handle: u32, w: u32, h: u32 }

/// The pure zero-copy state machine: cookie->fb cache plus the sticky
/// `failed` flag. Any error at any step logs ONE line, flips `failed`, undoes
/// possession, and from then on every call returns false without touching the
/// device (the caller's CPU path takes over).
pub struct ZeroCopy<O: KmsOps> {
    ops: O,
    cache: HashMap<u64, Entry>,
    failed: bool,
    held: bool,
    /// Last dbuf shown, so a re-take can recommit without a new frame.
    last: Option<u64>,
    log: Box<dyn Fn(&str)>,
}

fn strerr(e: i32) -> String {
    format!("errno {e} ({})", std::io::Error::from_raw_os_error(e))
}

impl<O: KmsOps> ZeroCopy<O> {
    pub fn new(ops: O, log: Box<dyn Fn(&str)>) -> Self {
        ZeroCopy { ops, cache: HashMap::new(), failed: false, held: false, last: None, log }
    }
    pub fn failed(&self) -> bool { self.failed }
    pub fn holding(&self) -> bool { self.held }
    pub fn has_last(&self) -> bool { self.last.is_some() && !self.failed }
    pub fn cached(&self, cookie: u64) -> Option<u32> { self.cache.get(&cookie).map(|e| e.fb) }
    pub fn cache_len(&self) -> usize { self.cache.len() }

    fn fail(&mut self, step: &str, e: i32) -> bool {
        if !self.failed {
            self.failed = true;
            (self.log)(&format!("zero-copy disabled: {step}: {}", strerr(e)));
        }
        self.release();
        let ents: Vec<Entry> = self.cache.drain().map(|(_, e)| e).collect();
        for e in ents { self.ops.remove_fb(e.fb, e.handle); }
        self.last = None;
        false
    }

    fn ensure_held(&mut self) -> Result<(), (&'static str, i32)> {
        if !self.held {
            self.ops.acquire().map_err(|e| ("set-master", e))?;
            self.held = true;
        }
        Ok(())
    }

    fn show_cached(&mut self, cookie: u64) -> bool {
        let Some(e) = self.cache.get(&cookie) else { return false };
        let (fb, w, h) = (e.fb, e.w, e.h);
        if let Err((s, er)) = self.ensure_held() { return self.fail(s, er); }
        let (mw, mh) = self.ops.mode_size();
        let dst = dst_rect(w, h, mw, mh);
        if let Err(er) = self.ops.show(fb, w, h, dst) { return self.fail("atomic-commit", er); }
        self.last = Some(cookie);
        true
    }

    /// Present one guest buffer. True = it is on the plane (no CPU copy
    /// needed); false = use the CPU path (and always false once failed).
    pub fn present(&mut self, v: &DbufView) -> bool {
        if self.failed { return false; }
        if !self.cache.contains_key(&v.cookie) {
            let Some(fmt) = drm_format_for(v.fourcc) else {
                return self.fail("fourcc", libc::EINVAL);
            };
            let fd = match self.ops.export_dmabuf(v.domid, v.grefs) {
                Ok(fd) => fd, Err(e) => return self.fail("gntdev-dmabuf-export", e),
            };
            let handle = match self.ops.prime_import(fd) {
                Ok(h) => h, Err(e) => return self.fail("prime-fd-to-handle", e),
            };
            let fb = match self.ops.add_fb(handle, v.width, v.height, fmt, v.stride, v.data_ofs) {
                Ok(f) => f,
                Err(e) => {
                    self.ops.remove_fb(0, handle);
                    return self.fail("addfb2", e);
                }
            };
            (self.log)(&format!("imported dbuf {:#x} -> fb {fb}", v.cookie));
            self.cache.insert(v.cookie, Entry { fb, handle, w: v.width, h: v.height });
        }
        self.show_cached(v.cookie)
    }

    /// Recommit the last shown buffer (panel re-take on an idle desktop).
    pub fn reshow(&mut self) -> bool {
        if self.failed { return false; }
        match self.last { Some(c) => self.show_cached(c), None => false }
    }

    /// Drop the cached fb for a destroyed/detached dbuf.
    pub fn detach(&mut self, cookie: u64) {
        if let Some(e) = self.cache.remove(&cookie) { self.ops.remove_fb(e.fb, e.handle); }
        if self.last == Some(cookie) { self.last = None; }
    }

    /// Give the CRTC back (restore + drop master). Idempotent.
    pub fn release(&mut self) {
        if self.held { self.ops.release(); self.held = false; }
    }
}

impl<O: KmsOps> Drop for ZeroCopy<O> {
    fn drop(&mut self) {
        self.release();
        let ents: Vec<Entry> = self.cache.drain().map(|(_, e)| e).collect();
        for e in ents { self.ops.remove_fb(e.fb, e.handle); }
    }
}

/// The real thing: `ZeroCopy` over a probed i915 card.
pub type KmsSink = ZeroCopy<DrmDevice>;

impl KmsSink {
    /// Probe `/dev/dri/card*` and log the one-line summary. Does not take
    /// master and does not touch the panel.
    pub fn open(log: Box<dyn Fn(&str)>) -> Result<Self, String> {
        let dev = DrmDevice::probe()?;
        log(&format!(
            "zero-copy KMS: {}, crtc {}, plane {}, mode {}x{}",
            dev.card, dev.crtc_id, dev.plane_id, dev.mode.hdisplay, dev.mode.vdisplay
        ));
        Ok(ZeroCopy::new(dev, log))
    }
}

// ------------------------------------------------------------------ real DRM

pub struct DrmDevice {
    fd: OwnedFd,
    gntdev: Option<OwnedFd>,
    card: String,
    connector_id: u32,
    crtc_id: u32,
    plane_id: u32,
    mode: ModeInfo,
    // property ids
    p_plane: HashMap<&'static str, u32>,
    p_crtc_active: u32,
    p_crtc_mode_id: u32,
    p_conn_crtc_id: u32,
    mode_blob: u32,
    modeset_done: bool,
    saved: Option<(u32, u32, u32, ModeInfo)>, // fb_id, x, y, mode
    master: bool,
}

const PLANE_PROPS: [&str; 10] = [
    "FB_ID", "CRTC_ID", "SRC_X", "SRC_Y", "SRC_W", "SRC_H", "CRTC_X", "CRTC_Y", "CRTC_W", "CRTC_H",
];

fn read_ids(fd: RawFd, req: c_ulong, count_of: impl Fn(&mut CardRes) -> &mut u32,
            ptr_of: impl Fn(&mut CardRes) -> &mut u64) -> Result<Vec<u32>, i32> {
    let mut r = CardRes::default();
    dioctl(fd, req, &mut r)?;
    let n = *count_of(&mut r) as usize;
    let mut v = vec![0u32; n];
    // Zero the other counts so only this array is requested.
    let keep = *count_of(&mut r);
    r = CardRes::default();
    *count_of(&mut r) = keep;
    *ptr_of(&mut r) = v.as_mut_ptr() as u64;
    dioctl(fd, req, &mut r)?;
    v.truncate((*count_of(&mut r) as usize).min(n));
    Ok(v)
}

fn obj_props(fd: RawFd, obj_id: u32, obj_type: u32) -> Result<Vec<(String, u32, u64)>, i32> {
    let mut q = ObjGetProps { obj_id, obj_type, ..Default::default() };
    dioctl(fd, DRM_IOCTL_MODE_OBJ_GETPROPERTIES, &mut q)?;
    let n = q.count_props as usize;
    let (mut ids, mut vals) = (vec![0u32; n], vec![0u64; n]);
    q.props_ptr = ids.as_mut_ptr() as u64;
    q.prop_values_ptr = vals.as_mut_ptr() as u64;
    q.count_props = n as u32;
    dioctl(fd, DRM_IOCTL_MODE_OBJ_GETPROPERTIES, &mut q)?;
    let n = (q.count_props as usize).min(n);
    let mut out = Vec::new();
    for i in 0..n {
        let mut p = GetProperty {
            values_ptr: 0, enum_blob_ptr: 0, prop_id: ids[i], flags: 0, name: [0; 32],
            count_values: 0, count_enum_blobs: 0,
        };
        dioctl(fd, DRM_IOCTL_MODE_GETPROPERTY, &mut p)?;
        let len = p.name.iter().position(|&b| b == 0).unwrap_or(32);
        out.push((String::from_utf8_lossy(&p.name[..len]).into_owned(), ids[i], vals[i]));
    }
    Ok(out)
}

impl DrmDevice {
    fn probe() -> Result<Self, String> {
        let mut cards: Vec<String> = std::fs::read_dir("/dev/dri")
            .map_err(|e| format!("/dev/dri: {e}"))?
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|n| n.strip_prefix("card").is_some_and(|d| d.parse::<u32>().is_ok()))
            .collect();
        cards.sort();
        let mut why = String::from("no /dev/dri/card*");
        for c in cards {
            let drv = std::fs::read_link(format!("/sys/class/drm/{c}/device/driver"))
                .ok()
                .and_then(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()))
                .unwrap_or_default();
            if drv != "i915" && drv != "xe" {
                why = format!("{c}: driver '{drv}' is not i915");
                continue;
            }
            match Self::probe_card(&c) {
                Ok(d) => return Ok(d),
                Err(e) => why = format!("{c}: {e}"),
            }
        }
        Err(why)
    }

    fn probe_card(card: &str) -> Result<Self, String> {
        let f = std::fs::OpenOptions::new().read(true).write(true)
            .open(format!("/dev/dri/{card}"))
            .map_err(|e| format!("open: {e}"))?;
        let fd: OwnedFd = f.into();
        let raw = fd.as_raw_fd();
        let se = |what: &str, e: i32| format!("{what}: {}", strerr(e));
        // We only want master while possessing the panel: a first opener with
        // no master is made master implicitly, so drop it straight away.
        let _ = dioctl_none(raw, DRM_IOCTL_DROP_MASTER);
        for cap in [DRM_CLIENT_CAP_UNIVERSAL_PLANES, DRM_CLIENT_CAP_ATOMIC] {
            let mut c = SetClientCap { capability: cap, value: 1 };
            dioctl(raw, DRM_IOCTL_SET_CLIENT_CAP, &mut c).map_err(|e| se("client-cap", e))?;
        }
        let crtcs = read_ids(raw, DRM_IOCTL_MODE_GETRESOURCES,
            |r| &mut r.count_crtcs, |r| &mut r.crtc_id_ptr).map_err(|e| se("getresources", e))?;
        let conns = read_ids(raw, DRM_IOCTL_MODE_GETRESOURCES,
            |r| &mut r.count_connectors, |r| &mut r.connector_id_ptr).map_err(|e| se("getresources", e))?;

        // Connector: connected eDP first, else first connected.
        let mut best: Option<(u32, GetConnector, Vec<ModeInfo>, Vec<u32>)> = None;
        for cid in conns {
            let mut g = GetConnector { connector_id: cid, ..Default::default() };
            dioctl(raw, DRM_IOCTL_MODE_GETCONNECTOR, &mut g).map_err(|e| se("getconnector", e))?;
            if g.connection != DRM_MODE_CONNECTED || g.count_modes == 0 { continue; }
            let (nm, ne) = (g.count_modes as usize, g.count_encoders as usize);
            let mut encs = vec![0u32; ne];
            // Safety: ModeInfo is plain-old-data (all-zero is valid); the
            // kernel fills up to `nm` entries.
            let mut raw_modes = vec![unsafe { std::mem::zeroed::<ModeInfo>() }; nm];
            let mut g2 = GetConnector { connector_id: cid, count_modes: nm as u32,
                count_encoders: ne as u32, modes_ptr: raw_modes.as_mut_ptr() as u64,
                encoders_ptr: encs.as_mut_ptr() as u64, ..Default::default() };
            dioctl(raw, DRM_IOCTL_MODE_GETCONNECTOR, &mut g2).map_err(|e| se("getconnector", e))?;
            raw_modes.truncate((g2.count_modes as usize).min(nm));
            encs.truncate((g2.count_encoders as usize).min(ne));
            let is_edp = g2.connector_type == DRM_MODE_CONNECTOR_EDP;
            let take = match &best {
                None => true,
                Some((_, b, _, _)) => is_edp && b.connector_type != DRM_MODE_CONNECTOR_EDP,
            };
            if take { best = Some((cid, g2, raw_modes, encs)); }
        }
        let (connector_id, g, modes, encs) = best.ok_or("no connected connector")?;
        let mode = *modes.iter().find(|m| m.type_ & DRM_MODE_TYPE_PREFERRED != 0)
            .or(modes.first()).ok_or("connector has no modes")?;

        // CRTC: the current encoder's, else the first possible one.
        let mut crtc_id = 0u32;
        let mut cand: Vec<u32> = vec![g.encoder_id];
        cand.extend(encs.iter().copied());
        for eid in cand {
            if eid == 0 { continue; }
            let mut e = GetEncoder { encoder_id: eid, ..Default::default() };
            dioctl(raw, DRM_IOCTL_MODE_GETENCODER, &mut e).map_err(|x| se("getencoder", x))?;
            if e.crtc_id != 0 { crtc_id = e.crtc_id; break; }
            if let Some(i) = (0..crtcs.len()).find(|i| e.possible_crtcs & (1 << i) != 0) {
                crtc_id = crtcs[i]; break;
            }
        }
        if crtc_id == 0 { return Err("no CRTC for the connector".into()); }
        let crtc_idx = crtcs.iter().position(|&c| c == crtc_id).ok_or("crtc not in resources")?;

        // Primary plane for that CRTC.
        let mut pr = GetPlaneRes::default();
        dioctl(raw, DRM_IOCTL_MODE_GETPLANERESOURCES, &mut pr).map_err(|e| se("getplaneres", e))?;
        let mut pids = vec![0u32; pr.count_planes as usize];
        pr.plane_id_ptr = pids.as_mut_ptr() as u64;
        dioctl(raw, DRM_IOCTL_MODE_GETPLANERESOURCES, &mut pr).map_err(|e| se("getplaneres", e))?;
        let mut plane = None;
        for pid in pids {
            let mut p = GetPlane { plane_id: pid, ..Default::default() };
            dioctl(raw, DRM_IOCTL_MODE_GETPLANE, &mut p).map_err(|e| se("getplane", e))?;
            if p.possible_crtcs & (1 << crtc_idx) == 0 { continue; }
            let props = obj_props(raw, pid, DRM_MODE_OBJECT_PLANE).map_err(|e| se("plane props", e))?;
            if props.iter().any(|(n, _, v)| n == "type" && *v == DRM_PLANE_TYPE_PRIMARY) {
                plane = Some((pid, props));
                break;
            }
        }
        let (plane_id, pprops) = plane.ok_or("no primary plane for the CRTC")?;
        let mut p_plane = HashMap::new();
        for want in PLANE_PROPS {
            let id = pprops.iter().find(|(n, _, _)| n == want).map(|t| t.1)
                .ok_or_else(|| format!("plane lacks property {want}"))?;
            p_plane.insert(want, id);
        }
        let cprops = obj_props(raw, crtc_id, DRM_MODE_OBJECT_CRTC).map_err(|e| se("crtc props", e))?;
        let find = |ps: &[(String, u32, u64)], n: &str| ps.iter().find(|t| t.0 == n).map(|t| t.1)
            .ok_or_else(|| format!("missing property {n}"));
        let p_crtc_active = find(&cprops, "ACTIVE")?;
        let p_crtc_mode_id = find(&cprops, "MODE_ID")?;
        let kprops = obj_props(raw, connector_id, DRM_MODE_OBJECT_CONNECTOR).map_err(|e| se("connector props", e))?;
        let p_conn_crtc_id = find(&kprops, "CRTC_ID")?;

        Ok(DrmDevice {
            fd, gntdev: None, card: card.to_string(), connector_id, crtc_id, plane_id, mode,
            p_plane, p_crtc_active, p_crtc_mode_id, p_conn_crtc_id,
            mode_blob: 0, modeset_done: false, saved: None, master: false,
        })
    }

    fn commit(&mut self, objs: &[(u32, Vec<(u32, u64)>)], flags: u32) -> Result<(), i32> {
        let ids: Vec<u32> = objs.iter().map(|o| o.0).collect();
        let counts: Vec<u32> = objs.iter().map(|o| o.1.len() as u32).collect();
        let props: Vec<u32> = objs.iter().flat_map(|o| o.1.iter().map(|p| p.0)).collect();
        let vals: Vec<u64> = objs.iter().flat_map(|o| o.1.iter().map(|p| p.1)).collect();
        let mut a = AtomicCmd {
            flags, count_objs: ids.len() as u32, objs_ptr: ids.as_ptr() as u64,
            count_props_ptr: counts.as_ptr() as u64, props_ptr: props.as_ptr() as u64,
            prop_values_ptr: vals.as_ptr() as u64, ..Default::default()
        };
        dioctl(self.fd.as_raw_fd(), DRM_IOCTL_MODE_ATOMIC, &mut a)
    }
}

impl KmsOps for DrmDevice {
    fn mode_size(&self) -> (u32, u32) { (self.mode.hdisplay as u32, self.mode.vdisplay as u32) }

    fn acquire(&mut self) -> Result<(), i32> {
        let raw = self.fd.as_raw_fd();
        dioctl_none(raw, DRM_IOCTL_SET_MASTER)?;
        self.master = true;
        let mut c = unsafe { std::mem::zeroed::<CrtcCmd>() };
        c.crtc_id = self.crtc_id;
        self.saved = match dioctl(raw, DRM_IOCTL_MODE_GETCRTC, &mut c) {
            Ok(()) if c.mode_valid != 0 && c.fb_id != 0 => Some((c.fb_id, c.x, c.y, c.mode)),
            _ => None,
        };
        self.modeset_done = false;
        Ok(())
    }

    fn release(&mut self) {
        let raw = self.fd.as_raw_fd();
        if self.master {
            if let Some((fb_id, x, y, mode)) = self.saved.take() {
                let mut conn = self.connector_id;
                let mut c = CrtcCmd {
                    set_connectors_ptr: &mut conn as *mut u32 as u64, count_connectors: 1,
                    crtc_id: self.crtc_id, fb_id, x, y, gamma_size: 0, mode_valid: 1, mode,
                };
                let _ = dioctl(raw, DRM_IOCTL_MODE_SETCRTC, &mut c);
            }
            let _ = dioctl_none(raw, DRM_IOCTL_DROP_MASTER);
            self.master = false;
        }
        self.modeset_done = false;
    }

    fn export_dmabuf(&mut self, domid: u32, grefs: &[u32]) -> Result<RawFd, i32> {
        if self.gntdev.is_none() {
            let f = std::fs::OpenOptions::new().read(true).write(true)
                .open("/dev/xen/gntdev").map_err(|e| e.raw_os_error().unwrap_or(libc::ENODEV))?;
            self.gntdev = Some(f.into());
        }
        // {flags, count, fd, domid, refs[count]} -- header field order.
        let mut buf: Vec<u32> = vec![0, grefs.len() as u32, 0, domid];
        buf.extend_from_slice(grefs);
        // Safety: buf has GNTDEV_HDR_U32S + count u32s, as the kernel reads.
        let r = unsafe {
            libc::ioctl(self.gntdev.as_ref().unwrap().as_raw_fd(),
                IOCTL_GNTDEV_DMABUF_EXP_FROM_REFS as _, buf.as_mut_ptr())
        };
        if r != 0 { return Err(errno()); }
        Ok(buf[2] as RawFd)
    }

    fn prime_import(&mut self, fd: RawFd) -> Result<u32, i32> {
        // Safety: we own the fd the export returned.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut p = PrimeHandle { fd: owned.as_raw_fd(), ..Default::default() };
        dioctl(self.fd.as_raw_fd(), DRM_IOCTL_PRIME_FD_TO_HANDLE, &mut p)?;
        Ok(p.handle) // the GEM object holds its own dma-buf reference
    }

    fn add_fb(&mut self, handle: u32, w: u32, h: u32, fourcc: u32, stride: u32, offset: u32)
        -> Result<u32, i32> {
        let mut f = FbCmd2 { width: w, height: h, pixel_format: fourcc,
            flags: DRM_MODE_FB_MODIFIERS, ..Default::default() };
        f.handles[0] = handle; f.pitches[0] = stride; f.offsets[0] = offset;
        f.modifier[0] = DRM_FORMAT_MOD_LINEAR;
        dioctl(self.fd.as_raw_fd(), DRM_IOCTL_MODE_ADDFB2, &mut f)?;
        Ok(f.fb_id)
    }

    fn remove_fb(&mut self, fb: u32, handle: u32) {
        let raw = self.fd.as_raw_fd();
        if fb != 0 { let mut id = fb; let _ = dioctl(raw, DRM_IOCTL_MODE_RMFB, &mut id); }
        let mut g = [handle, 0u32];
        let _ = dioctl(raw, DRM_IOCTL_GEM_CLOSE, &mut g);
    }

    fn show(&mut self, fb: u32, src_w: u32, src_h: u32, dst: (i32, i32, u32, u32)) -> Result<(), i32> {
        let (sx, sy, sw, sh) = src_rect_16_16(src_w, src_h);
        let pp = &self.p_plane;
        let plane = vec![
            (pp["FB_ID"], fb as u64), (pp["CRTC_ID"], self.crtc_id as u64),
            (pp["SRC_X"], sx), (pp["SRC_Y"], sy), (pp["SRC_W"], sw), (pp["SRC_H"], sh),
            (pp["CRTC_X"], dst.0 as i64 as u64), (pp["CRTC_Y"], dst.1 as i64 as u64),
            (pp["CRTC_W"], dst.2 as u64), (pp["CRTC_H"], dst.3 as u64),
        ];
        let mut objs = Vec::new();
        let mut flags = 0;
        if !self.modeset_done {
            if self.mode_blob == 0 {
                let mut b = CreateBlob { data: &self.mode as *const ModeInfo as u64,
                    length: std::mem::size_of::<ModeInfo>() as u32, blob_id: 0 };
                dioctl(self.fd.as_raw_fd(), DRM_IOCTL_MODE_CREATEPROPBLOB, &mut b)?;
                self.mode_blob = b.blob_id;
            }
            objs.push((self.connector_id, vec![(self.p_conn_crtc_id, self.crtc_id as u64)]));
            objs.push((self.crtc_id, vec![
                (self.p_crtc_mode_id, self.mode_blob as u64), (self.p_crtc_active, 1)]));
            flags = DRM_MODE_ATOMIC_ALLOW_MODESET;
        }
        objs.push((self.plane_id, plane));
        self.commit(&objs, flags)?;
        self.modeset_done = true;
        Ok(())
    }
}

impl Drop for DrmDevice {
    fn drop(&mut self) {
        if self.mode_blob != 0 {
            let mut id = self.mode_blob;
            let _ = dioctl(self.fd.as_raw_fd(), DRM_IOCTL_MODE_DESTROYPROPBLOB, &mut id);
        }
    }
}

// -------------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    #[test]
    fn dst_rect_scales_2x_and_centres_odd_sizes() {
        assert_eq!(dst_rect(1920, 1200, 3840, 2400), (0, 0, 3840, 2400));
        // 1000x700 in 3840x2400: 3x -> 3000x2100, centred.
        assert_eq!(dst_rect(1000, 700, 3840, 2400), (420, 150, 3000, 2100));
        // Same size: 1x, no offset. Larger than mode: clamped.
        assert_eq!(dst_rect(3840, 2400, 3840, 2400), (0, 0, 3840, 2400));
        assert_eq!(dst_rect(4000, 2400, 3840, 2400), (0, 0, 3840, 2400));
    }

    #[test]
    fn src_rect_is_16_16_fixed_point() {
        assert_eq!(src_rect_16_16(1920, 1200), (0, 0, 1920 << 16, 1200 << 16));
        assert_eq!(src_rect_16_16(1, 1).2, 0x10000);
    }

    #[test]
    fn fourcc_maps_the_two_32bit_formats_only() {
        assert_eq!(drm_format_for(u32::from_le_bytes(*b"XR24")), Some(DRM_FORMAT_XRGB8888));
        assert_eq!(drm_format_for(u32::from_le_bytes(*b"AR24")), Some(DRM_FORMAT_ARGB8888));
        assert_eq!(DRM_FORMAT_XRGB8888, 0x34325258); // drm_fourcc.h via gcc
        assert_eq!(DRM_FORMAT_ARGB8888, 0x34325241);
        assert_eq!(drm_format_for(u32::from_le_bytes(*b"RG16")), None);
    }

    /// Values printed by a C program compiled against /usr/include/xen/gntdev.h
    /// and /usr/include/drm/{drm,drm_mode}.h (gcc, 2026-11-16).
    #[test]
    fn ioctl_numbers_and_struct_sizes_match_the_headers() {
        assert_eq!(IOCTL_GNTDEV_DMABUF_EXP_FROM_REFS as u64, 0x144709);
        assert_eq!((GNTDEV_HDR_U32S + 1) * 4, 20); // sizeof(ioctl_gntdev_dmabuf_exp_from_refs)
        assert_eq!(DRM_IOCTL_SET_MASTER as u64, 0x641e);
        assert_eq!(DRM_IOCTL_DROP_MASTER as u64, 0x641f);
        assert_eq!(DRM_IOCTL_PRIME_FD_TO_HANDLE as u64, 0xc00c642e);
        assert_eq!(DRM_IOCTL_GEM_CLOSE as u64, 0x40086409);
        assert_eq!(DRM_IOCTL_SET_CLIENT_CAP as u64, 0x4010640d);
        assert_eq!(DRM_IOCTL_MODE_GETRESOURCES as u64, 0xc04064a0);
        assert_eq!(DRM_IOCTL_MODE_GETCRTC as u64, 0xc06864a1);
        assert_eq!(DRM_IOCTL_MODE_SETCRTC as u64, 0xc06864a2);
        assert_eq!(DRM_IOCTL_MODE_GETENCODER as u64, 0xc01464a6);
        assert_eq!(DRM_IOCTL_MODE_GETCONNECTOR as u64, 0xc05064a7);
        assert_eq!(DRM_IOCTL_MODE_GETPROPERTY as u64, 0xc04064aa);
        assert_eq!(DRM_IOCTL_MODE_RMFB as u64, 0xc00464af);
        assert_eq!(DRM_IOCTL_MODE_GETPLANERESOURCES as u64, 0xc01064b5);
        assert_eq!(DRM_IOCTL_MODE_GETPLANE as u64, 0xc02064b6);
        assert_eq!(DRM_IOCTL_MODE_ADDFB2 as u64, 0xc06864b8);
        assert_eq!(DRM_IOCTL_MODE_OBJ_GETPROPERTIES as u64, 0xc02064b9);
        assert_eq!(DRM_IOCTL_MODE_ATOMIC as u64, 0xc03864bc);
        assert_eq!(DRM_IOCTL_MODE_CREATEPROPBLOB as u64, 0xc01064bd);
        assert_eq!(DRM_IOCTL_MODE_DESTROYPROPBLOB as u64, 0xc00464be);
        use std::mem::size_of;
        assert_eq!(size_of::<CardRes>(), 64);
        assert_eq!(size_of::<ModeInfo>(), 68);
        assert_eq!(size_of::<CrtcCmd>(), 104);
        assert_eq!(size_of::<GetEncoder>(), 20);
        assert_eq!(size_of::<GetConnector>(), 80);
        assert_eq!(size_of::<GetPlaneRes>(), 16);
        assert_eq!(size_of::<GetPlane>(), 32);
        assert_eq!(size_of::<FbCmd2>(), 104);
        assert_eq!(size_of::<ObjGetProps>(), 32);
        assert_eq!(size_of::<GetProperty>(), 64);
        assert_eq!(size_of::<AtomicCmd>(), 56);
        assert_eq!(size_of::<CreateBlob>(), 16);
        assert_eq!(size_of::<PrimeHandle>(), 12);
        assert_eq!(size_of::<SetClientCap>(), 16);
    }

    // ---- fake device for the state machine

    #[derive(Default)]
    struct Calls { v: Vec<String> }
    struct Fake { calls: Rc<RefCell<Calls>>, fail_at: Option<&'static str>, next_fb: u32 }
    impl Fake {
        fn step(&self, s: &str) -> Result<(), i32> {
            self.calls.borrow_mut().v.push(s.to_string());
            if self.fail_at == Some(s) { Err(libc::EINVAL) } else { Ok(()) }
        }
    }
    impl KmsOps for Fake {
        fn mode_size(&self) -> (u32, u32) { (3840, 2400) }
        fn acquire(&mut self) -> Result<(), i32> { self.step("set-master") }
        fn release(&mut self) { self.calls.borrow_mut().v.push("release".into()); }
        fn export_dmabuf(&mut self, _: u32, _: &[u32]) -> Result<RawFd, i32> {
            self.step("gntdev-dmabuf-export").map(|_| 99)
        }
        fn prime_import(&mut self, _: RawFd) -> Result<u32, i32> {
            self.step("prime-fd-to-handle").map(|_| 7)
        }
        fn add_fb(&mut self, _: u32, _: u32, _: u32, _: u32, _: u32, _: u32) -> Result<u32, i32> {
            self.step("addfb2")?; self.next_fb += 1; Ok(self.next_fb)
        }
        fn remove_fb(&mut self, fb: u32, _: u32) { self.calls.borrow_mut().v.push(format!("rmfb{fb}")); }
        fn show(&mut self, _: u32, _: u32, _: u32, _: (i32, i32, u32, u32)) -> Result<(), i32> {
            self.step("atomic-commit")
        }
    }

    fn pipe(fail_at: Option<&'static str>)
        -> (ZeroCopy<Fake>, Rc<RefCell<Calls>>, Rc<RefCell<Vec<String>>>) {
        let calls = Rc::new(RefCell::new(Calls::default()));
        let logs = Rc::new(RefCell::new(Vec::new()));
        let l = logs.clone();
        let z = ZeroCopy::new(
            Fake { calls: calls.clone(), fail_at, next_fb: 40 },
            Box::new(move |s| l.borrow_mut().push(s.to_string())));
        (z, calls, logs)
    }

    const XR24: u32 = DRM_FORMAT_XRGB8888;
    fn view(cookie: u64, fourcc: u32, grefs: &[u32]) -> DbufView<'_> {
        DbufView { domid: 3, cookie, grefs, width: 1920, height: 1200, stride: 7680, fourcc, data_ofs: 0 }
    }
    fn n(c: &Rc<RefCell<Calls>>, s: &str) -> usize { c.borrow().v.iter().filter(|x| *x == s).count() }

    #[test]
    fn success_imports_once_per_cookie_and_logs_it() {
        let (mut z, calls, logs) = pipe(None);
        let g = [1u32, 2, 3];
        assert!(z.present(&view(0xabc, XR24, &g)));
        assert!(z.present(&view(0xabc, XR24, &g)));
        assert_eq!(n(&calls, "gntdev-dmabuf-export"), 1);
        assert_eq!(n(&calls, "atomic-commit"), 2);
        assert_eq!(logs.borrow().as_slice(), ["imported dbuf 0xabc -> fb 41"]);
        assert!(z.holding());
    }

    #[test]
    fn an_error_at_each_step_is_sticky_and_never_retried() {
        for step in ["gntdev-dmabuf-export", "prime-fd-to-handle", "addfb2", "set-master", "atomic-commit"] {
            let (mut z, calls, logs) = pipe(Some(step));
            let g = [1u32];
            assert!(!z.present(&view(1, XR24, &g)), "{step}");
            assert!(z.failed(), "{step}");
            let before = calls.borrow().v.len();
            assert!(!z.present(&view(1, XR24, &g)), "{step}");
            assert!(!z.present(&view(2, XR24, &g)), "{step}");
            assert!(!z.reshow());
            assert_eq!(calls.borrow().v.len(), before, "{step}: retried the device");
            let l = logs.borrow();
            let disabled: Vec<_> = l.iter().filter(|s| s.starts_with("zero-copy disabled")).collect();
            assert_eq!(disabled.len(), 1, "{step}");
            assert!(disabled[0].starts_with(&format!("zero-copy disabled: {step}: errno 22")), "{}", disabled[0]);
            assert!(!z.holding(), "{step}: still holding after failure");
        }
    }

    #[test]
    fn unsupported_fourcc_disables_without_touching_the_device() {
        let (mut z, calls, logs) = pipe(None);
        assert!(!z.present(&view(1, u32::from_le_bytes(*b"RG16"), &[1])));
        assert!(z.failed());
        assert!(calls.borrow().v.is_empty());
        assert!(logs.borrow()[0].starts_with("zero-copy disabled: fourcc: errno 22"));
    }

    #[test]
    fn cache_follows_attach_and_detach() {
        let (mut z, calls, _l) = pipe(None);
        let g = [1u32];
        assert!(z.present(&view(10, XR24, &g)));
        assert!(z.present(&view(11, XR24, &g)));
        assert_eq!((z.cached(10), z.cached(11), z.cache_len()), (Some(41), Some(42), 2));
        z.detach(10);
        assert_eq!((z.cached(10), z.cache_len()), (None, 1));
        assert_eq!(n(&calls, "rmfb41"), 1);
        // Re-attach imports afresh.
        assert!(z.present(&view(10, XR24, &g)));
        assert_eq!(z.cached(10), Some(43));
        assert_eq!(n(&calls, "gntdev-dmabuf-export"), 3);
        // Detaching the last-shown dbuf forgets it (nothing to reshow).
        z.detach(10);
        assert!(!z.has_last());
    }

    #[test]
    fn release_then_reshow_recommits_without_reimporting() {
        let (mut z, calls, _l) = pipe(None);
        assert!(z.present(&view(5, XR24, &[1])));
        z.release();
        assert!(!z.holding());
        assert!(z.reshow());
        assert_eq!(n(&calls, "gntdev-dmabuf-export"), 1);
        assert_eq!(n(&calls, "set-master"), 2);
    }
}
