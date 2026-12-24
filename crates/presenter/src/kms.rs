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
use std::rc::Rc;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::raw::c_ulong;

use crate::displif_backend::{integer_scale, DbufView};
use crate::note::Note;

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
const DRM_IOCTL_MODE_CURSOR: c_ulong = drm_iowr(0xA3, 28);
const DRM_IOCTL_MODE_GETENCODER: c_ulong = drm_iowr(0xA6, 20);
const DRM_IOCTL_MODE_GETCONNECTOR: c_ulong = drm_iowr(0xA7, 80);
const DRM_IOCTL_MODE_GETPROPERTY: c_ulong = drm_iowr(0xAA, 64);
const DRM_IOCTL_MODE_RMFB: c_ulong = drm_iowr(0xAF, 4);
const DRM_IOCTL_MODE_GETPLANERESOURCES: c_ulong = drm_iowr(0xB5, 16);
const DRM_IOCTL_MODE_GETPLANE: c_ulong = drm_iowr(0xB6, 32);
const DRM_IOCTL_MODE_CREATE_DUMB: c_ulong = drm_iowr(0xB2, 32);
const DRM_IOCTL_MODE_MAP_DUMB: c_ulong = drm_iowr(0xB3, 16);
const DRM_IOCTL_MODE_DESTROY_DUMB: c_ulong = drm_iowr(0xB4, 4);
const DRM_IOCTL_MODE_ADDFB2: c_ulong = drm_iowr(0xB8, 104);
const DRM_IOCTL_MODE_OBJ_GETPROPERTIES: c_ulong = drm_iowr(0xB9, 32);
const DRM_IOCTL_MODE_ATOMIC: c_ulong = drm_iowr(0xBC, 56);
const DRM_IOCTL_MODE_CREATEPROPBLOB: c_ulong = drm_iowr(0xBD, 16);
const DRM_IOCTL_MODE_DESTROYPROPBLOB: c_ulong = drm_iowr(0xBE, 4);

const DRM_CLIENT_CAP_UNIVERSAL_PLANES: u64 = 2;
const DRM_CLIENT_CAP_ATOMIC: u64 = 3;
const DRM_MODE_FB_MODIFIERS: u32 = 2;
const DRM_MODE_ATOMIC_ALLOW_MODESET: u32 = 0x400;
const DRM_MODE_CURSOR_BO: u32 = 1;
const DRM_MODE_CURSOR_MOVE: u32 = 2;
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
#[repr(C)] #[derive(Default)]
struct CreateDumb { height: u32, width: u32, bpp: u32, flags: u32, handle: u32, pitch: u32, size: u64 }
#[repr(C)] #[derive(Default)]
struct MapDumb { handle: u32, pad: u32, offset: u64 }
/// `struct drm_mode_cursor`.
#[repr(C)] #[derive(Default)]
struct CursorCmd { flags: u32, crtc_id: u32, x: i32, y: i32, width: u32, height: u32, handle: u32 }
#[repr(C)] #[derive(Default)]
struct DestroyDumb { handle: u32 }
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

/// `GNTDEV_DMA_FLAG_WC` (gntdev.h): back the dma-buf with dma_alloc_wc memory.
pub const GNTDEV_DMA_FLAG_WC: u32 = 1 << 0;
/// `GNTDEV_DMA_FLAG_COHERENT` (gntdev.h): back it with dma_alloc_coherent.
pub const GNTDEV_DMA_FLAG_COHERENT: u32 = 1 << 1;

/// The gntdev export flag ladder, tried in this order per buffer.
///
/// * `0` - header: "by default dma-buf is backed by system memory pages":
///   the guest's own granted pages, genuinely zero-copy, no extra dom0 DMA
///   allocation. Cheapest and least constrained, so first; it is also the one
///   i915 is most likely to refuse under a PV dom0 (foreign pages).
/// * `WC` - gntdev allocates dom0-local write-combine DMA pages and maps the
///   grants over them. Write-combine is what scanout wants and the memory is
///   guaranteed device-visible, but it needs a dma_alloc_wc of the whole buffer.
/// * `COHERENT` - same with dma_alloc_coherent: strictest, physically
///   contiguous and uncached-or-snooped, so a ~9 MB request is the likeliest
///   to fail on a 1 GB dom0. Last resort.
pub const EXPORT_LADDER: [u32; 3] = [0, GNTDEV_DMA_FLAG_WC, GNTDEV_DMA_FLAG_COHERENT];

/// Human name for an export flag value, for log lines.
pub fn flag_name(flags: u32) -> String {
    match flags {
        0 => "default".into(),
        GNTDEV_DMA_FLAG_WC => "WC".into(),
        GNTDEV_DMA_FLAG_COHERENT => "COHERENT".into(),
        f => format!("{f:#x}"),
    }
}

/// Order to try the rungs for a NEW buffer: the remembered winner first (it
/// worked before), then the remaining rungs in ladder order.
pub fn rung_order(winner: Option<u32>) -> Vec<u32> {
    let mut v = Vec::with_capacity(EXPORT_LADDER.len());
    if let Some(w) = winner { v.push(w); }
    v.extend(EXPORT_LADDER.iter().copied().filter(|f| Some(*f) != winner));
    v
}

/// Row-by-row copy honouring both strides, no scaling: `rows` rows of
/// `row_bytes` each from `src` (stride `src_stride`) into `dst` (pitch
/// `dst_pitch`). Err(()) if either side is too small or a stride is shorter
/// than a row; nothing is written past either slice.
pub fn copy_rows(dst: &mut [u8], dst_pitch: usize, src: &[u8], src_stride: usize,
                 row_bytes: usize, rows: usize) -> Result<(), ()> {
    if rows == 0 || row_bytes == 0 { return Ok(()); }
    if src_stride < row_bytes || dst_pitch < row_bytes { return Err(()); }
    if src.len() < (rows - 1) * src_stride + row_bytes { return Err(()); }
    if dst.len() < (rows - 1) * dst_pitch + row_bytes { return Err(()); }
    if src_stride == dst_pitch {
        let n = (rows - 1) * src_stride + row_bytes;
        dst[..n].copy_from_slice(&src[..n]);
        return Ok(());
    }
    for r in 0..rows {
        dst[r * dst_pitch..r * dst_pitch + row_bytes]
            .copy_from_slice(&src[r * src_stride..r * src_stride + row_bytes]);
    }
    Ok(())
}

/// CPU-writable mapping of a dumb buffer (munmap'd on drop).
pub trait DumbMem {
    fn bytes(&mut self) -> &mut [u8];
}

/// A freshly created dumb buffer: GEM handle, row pitch, size in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DumbInfo { pub handle: u32, pub pitch: u32, pub size: u64 }

/// The device operations the pipeline needs. `Err(i32)` is an errno.
pub trait KmsOps {
    fn mode_size(&self) -> (u32, u32);
    /// Become DRM master and save the CRTC's current state for restore.
    fn acquire(&mut self) -> Result<(), i32>;
    /// Restore the saved CRTC state and drop master. Best effort.
    fn release(&mut self);
    /// gntdev dma-buf export of the guest's grant refs with a
    /// `GNTDEV_DMA_FLAG_*` value; returns the dma-buf fd.
    fn export_dmabuf(&mut self, domid: u32, grefs: &[u32], flags: u32) -> Result<RawFd, i32>;
    /// PRIME fd -> GEM handle. Takes ownership of (closes) the fd.
    fn prime_import(&mut self, fd: RawFd) -> Result<u32, i32>;
    /// ADDFB2 (LINEAR) -> fb id.
    fn add_fb(&mut self, handle: u32, w: u32, h: u32, fourcc: u32, stride: u32, offset: u32)
        -> Result<u32, i32>;
    fn remove_fb(&mut self, fb: u32, handle: u32);
    /// Scan `fb` out on the primary plane, src full buffer, dst rect.
    fn show(&mut self, fb: u32, src_w: u32, src_h: u32, dst: (i32, i32, u32, u32)) -> Result<(), i32>;
    /// DRM_IOCTL_MODE_CREATE_DUMB, 32 bpp.
    fn dumb_create(&mut self, w: u32, h: u32) -> Result<DumbInfo, i32>;
    /// MAP_DUMB + mmap.
    fn dumb_map(&mut self, d: &DumbInfo) -> Result<Box<dyn DumbMem>, i32>;
    /// RMFB (if `fb != 0`) then DESTROY_DUMB. Best effort.
    fn dumb_free(&mut self, fb: u32, handle: u32);
    /// Point the hardware cursor at a [`CURSOR_SIZE`]-square ARGB dumb
    /// buffer, or hide it (`None`).
    fn cursor_image(&mut self, handle: Option<u32>) -> Result<(), i32>;
    fn cursor_move(&mut self, x: i32, y: i32) -> Result<(), i32>;
}

/// The virtio-gpu cursor is always this size, and every display engine we
/// drive supports it.
pub const CURSOR_SIZE: u32 = 64;

/// A rectangle inside the guest's frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Region { pub x: u32, pub y: u32, pub w: u32, pub h: u32 }

impl Region {
    fn union(self, o: Region) -> Region {
        if self.w == 0 || self.h == 0 { return o; }
        if o.w == 0 || o.h == 0 { return self; }
        let (x, y) = (self.x.min(o.x), self.y.min(o.y));
        let r = (self.x + self.w).max(o.x + o.w);
        let b = (self.y + self.h).max(o.y + o.h);
        Region { x, y, w: r - x, h: b - y }
    }
}

/// The part of a cursor at (x, y) that is inside a w x h frame, as
/// (cursor x, cursor y, frame region). Empty when it is off the edge.
fn cursor_overlap(x: i32, y: i32, w: u32, h: u32) -> (usize, usize, Region) {
    let size = i64::from(CURSOR_SIZE);
    let span = |p: i32, max: u32| {
        let (from, to) = (i64::from(p).max(0), (i64::from(p) + size).min(i64::from(max)));
        ((from - i64::from(p)) as usize, from as u32, (to - from).max(0) as u32)
    };
    let ((cx, fx, fw), (cy, fy, fh)) = (span(x, w), span(y, h));
    if fw == 0 || fh == 0 { return (0, 0, Region::default()); }
    (cx, cy, Region { x: fx, y: fy, w: fw, h: fh })
}

/// `src` (premultiplied ARGB) over `dst`, one pixel.
fn blend(dst: &mut [u8], src: &[u8]) {
    let keep = 255 - u32::from(src[3]);
    for i in 0..3 {
        dst[i] = (u32::from(src[i]) + (u32::from(dst[i]) * keep + 127) / 255).min(255) as u8;
    }
}

struct Entry { fb: u32, handle: u32, w: u32, h: u32 }

struct DumbBuf {
    info: DumbInfo,
    fb: u32,
    mem: Box<dyn DumbMem>,
    /// What changed in the guest's frame since this buffer was last written.
    stale: Region,
    /// Pixels a drawn cursor covers in this buffer, to put back.
    under: Option<(Region, Vec<u8>)>,
    /// The same for a [`Note`], which lies below the cursor.
    under_note: Option<(Region, Vec<u8>)>,
}

impl DumbBuf {
    fn at(&self, x: u32, y: u32) -> usize { y as usize * self.info.pitch as usize + x as usize * 4 }

    /// Take off what was drawn over the guest's picture.
    fn erase(&mut self) {
        let over = [self.under.take(), self.under_note.take()];
        for (r, saved) in over.into_iter().flatten() {
            for (i, row) in saved.chunks_exact(r.w as usize * 4).enumerate() {
                let at = self.at(r.x, r.y + i as u32);
                self.mem.bytes()[at..at + row.len()].copy_from_slice(row);
            }
        }
    }

    /// At the top, in the middle. Call only with nothing drawn in the buffer.
    fn draw_note(&mut self, n: &Note, w: u32, h: u32) {
        let r = Region { x: w.saturating_sub(n.w) / 2, y: (h / 24).min(h.saturating_sub(n.h)), w: n.w.min(w), h: n.h.min(h) };
        let mut saved = Vec::with_capacity(n.pixels.len());
        for (i, from) in n.pixels.chunks_exact(n.w as usize * 4).take(r.h as usize).enumerate() {
            let (at, len) = (self.at(r.x, r.y + i as u32), r.w as usize * 4);
            let row = &mut self.mem.bytes()[at..at + len];
            saved.extend_from_slice(row);
            row.copy_from_slice(&from[..len]);
        }
        self.under_note = Some((r, saved));
    }

    /// Call only with no cursor in the buffer.
    fn draw_cursor(&mut self, c: &Cursor, w: u32, h: u32) {
        let (cx, cy, r) = cursor_overlap(c.x, c.y, w, h);
        if r.w == 0 { return; }
        let n = r.w as usize * 4;
        let mut saved = Vec::with_capacity(n * r.h as usize);
        for i in 0..r.h {
            let at = self.at(r.x, r.y + i);
            let row = &mut self.mem.bytes()[at..at + n];
            saved.extend_from_slice(row);
            let from = ((cy + i as usize) * CURSOR_SIZE as usize + cx) * 4;
            for (d, s) in row.chunks_exact_mut(4).zip(c.argb[from..from + n].chunks_exact(4)) {
                blend(d, s);
            }
        }
        self.under = Some((r, saved));
    }
}

/// The guest's pointer, for guests that hand it over separately from the
/// frame. The display engine moves it when it can, which costs nothing;
/// otherwise it is drawn into the buffers.
#[derive(Default)]
struct Cursor {
    argb: Vec<u8>,
    visible: bool,
    x: i32,
    y: i32,
    hw: Option<(DumbInfo, Box<dyn DumbMem>)>,
    /// The hardware refused: draw it from now on.
    drawn: bool,
}

/// The KMS-copy tier's state: two dumb buffers at the guest's size/format.
struct CopyState {
    w: u32,
    h: u32,
    fourcc: u32,
    bufs: Vec<DumbBuf>,
    /// Index of the buffer currently on the plane.
    shown: Option<usize>,
}

/// Which display path is active (logged as `display tier: ...`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    /// Zero-copy; `None` until the first buffer has found a working flag.
    ZeroCopy(Option<u32>),
    KmsCopy,
    CpuScale,
}

impl Tier {
    pub fn describe(&self) -> String {
        match self {
            Tier::ZeroCopy(Some(f)) => format!("display tier: zero-copy (flags={f:#x})"),
            Tier::ZeroCopy(None) => "display tier: zero-copy (flags=untested)".into(),
            Tier::KmsCopy => "display tier: kms-copy".into(),
            Tier::CpuScale => "display tier: cpu-scale".into(),
        }
    }
}

/// The pure display-tier state machine over any `KmsOps`: zero-copy (cookie->fb
/// cache, export-flag ladder, sticky `failed`), then the KMS-copy tier (two
/// dumb buffers, sticky `copy_failed`). Any exhausted tier logs, undoes
/// possession, and from then on returns false without touching the device;
/// the last tier (the caller's `FbdevSink` CPU path) is mandatory.
pub struct ZeroCopy<O: KmsOps> {
    ops: O,
    cache: HashMap<u64, Entry>,
    /// Zero-copy ladder exhausted (or a non-ladder step failed): sticky.
    failed: bool,
    /// KMS-copy failed: sticky.
    copy_failed: bool,
    held: bool,
    /// Last dbuf shown, so a re-take can recommit without a new frame.
    last: Option<u64>,
    /// The export flag that worked; later buffers start here.
    winner: Option<u32>,
    copy: Option<CopyState>,
    cursor: Cursor,
    note: Option<Note>,
    tier: Tier,
    log: Box<dyn Fn(&str)>,
}

fn strerr(e: i32) -> String {
    format!("errno {e} ({})", std::io::Error::from_raw_os_error(e))
}

impl<O: KmsOps> ZeroCopy<O> {
    pub fn new(ops: O, log: Box<dyn Fn(&str)>) -> Self {
        ZeroCopy {
            ops, cache: HashMap::new(), failed: false, copy_failed: false, held: false,
            last: None, winner: None, copy: None, cursor: Cursor::default(), note: None, tier: Tier::ZeroCopy(None), log,
        }
    }
    pub fn failed(&self) -> bool { self.failed }
    pub fn copy_failed(&self) -> bool { self.copy_failed }
    /// Zero-copy is out and the KMS-copy tier is still usable.
    pub fn copy_live(&self) -> bool { self.failed && !self.copy_failed }
    pub fn holding(&self) -> bool { self.held }
    pub fn tier(&self) -> Tier { self.tier }
    pub fn winner(&self) -> Option<u32> { self.winner }
    pub fn has_last(&self) -> bool {
        (self.last.is_some() && !self.failed)
            || (!self.copy_failed && self.copy.as_ref().is_some_and(|c| c.shown.is_some()))
    }
    pub fn cached(&self, cookie: u64) -> Option<u32> { self.cache.get(&cookie).map(|e| e.fb) }
    pub fn cache_len(&self) -> usize { self.cache.len() }

    /// Start at the kms-copy tier when this dom0 is PV (contents of
    /// /sys/hypervisor/guest_type).
    pub fn rule_out_zero_copy_if_pv(&mut self, guest_type: &str) {
        if guest_type.trim() == "PV" {
            self.rule_out_zero_copy("a PV dom0 cannot export guest pages as dma-buf");
        }
    }

    pub fn rule_out_zero_copy(&mut self, why: &str) {
        if !self.failed {
            self.failed = true;
            self.tier = Tier::KmsCopy;
            (self.log)(&format!("zero-copy ruled out: {why}"));
        }
    }

    /// Log the starting tier (called once by `open`).
    pub fn announce_tier(&self) { (self.log)(&self.tier.describe()); }

    fn set_tier(&mut self, t: Tier) {
        if self.tier != t {
            self.tier = t;
            (self.log)(&t.describe());
        }
    }

    fn fail(&mut self, step: &str, e: i32) -> bool {
        if !self.failed {
            self.failed = true;
            (self.log)(&format!("zero-copy disabled: {step}: {}", strerr(e)));
            self.set_tier(if self.copy_failed { Tier::CpuScale } else { Tier::KmsCopy });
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

    /// Commit a cached entry to the plane (possession already ensured).
    fn commit_cached(&mut self, cookie: u64) -> Result<(), i32> {
        let Some(e) = self.cache.get(&cookie) else { return Err(libc::ENOENT) };
        let (fb, w, h) = (e.fb, e.w, e.h);
        let (mw, mh) = self.ops.mode_size();
        self.ops.show(fb, w, h, dst_rect(w, h, mw, mh))?;
        self.last = Some(cookie);
        Ok(())
    }

    fn show_cached(&mut self, cookie: u64) -> bool {
        if !self.cache.contains_key(&cookie) { return false; }
        if let Err((s, er)) = self.ensure_held() { return self.fail(s, er); }
        match self.commit_cached(cookie) {
            Ok(()) => true,
            Err(er) => self.fail("atomic-commit", er),
        }
    }

    /// One whole-chain attempt for a new buffer at `flags`: export -> PRIME ->
    /// ADDFB2 -> first commit. Cleans up after itself on error.
    fn try_rung(&mut self, v: &DbufView, fmt: u32, flags: u32) -> Result<(), (&'static str, i32)> {
        let fd = self.ops.export_dmabuf(v.domid, v.grefs, flags)
            .map_err(|e| ("gntdev-dmabuf-export", e))?;
        let handle = self.ops.prime_import(fd).map_err(|e| ("prime-fd-to-handle", e))?;
        let fb = match self.ops.add_fb(handle, v.width, v.height, fmt, v.stride, v.data_ofs) {
            Ok(f) => f,
            Err(e) => {
                self.ops.remove_fb(0, handle);
                return Err(("addfb2", e));
            }
        };
        self.cache.insert(v.cookie, Entry { fb, handle, w: v.width, h: v.height });
        if let Err(e) = self.commit_cached(v.cookie) {
            self.cache.remove(&v.cookie);
            self.ops.remove_fb(fb, handle);
            return Err(("atomic-commit", e));
        }
        Ok(())
    }

    /// Present one guest buffer. True = it is on the plane (no CPU copy
    /// needed); false = use the next tier (and always false once failed).
    pub fn present(&mut self, v: &DbufView) -> bool {
        if self.failed { return false; }
        if self.cache.contains_key(&v.cookie) {
            return self.show_cached(v.cookie);
        }
        let Some(fmt) = drm_format_for(v.fourcc) else {
            return self.fail("fourcc", libc::EINVAL);
        };
        if let Err((s, e)) = self.ensure_held() { return self.fail(s, e); }
        let mut last_err = ("gntdev-dmabuf-export", libc::EINVAL);
        for flags in rung_order(self.winner) {
            match self.try_rung(v, fmt, flags) {
                Ok(()) => {
                    if self.winner != Some(flags) {
                        self.winner = Some(flags);
                        (self.log)(&format!(
                            "zero-copy: gntdev export flags={flags:#x} ({}) worked", flag_name(flags)));
                        self.set_tier(Tier::ZeroCopy(Some(flags)));
                    }
                    (self.log)(&format!("imported dbuf {:#x} -> fb {}", v.cookie, self.cache[&v.cookie].fb));
                    return true;
                }
                Err((step, e)) => {
                    (self.log)(&format!(
                        "zero-copy rung flags={flags:#x} ({}) failed: {step}: {}",
                        flag_name(flags), strerr(e)));
                    last_err = (step, e);
                }
            }
        }
        self.fail(last_err.0, last_err.1)
    }

    /// Recommit the last shown buffer (panel re-take on an idle desktop).
    pub fn reshow(&mut self) -> bool {
        if !self.failed {
            return match self.last { Some(c) => self.show_cached(c), None => false };
        }
        if self.copy_failed { return false; }
        let Some(i) = self.copy.as_ref().and_then(|c| c.shown) else { return false };
        match self.commit_copy(i) {
            Ok(()) => true,
            Err((s, e)) => self.fail_copy(s, e),
        }
    }

    // ------------------------------------------------------------ KMS copy

    fn free_copy(&mut self) {
        if let Some(c) = self.copy.take() {
            for b in c.bufs {
                drop(b.mem); // munmap before the handle goes away
                self.ops.dumb_free(b.fb, b.info.handle);
            }
        }
    }

    fn fail_copy(&mut self, step: &str, e: i32) -> bool {
        if !self.copy_failed {
            self.copy_failed = true;
            (self.log)(&format!("kms-copy disabled: {step}: {}", strerr(e)));
            self.set_tier(Tier::CpuScale);
        }
        self.release();
        self.free_copy();
        false
    }

    /// Allocate the two dumb buffers (create, map, ADDFB2 each).
    fn alloc_copy(&mut self, w: u32, h: u32, fourcc: u32) -> Result<(), (&'static str, i32)> {
        let mut st = CopyState { w, h, fourcc, bufs: Vec::new(), shown: None };
        for _ in 0..2 {
            let info = match self.ops.dumb_create(w, h) {
                Ok(i) => i,
                Err(e) => { self.copy = Some(st); self.free_copy(); return Err(("create-dumb", e)); }
            };
            let mem = match self.ops.dumb_map(&info) {
                Ok(m) => m,
                Err(e) => {
                    self.ops.dumb_free(0, info.handle);
                    self.copy = Some(st); self.free_copy();
                    return Err(("map-dumb", e));
                }
            };
            match self.ops.add_fb(info.handle, w, h, fourcc, info.pitch, 0) {
                Ok(fb) => st.bufs.push(DumbBuf { info, fb, mem, stale: Region { x: 0, y: 0, w, h }, under: None, under_note: None }),
                Err(e) => {
                    drop(mem);
                    self.ops.dumb_free(0, info.handle);
                    self.copy = Some(st); self.free_copy();
                    return Err(("addfb2", e));
                }
            }
        }
        self.copy = Some(st);
        Ok(())
    }

    fn commit_copy(&mut self, i: usize) -> Result<(), (&'static str, i32)> {
        let newly_held = !self.held;
        self.ensure_held()?;
        let (fb, w, h) = {
            let c = self.copy.as_ref().ok_or(("atomic-commit", libc::ENOENT))?;
            (c.bufs[i].fb, c.w, c.h)
        };
        let (mw, mh) = self.ops.mode_size();
        self.ops.show(fb, w, h, dst_rect(w, h, mw, mh)).map_err(|e| ("atomic-commit", e))?;
        if let Some(c) = &mut self.copy { c.shown = Some(i); }
        if newly_held { self.show_hw_cursor(); }
        Ok(())
    }

    /// KMS-copy tier: memcpy the guest's mapped frame (`src`, row stride
    /// `src_stride`) into the back dumb buffer and flip to it with the same
    /// hardware scaling as zero-copy. True = on the plane; false = use the CPU
    /// path (always false once this tier has failed).
    pub fn present_copy(&mut self, src: &[u8], src_stride: usize, w: u32, h: u32, fourcc: u32) -> bool {
        self.present_region(src, src_stride, w, h, fourcc, Region { x: 0, y: 0, w, h }, true)
    }

    /// As [`Self::present_copy`], for a guest that says what it changed:
    /// `src` is the whole frame, `dirty` the part that differs from the last
    /// call. With `on_panel` false nothing is shown, but the change is kept,
    /// because the guest will not send it again.
    #[allow(clippy::too_many_arguments)] // a frame and what to do with it
    pub fn present_region(&mut self, src: &[u8], src_stride: usize, w: u32, h: u32, fourcc: u32,
                          dirty: Region, on_panel: bool) -> bool {
        if self.copy_failed { return false; }
        let Some(fmt) = drm_format_for(fourcc) else { return self.fail_copy("fourcc", libc::EINVAL) };
        if self.copy.as_ref().is_some_and(|c| (c.w, c.h, c.fourcc) != (w, h, fmt)) {
            self.free_copy(); // guest changed mode: reallocate at the new size
        }
        if self.copy.is_none() {
            if let Err((s, e)) = self.alloc_copy(w, h, fmt) { return self.fail_copy(s, e); }
            (self.log)(&format!("kms-copy: two {w}x{h} dumb buffers"));
        }
        let c = self.copy.as_mut().unwrap();
        for b in &mut c.bufs { b.stale = b.stale.union(dirty); }
        let back = match c.shown { Some(i) => 1 - i, None => 0 };
        let b = &mut c.bufs[back];
        b.erase();
        let r = std::mem::take(&mut b.stale);
        let (from, to, pitch) = (r.y as usize * src_stride + r.x as usize * 4, b.at(r.x, r.y), b.info.pitch as usize);
        let copied = match (src.get(from..), b.mem.bytes().get_mut(to..)) {
            (Some(src), Some(dst)) => copy_rows(dst, pitch, src, src_stride, r.w as usize * 4, r.h as usize),
            _ => Err(()),
        };
        if copied.is_err() {
            return self.fail_copy("copy-rows", libc::EINVAL);
        }
        if let Some(n) = &self.note { b.draw_note(n, w, h); }
        if self.cursor.drawn && self.cursor.visible { b.draw_cursor(&self.cursor, w, h); }
        if !on_panel {
            c.shown = Some(back);
            return true;
        }
        match self.commit_copy(back) {
            Ok(()) => true,
            Err((s, e)) => self.fail_copy(s, e),
        }
    }

    /// The guest turned its screen off: show black until it draws again.
    pub fn blank(&mut self) {
        let Some(c) = &mut self.copy else { return };
        for b in &mut c.bufs {
            b.mem.bytes().fill(0);
            (b.under, b.under_note) = (None, None);
            b.stale = Region { x: 0, y: 0, w: c.w, h: c.h };
        }
        if let (true, Some(i)) = (self.held, c.shown)
            && let Err((s, e)) = self.commit_copy(i)
        {
            self.fail_copy(s, e);
        }
    }

    // ------------------------------------------------------------- pointer

    /// New pointer image: [`CURSOR_SIZE`] squared, premultiplied ARGB; or none.
    pub fn set_cursor(&mut self, argb: Option<&[u8]>) {
        let row = CURSOR_SIZE as usize * 4;
        self.cursor.visible = argb.is_some_and(|a| a.len() == row * CURSOR_SIZE as usize);
        if let (true, Some(a)) = (self.cursor.visible, argb) {
            self.cursor.argb.clear();
            self.cursor.argb.extend_from_slice(a);
            if !self.cursor.drawn && self.cursor.hw.is_none() {
                let made = self.ops.dumb_create(CURSOR_SIZE, CURSOR_SIZE)
                    .and_then(|i| self.ops.dumb_map(&i).map(|m| (i, m)).inspect_err(|_| self.ops.dumb_free(0, i.handle)));
                match made {
                    Ok(hw) => self.cursor.hw = Some(hw),
                    Err(e) => self.draw_cursor_from_now_on(e),
                }
            }
            if let Some((info, mem)) = &mut self.cursor.hw {
                let _ = copy_rows(mem.bytes(), info.pitch as usize, a, row, row, CURSOR_SIZE as usize);
            }
        }
        if self.cursor.drawn { self.redraw_cursor() } else { self.show_hw_cursor() }
    }

    /// Top-left corner of the pointer image, in the guest's pixels.
    pub fn move_cursor(&mut self, x: i32, y: i32) {
        if (self.cursor.x, self.cursor.y) == (x, y) { return; }
        (self.cursor.x, self.cursor.y) = (x, y);
        if !self.cursor.visible { return; }
        if self.cursor.drawn { return self.redraw_cursor(); }
        if self.held && let Err(e) = self.place_hw_cursor() { self.draw_cursor_from_now_on(e); }
    }

    fn place_hw_cursor(&mut self) -> Result<(), i32> {
        let Some((w, h)) = self.copy.as_ref().map(|c| (c.w, c.h)) else { return Ok(()) };
        let (mw, mh) = self.ops.mode_size();
        let (dx, dy, dw, _) = dst_rect(w, h, mw, mh);
        let scale = (dw / w.max(1)).max(1) as i32;
        self.ops.cursor_move(dx + self.cursor.x * scale, dy + self.cursor.y * scale)
    }

    /// Give the display engine the current image and position, if we hold it.
    fn show_hw_cursor(&mut self) {
        let Some(handle) = self.cursor.hw.as_ref().map(|h| h.0.handle) else { return };
        if !self.held || self.cursor.drawn { return; }
        let shown = self.place_hw_cursor()
            .and_then(|()| self.ops.cursor_image(self.cursor.visible.then_some(handle)));
        if let Err(e) = shown { self.draw_cursor_from_now_on(e); }
    }

    fn draw_cursor_from_now_on(&mut self, e: i32) {
        (self.log)(&format!("no hardware cursor ({}); drawing it", strerr(e)));
        self.cursor.drawn = true;
        self.free_hw_cursor();
        self.redraw_cursor();
    }

    fn free_hw_cursor(&mut self) {
        if let Some((info, mem)) = self.cursor.hw.take() {
            drop(mem);
            self.ops.dumb_free(0, info.handle);
        }
    }

    /// Show this over the guest's picture, or nothing any more.
    pub fn set_note(&mut self, note: Option<Note>) {
        if self.note == note { return; }
        self.note = note;
        self.redraw_cursor();
    }

    /// Repaint what is drawn over the picture that is on the panel.
    fn redraw_cursor(&mut self) {
        let Some(c) = &mut self.copy else { return };
        let Some(i) = c.shown else { return };
        c.bufs[i].erase();
        if let Some(n) = &self.note { c.bufs[i].draw_note(n, c.w, c.h); }
        if self.cursor.drawn && self.cursor.visible { c.bufs[i].draw_cursor(&self.cursor, c.w, c.h); }
        if self.held && let Err((s, e)) = self.commit_copy(i) { self.fail_copy(s, e); }
    }

    /// Drop the cached fb for a destroyed/detached dbuf.
    pub fn detach(&mut self, cookie: u64) {
        if let Some(e) = self.cache.remove(&cookie) { self.ops.remove_fb(e.fb, e.handle); }
        if self.last == Some(cookie) { self.last = None; }
    }

    /// Give the CRTC back (restore + drop master). Idempotent.
    pub fn release(&mut self) {
        if self.held {
            // Or it would float over the console.
            if self.cursor.hw.is_some() { let _ = self.ops.cursor_image(None); }
            self.ops.release();
            self.held = false;
        }
    }
}

impl<O: KmsOps> Drop for ZeroCopy<O> {
    fn drop(&mut self) {
        self.release();
        let ents: Vec<Entry> = self.cache.drain().map(|(_, e)| e).collect();
        for e in ents { self.ops.remove_fb(e.fb, e.handle); }
        self.free_copy();
        self.free_hw_cursor();
    }
}

/// The real thing: `ZeroCopy` over a probed card.
pub type KmsSink = ZeroCopy<DrmDevice>;

impl KmsSink {
    /// Probe `/dev/dri/card*` and log the one-line summary. Does not take
    /// master and does not touch the panel.
    pub fn open(log: Box<dyn Fn(&str)>) -> Result<Self, String> {
        Ok(Self::over(DrmDevice::probe()?, log))
    }

    /// Light one particular monitor: the main one, or another `beside` those
    /// that are already lit.
    pub fn open_panel(p: &Panel, beside: &[&KmsSink], log: Box<dyn Fn(&str)>) -> Result<Self, String> {
        if p.connector_id == 0 { return Self::open(log); }
        let same: Vec<_> = beside.iter().filter(|k| k.ops.card.name == p.card).collect();
        let card = match same.first() { Some(k) => k.ops.card.clone(), None => Card::open(&p.card)? };
        let used: Vec<u32> = same.iter().flat_map(|k| [k.ops.crtc_id, k.ops.plane_id]).collect();
        let mut dev = DrmDevice::on_card(&card, Some(p.connector_id), &used)?;
        dev.extra = !beside.is_empty();
        Ok(Self::over(dev, log))
    }

    /// This monitor takes the place of the main one.
    pub fn become_main(&mut self) { self.ops.extra = false; }

    fn over(dev: DrmDevice, log: Box<dyn Fn(&str)>) -> Self {
        log(&format!(
            "zero-copy KMS: {}, crtc {}, plane {}, mode {}x{}",
            dev.card.name, dev.crtc_id, dev.plane_id, dev.mode.hdisplay, dev.mode.vdisplay
        ));
        let mut z = ZeroCopy::new(dev, log);
        // gntdev refuses dma-buf export in a PV domain outright
        // (gntdev_ioctl_dmabuf_exp_from_refs: xen_pv_domain() -> -EINVAL;
        // measured on metal 2026-12-05). Don't climb a ladder that cannot hold.
        let guest_type = std::fs::read_to_string("/sys/hypervisor/guest_type").unwrap_or_default();
        z.rule_out_zero_copy_if_pv(&guest_type);
        z.announce_tier();
        z
    }
}

/// A connected monitor: what it is, and where to light it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Panel {
    pub card: String,
    /// 0 if this kernel does not say (before 6.0).
    pub connector_id: u32,
    pub name: String,
    pub size: (u32, u32),
    pub edid: Option<Vec<u8>>,
}

/// The connected monitors from sysfs, the main one first: the built-in one if
/// there is one, else one on the integrated GPU. Then the others on its card,
/// then those on a second card that dom0 has a driver for.
pub fn panels() -> Vec<Panel> {
    panels_in(std::path::Path::new("/sys/class/drm"))
}

fn panels_in(drm: &std::path::Path) -> Vec<Panel> {
    let mut panels = connected_in(drm);
    if let Some(first) = panels.first().cloned() {
        panels.sort_by_key(|p| p.card != first.card); // otherwise as they are
        // Without numbers there is no telling them apart later.
        if panels.iter().any(|p| p.connector_id == 0) { panels.truncate(1); }
    }
    panels
}

/// As many monitors as a guest can have; the rest stay dark.
pub const MAX_PANELS: usize = 4;

/// Follows monitors as they are plugged in and out. Each keeps its place
/// while it is connected; a new one gets the first free place.
pub struct Monitors {
    drm: std::path::PathBuf,
    places: Vec<Option<Panel>>,
    /// The connectors that had a monitor at the last look.
    seen: std::collections::BTreeSet<String>,
}

impl Monitors {
    pub fn new(panels: Vec<Panel>) -> Self {
        Self::watching("/sys/class/drm".into(), panels)
    }

    fn watching(drm: std::path::PathBuf, panels: Vec<Panel>) -> Self {
        let seen = panels.iter().map(|p| format!("{}-{}", p.card, p.name)).collect();
        let mut places: Vec<_> = panels.into_iter().map(Some).collect();
        places.resize(MAX_PANELS, None);
        Monitors { drm, places, seen }
    }

    pub fn places(&self) -> &[Option<Panel>] { &self.places }

    /// Look again. True if something changed. Cheap while nothing does: it
    /// reads what the kernel already knows, one small file per connector.
    pub fn poll(&mut self) -> bool {
        // Numberless, so never more than the main one.
        if self.places.iter().flatten().any(|p| p.connector_id == 0) { return false; }
        let Ok(entries) = std::fs::read_dir(&self.drm) else { return false };
        let names = entries.filter_map(|e| e.ok()?.file_name().into_string().ok()).filter(|n| n.starts_with("card") && n.contains('-'));
        let read = |n: &str, f: &str| std::fs::read_to_string(self.drm.join(n).join(f)).unwrap_or_default();
        let now: std::collections::BTreeSet<String> = names.filter(|n| read(n, "status").trim() == "connected").collect();
        if now == self.seen { return false; }
        // The kernel notices the plug by itself, but asks the monitor what it
        // is (or forgets the last one) only when told to look.
        for n in now.symmetric_difference(&self.seen) {
            if !now.contains(n) || read(n, "modes").is_empty() {
                let _ = std::fs::write(self.drm.join(n).join("status"), "detect");
            }
        }
        self.seen = now;
        let mut found = connected_in(&self.drm);
        found.retain(|p| p.connector_id != 0);
        let before = self.places.clone();
        for p in &mut self.places {
            match p.as_ref().and_then(|p| found.iter().position(|f| f == p)) {
                Some(i) => { found.remove(i); }
                None => *p = None,
            }
        }
        for p in found {
            if let Some(free) = self.places.iter_mut().find(|p| p.is_none()) { *free = Some(p); }
        }
        self.places != before
    }
}

fn connected_in(drm: &std::path::Path) -> Vec<Panel> {
    let Ok(entries) = std::fs::read_dir(drm) else { return Vec::new() };
    let mut found: Vec<_> = entries
        .filter_map(|e| {
            let dir = e.ok()?.path();
            if std::fs::read_to_string(dir.join("status")).ok()?.trim() != "connected" { return None; }
            let modes = std::fs::read_to_string(dir.join("modes")).ok()?;
            let (w, h) = modes.lines().next()?.split_once('x')?;
            let h: String = h.chars().take_while(char::is_ascii_digit).collect(); // "1080i"
            let size = (w.parse().ok()?, h.parse().ok()?);
            let full = dir.file_name()?.to_string_lossy().into_owned();
            let (card, name) = full.split_once('-')?;
            let edid = std::fs::read(dir.join("edid")).ok().filter(|b| b.len() >= 128);
            let connector_id = std::fs::read_to_string(dir.join("connector_id")).ok()
                .and_then(|s| s.trim().parse().ok()).unwrap_or(0);
            let intel = std::fs::read_link(dir.join("device/device/driver")).ok()
                .is_some_and(|d| d.ends_with("i915") || d.ends_with("xe"));
            let panel = Panel { card: card.into(), connector_id, name: name.into(), size, edid };
            Some(((!name.starts_with("eDP"), !intel, full), panel))
        })
        .collect();
    found.sort_by(|a, b| a.0.cmp(&b.0));
    found.into_iter().map(|f| f.1).collect()
}

// ------------------------------------------------------------------ real DRM

/// An open card. Being its master is a property of the open file, so the
/// monitors on it share that: first one in, last one out.
struct Card { fd: OwnedFd, name: String, masters: std::cell::Cell<u32> }

impl Card {
    fn open(name: &str) -> Result<Rc<Card>, String> {
        let f = std::fs::OpenOptions::new().read(true).write(true)
            .open(format!("/dev/dri/{name}"))
            .map_err(|e| format!("open: {e}"))?;
        let fd: OwnedFd = f.into();
        let raw = fd.as_raw_fd();
        // We only want master while possessing the panel: a first opener with
        // no master is made master implicitly, so drop it straight away.
        let _ = dioctl_none(raw, DRM_IOCTL_DROP_MASTER);
        for cap in [DRM_CLIENT_CAP_UNIVERSAL_PLANES, DRM_CLIENT_CAP_ATOMIC] {
            let mut c = SetClientCap { capability: cap, value: 1 };
            dioctl(raw, DRM_IOCTL_SET_CLIENT_CAP, &mut c).map_err(|e| format!("client-cap: {}", strerr(e)))?;
        }
        Ok(Rc::new(Card { fd, name: name.to_string(), masters: std::cell::Cell::new(0) }))
    }
}

pub struct DrmDevice {
    card: Rc<Card>,
    /// Not the main monitor: turn it off when leaving, if it was off before.
    extra: bool,
    gntdev: Option<OwnedFd>,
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
        // Intel first: on a machine with two GPUs dom0 shows on the
        // integrated one. Any other driver with atomic modesetting will do.
        cards.sort_by_cached_key(|c| {
            let drv = std::fs::read_link(format!("/sys/class/drm/{c}/device/driver"))
                .ok()
                .and_then(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()))
                .unwrap_or_default();
            (drv != "i915" && drv != "xe", c.clone())
        });
        let mut why = String::from("no /dev/dri/card*");
        for c in cards {
            match Card::open(&c).and_then(|card| Self::on_card(&card, None, &[])) {
                Ok(d) => return Ok(d),
                Err(e) => why = format!("{c}: {e}"),
            }
        }
        Err(why)
    }

    /// Set up connector `wanted`, or the main one. `used` has the CRTCs and
    /// planes of the monitors that are already lit.
    fn on_card(card: &Rc<Card>, wanted: Option<u32>, used: &[u32]) -> Result<Self, String> {
        let raw = card.fd.as_raw_fd();
        let se = |what: &str, e: i32| format!("{what}: {}", strerr(e));
        let crtcs = read_ids(raw, DRM_IOCTL_MODE_GETRESOURCES,
            |r| &mut r.count_crtcs, |r| &mut r.crtc_id_ptr).map_err(|e| se("getresources", e))?;
        let conns = read_ids(raw, DRM_IOCTL_MODE_GETRESOURCES,
            |r| &mut r.count_connectors, |r| &mut r.connector_id_ptr).map_err(|e| se("getresources", e))?;

        // Connector: connected eDP first, else first connected.
        let mut best: Option<(u32, GetConnector, Vec<ModeInfo>, Vec<u32>)> = None;
        // The encoders lighting another monitor now: better not take theirs.
        let mut others: Vec<(u32, u32)> = Vec::new();
        for cid in conns {
            // Room for one mode, or the kernel would probe the monitor afresh,
            // which takes a while. SAFETY: plain old data.
            let mut one = unsafe { std::mem::zeroed::<ModeInfo>() };
            let mut g = GetConnector { connector_id: cid, count_modes: 1,
                modes_ptr: &mut one as *mut ModeInfo as u64, ..Default::default() };
            dioctl(raw, DRM_IOCTL_MODE_GETCONNECTOR, &mut g).map_err(|e| se("getconnector", e))?;
            others.push((cid, g.encoder_id));
            if g.connection != DRM_MODE_CONNECTED || g.count_modes == 0 { continue; }
            if wanted.is_some_and(|w| w != cid) { continue; }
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

        // CRTC: the current encoder's, else a possible one that is idle, else
        // the first possible one.
        let busy: Vec<u32> = others.iter().filter(|(c, e)| *c != connector_id && *e != 0).filter_map(|(_, e)| {
            let mut e = GetEncoder { encoder_id: *e, ..Default::default() };
            dioctl(raw, DRM_IOCTL_MODE_GETENCODER, &mut e).ok().map(|()| e.crtc_id)
        }).collect();
        let mut crtc_id = 0u32;
        let mut cand: Vec<u32> = vec![g.encoder_id];
        cand.extend(encs.iter().copied());
        for eid in cand {
            if eid == 0 { continue; }
            let mut e = GetEncoder { encoder_id: eid, ..Default::default() };
            dioctl(raw, DRM_IOCTL_MODE_GETENCODER, &mut e).map_err(|x| se("getencoder", x))?;
            if e.crtc_id != 0 && !used.contains(&e.crtc_id) { crtc_id = e.crtc_id; break; }
            let free = |i: &usize| e.possible_crtcs & (1 << i) != 0 && !used.contains(&crtcs[*i]);
            if let Some(i) = (0..crtcs.len()).find(|i| free(i) && !busy.contains(&crtcs[*i]))
                .or_else(|| (0..crtcs.len()).find(free)) {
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
            if p.possible_crtcs & (1 << crtc_idx) == 0 || used.contains(&pid) { continue; }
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
            card: card.clone(), extra: false, gntdev: None, connector_id, crtc_id, plane_id, mode,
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
        dioctl(self.card.fd.as_raw_fd(), DRM_IOCTL_MODE_ATOMIC, &mut a)
    }
}

impl KmsOps for DrmDevice {
    fn mode_size(&self) -> (u32, u32) { (self.mode.hdisplay as u32, self.mode.vdisplay as u32) }

    fn acquire(&mut self) -> Result<(), i32> {
        let raw = self.card.fd.as_raw_fd();
        if self.master { return Ok(()); }
        if self.card.masters.get() == 0 { dioctl_none(raw, DRM_IOCTL_SET_MASTER)?; }
        self.card.masters.set(self.card.masters.get() + 1);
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
        let raw = self.card.fd.as_raw_fd();
        if self.master {
            if let Some((fb_id, x, y, mode)) = self.saved.take() {
                let mut conn = self.connector_id;
                let mut c = CrtcCmd {
                    set_connectors_ptr: &mut conn as *mut u32 as u64, count_connectors: 1,
                    crtc_id: self.crtc_id, fb_id, x, y, gamma_size: 0, mode_valid: 1, mode,
                };
                let _ = dioctl(raw, DRM_IOCTL_MODE_SETCRTC, &mut c);
            } else if self.extra && self.modeset_done {
                // It was off. Left on, it would go on showing the guest.
                // SAFETY: plain old data; all zero means "off".
                let mut c = unsafe { std::mem::zeroed::<CrtcCmd>() };
                c.crtc_id = self.crtc_id;
                let _ = dioctl(raw, DRM_IOCTL_MODE_SETCRTC, &mut c);
            }
            self.card.masters.set(self.card.masters.get() - 1);
            if self.card.masters.get() == 0 { let _ = dioctl_none(raw, DRM_IOCTL_DROP_MASTER); }
            self.master = false;
        }
        self.modeset_done = false;
    }

    fn export_dmabuf(&mut self, domid: u32, grefs: &[u32], flags: u32) -> Result<RawFd, i32> {
        if self.gntdev.is_none() {
            let f = std::fs::OpenOptions::new().read(true).write(true)
                .open("/dev/xen/gntdev").map_err(|e| e.raw_os_error().unwrap_or(libc::ENODEV))?;
            self.gntdev = Some(f.into());
        }
        // {flags, count, fd, domid, refs[count]} -- header field order.
        let mut buf: Vec<u32> = vec![flags, grefs.len() as u32, 0, domid];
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
        dioctl(self.card.fd.as_raw_fd(), DRM_IOCTL_PRIME_FD_TO_HANDLE, &mut p)?;
        Ok(p.handle) // the GEM object holds its own dma-buf reference
    }

    fn add_fb(&mut self, handle: u32, w: u32, h: u32, fourcc: u32, stride: u32, offset: u32)
        -> Result<u32, i32> {
        let mut f = FbCmd2 { width: w, height: h, pixel_format: fourcc,
            flags: DRM_MODE_FB_MODIFIERS, ..Default::default() };
        f.handles[0] = handle; f.pitches[0] = stride; f.offsets[0] = offset;
        f.modifier[0] = DRM_FORMAT_MOD_LINEAR;
        if dioctl(self.card.fd.as_raw_fd(), DRM_IOCTL_MODE_ADDFB2, &mut f).is_err() {
            // Simpler drivers take no modifiers; linear is all they have.
            f.flags = 0;
            dioctl(self.card.fd.as_raw_fd(), DRM_IOCTL_MODE_ADDFB2, &mut f)?;
        }
        Ok(f.fb_id)
    }

    fn remove_fb(&mut self, fb: u32, handle: u32) {
        let raw = self.card.fd.as_raw_fd();
        if fb != 0 { let mut id = fb; let _ = dioctl(raw, DRM_IOCTL_MODE_RMFB, &mut id); }
        let mut g = [handle, 0u32];
        let _ = dioctl(raw, DRM_IOCTL_GEM_CLOSE, &mut g);
    }

    fn dumb_create(&mut self, w: u32, h: u32) -> Result<DumbInfo, i32> { self.dumb_create_impl(w, h) }
    fn dumb_map(&mut self, d: &DumbInfo) -> Result<Box<dyn DumbMem>, i32> { self.dumb_map_impl(d) }
    fn dumb_free(&mut self, fb: u32, handle: u32) {
        let raw = self.card.fd.as_raw_fd();
        if fb != 0 { let mut id = fb; let _ = dioctl(raw, DRM_IOCTL_MODE_RMFB, &mut id); }
        let mut d = DestroyDumb { handle };
        let _ = dioctl(raw, DRM_IOCTL_MODE_DESTROY_DUMB, &mut d);
    }

    fn cursor_image(&mut self, handle: Option<u32>) -> Result<(), i32> {
        let mut c = CursorCmd { flags: DRM_MODE_CURSOR_BO, crtc_id: self.crtc_id, ..Default::default() };
        if let Some(h) = handle { (c.handle, c.width, c.height) = (h, CURSOR_SIZE, CURSOR_SIZE); }
        dioctl(self.card.fd.as_raw_fd(), DRM_IOCTL_MODE_CURSOR, &mut c)
    }

    fn cursor_move(&mut self, x: i32, y: i32) -> Result<(), i32> {
        let mut c = CursorCmd { flags: DRM_MODE_CURSOR_MOVE, crtc_id: self.crtc_id, x, y, ..Default::default() };
        dioctl(self.card.fd.as_raw_fd(), DRM_IOCTL_MODE_CURSOR, &mut c)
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
                dioctl(self.card.fd.as_raw_fd(), DRM_IOCTL_MODE_CREATEPROPBLOB, &mut b)?;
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

/// mmap of a dumb buffer on the DRM fd.
struct MmapMem { ptr: *mut u8, len: usize }
impl DumbMem for MmapMem {
    fn bytes(&mut self) -> &mut [u8] {
        // Safety: ptr/len came from a successful MAP_SHARED mmap we own.
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }
}
impl Drop for MmapMem {
    fn drop(&mut self) {
        // Safety: unmapping exactly what mmap returned.
        unsafe { libc::munmap(self.ptr as *mut libc::c_void, self.len); }
    }
}

impl DrmDevice {
    fn dumb_create_impl(&mut self, w: u32, h: u32) -> Result<DumbInfo, i32> {
        let mut c = CreateDumb { width: w, height: h, bpp: 32, ..Default::default() };
        dioctl(self.card.fd.as_raw_fd(), DRM_IOCTL_MODE_CREATE_DUMB, &mut c)?;
        Ok(DumbInfo { handle: c.handle, pitch: c.pitch, size: c.size })
    }
}

impl DrmDevice {
    fn dumb_map_impl(&mut self, d: &DumbInfo) -> Result<Box<dyn DumbMem>, i32> {
        let mut m = MapDumb { handle: d.handle, ..Default::default() };
        dioctl(self.card.fd.as_raw_fd(), DRM_IOCTL_MODE_MAP_DUMB, &mut m)?;
        // Safety: standard dumb-buffer mmap of the fake offset the kernel gave.
        let p = unsafe {
            libc::mmap(std::ptr::null_mut(), d.size as usize, libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED, self.card.fd.as_raw_fd(), m.offset as libc::off_t)
        };
        if p == libc::MAP_FAILED { return Err(errno()); }
        Ok(Box::new(MmapMem { ptr: p as *mut u8, len: d.size as usize }))
    }
}

impl Drop for DrmDevice {
    fn drop(&mut self) {
        if self.mode_blob != 0 {
            let mut id = self.mode_blob;
            let _ = dioctl(self.card.fd.as_raw_fd(), DRM_IOCTL_MODE_DESTROYPROPBLOB, &mut id);
        }
    }
}

// -------------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;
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
        assert_eq!(DRM_IOCTL_MODE_CREATE_DUMB as u64, 0xc02064b2);
        assert_eq!(DRM_IOCTL_MODE_MAP_DUMB as u64, 0xc01064b3);
        assert_eq!(DRM_IOCTL_MODE_DESTROY_DUMB as u64, 0xc00464b4);
        assert_eq!(GNTDEV_DMA_FLAG_WC, 1); // gntdev.h via gcc
        assert_eq!(GNTDEV_DMA_FLAG_COHERENT, 2);
        assert_eq!(size_of::<CreateDumb>(), 32);
        assert_eq!(size_of::<MapDumb>(), 16);
        assert_eq!(size_of::<DestroyDumb>(), 4);
        assert_eq!(size_of::<CursorCmd>(), 28);
        assert_eq!(DRM_IOCTL_MODE_CURSOR as u64, 0xc01c64a3);
        assert_eq!(DRM_IOCTL_MODE_ADDFB2 as u64, 0xc06864b8);
        assert_eq!(DRM_IOCTL_MODE_OBJ_GETPROPERTIES as u64, 0xc02064b9);
        assert_eq!(DRM_IOCTL_MODE_ATOMIC as u64, 0xc03864bc);
        assert_eq!(DRM_IOCTL_MODE_CREATEPROPBLOB as u64, 0xc01064bd);
        assert_eq!(DRM_IOCTL_MODE_DESTROYPROPBLOB as u64, 0xc00464be);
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

    /// Shared, test-inspectable dumb memory.
    struct SharedMem(Rc<std::cell::UnsafeCell<Vec<u8>>>);
    impl DumbMem for SharedMem {
        fn bytes(&mut self) -> &mut [u8] {
            // Safety: single-threaded test; no other reference is live while
            // the state machine writes.
            unsafe { &mut *self.0.get() }
        }
    }
    type Mems = Rc<RefCell<Vec<Rc<std::cell::UnsafeCell<Vec<u8>>>>>>;

    struct Fake {
        calls: Rc<RefCell<Calls>>,
        /// The step that fails (for any flag unless `works_with` matches).
        fail_at: Option<&'static str>,
        /// When set, `fail_at` only fails for exports with a different flag.
        works_with: Option<u32>,
        cur_flag: u32,
        next_fb: u32,
        pitch: u32,
        mems: Mems,
    }
    impl Fake {
        fn step(&self, s: &str) -> Result<(), i32> {
            self.calls.borrow_mut().v.push(s.to_string());
            let bad = self.fail_at == Some(s)
                && self.works_with.is_none_or(|w| w != self.cur_flag);
            if bad { Err(libc::EINVAL) } else { Ok(()) }
        }
    }
    impl KmsOps for Fake {
        fn mode_size(&self) -> (u32, u32) { (3840, 2400) }
        fn acquire(&mut self) -> Result<(), i32> {
            self.calls.borrow_mut().v.push("set-master".into());
            if self.fail_at == Some("set-master") { Err(libc::EINVAL) } else { Ok(()) }
        }
        fn release(&mut self) { self.calls.borrow_mut().v.push("release".into()); }
        fn export_dmabuf(&mut self, _: u32, _: &[u32], flags: u32) -> Result<RawFd, i32> {
            self.cur_flag = flags;
            self.calls.borrow_mut().v.push(format!("export{flags}"));
            self.step("gntdev-dmabuf-export").map(|_| 99)
        }
        fn prime_import(&mut self, _: RawFd) -> Result<u32, i32> {
            self.step("prime-fd-to-handle").map(|_| 7)
        }
        fn add_fb(&mut self, _: u32, _: u32, _: u32, _: u32, _: u32, _: u32) -> Result<u32, i32> {
            self.step("addfb2")?; self.next_fb += 1; Ok(self.next_fb)
        }
        fn remove_fb(&mut self, fb: u32, _: u32) { self.calls.borrow_mut().v.push(format!("rmfb{fb}")); }
        fn show(&mut self, fb: u32, _: u32, _: u32, _: (i32, i32, u32, u32)) -> Result<(), i32> {
            self.calls.borrow_mut().v.push(format!("show{fb}"));
            self.step("atomic-commit")
        }
        fn dumb_create(&mut self, w: u32, h: u32) -> Result<DumbInfo, i32> {
            self.step("create-dumb")?;
            let n = self.mems.borrow().len() as u32;
            let pitch = self.pitch.max(w * 4);
            Ok(DumbInfo { handle: 100 + n, pitch, size: pitch as u64 * h as u64 })
        }
        fn dumb_map(&mut self, d: &DumbInfo) -> Result<Box<dyn DumbMem>, i32> {
            self.step("map-dumb")?;
            let m = Rc::new(std::cell::UnsafeCell::new(vec![0u8; d.size as usize]));
            self.mems.borrow_mut().push(m.clone());
            Ok(Box::new(SharedMem(m)))
        }
        fn dumb_free(&mut self, fb: u32, handle: u32) {
            self.calls.borrow_mut().v.push(format!("dumbfree fb{fb} h{handle}"));
        }
        fn cursor_image(&mut self, handle: Option<u32>) -> Result<(), i32> {
            self.calls.borrow_mut().v.push(format!("cursor{handle:?}"));
            self.step("cursor")
        }
        fn cursor_move(&mut self, x: i32, y: i32) -> Result<(), i32> {
            self.calls.borrow_mut().v.push(format!("at{x},{y}"));
            Ok(())
        }
    }

    struct Rig {
        z: ZeroCopy<Fake>,
        calls: Rc<RefCell<Calls>>,
        logs: Rc<RefCell<Vec<String>>>,
        mems: Mems,
    }
    fn rig(fail_at: Option<&'static str>, works_with: Option<u32>, pitch: u32) -> Rig {
        let calls = Rc::new(RefCell::new(Calls::default()));
        let logs = Rc::new(RefCell::new(Vec::new()));
        let mems: Mems = Rc::new(RefCell::new(Vec::new()));
        let l = logs.clone();
        let z = ZeroCopy::new(
            Fake { calls: calls.clone(), fail_at, works_with, cur_flag: 0, next_fb: 40, pitch,
                   mems: mems.clone() },
            Box::new(move |s| l.borrow_mut().push(s.to_string())));
        Rig { z, calls, logs, mems }
    }
    fn pipe(fail_at: Option<&'static str>)
        -> (ZeroCopy<Fake>, Rc<RefCell<Calls>>, Rc<RefCell<Vec<String>>>) {
        let r = rig(fail_at, None, 0);
        (r.z, r.calls, r.logs)
    }

    const XR24: u32 = DRM_FORMAT_XRGB8888;
    fn view(cookie: u64, fourcc: u32, grefs: &[u32]) -> DbufView<'_> {
        DbufView { domid: 3, cookie, grefs, width: 1920, height: 1200, stride: 7680, fourcc, data_ofs: 0 }
    }
    fn n(c: &Rc<RefCell<Calls>>, s: &str) -> usize { c.borrow().v.iter().filter(|x| *x == s).count() }
    fn count_logs(l: &Rc<RefCell<Vec<String>>>, prefix: &str) -> usize {
        l.borrow().iter().filter(|s| s.starts_with(prefix)).count()
    }

    #[test]
    fn success_imports_once_per_cookie_and_logs_it() {
        let (mut z, calls, logs) = pipe(None);
        let g = [1u32, 2, 3];
        assert!(z.present(&view(0xabc, XR24, &g)));
        assert!(z.present(&view(0xabc, XR24, &g)));
        assert_eq!(n(&calls, "gntdev-dmabuf-export"), 1);
        assert_eq!(n(&calls, "atomic-commit"), 2);
        assert_eq!(logs.borrow().as_slice(), [
            "zero-copy: gntdev export flags=0x0 (default) worked",
            "display tier: zero-copy (flags=0x0)",
            "imported dbuf 0xabc -> fb 41",
        ]);
        assert!(z.holding());
        assert_eq!(z.tier(), Tier::ZeroCopy(Some(0)));
    }

    #[test]
    fn an_error_at_each_step_exhausts_the_ladder_then_is_sticky() {
        for step in ["gntdev-dmabuf-export", "prime-fd-to-handle", "addfb2", "atomic-commit"] {
            let (mut z, calls, logs) = pipe(Some(step));
            let g = [1u32];
            assert!(!z.present(&view(1, XR24, &g)), "{step}");
            assert!(z.failed(), "{step}");
            // Every rung was tried once, in ladder order.
            let exports: Vec<_> = calls.borrow().v.iter().filter(|s| s.starts_with("export")).cloned().collect();
            assert_eq!(exports, ["export0", "export1", "export2"], "{step}");
            assert_eq!(count_logs(&logs, "zero-copy rung flags="), 3, "{step}");
            let before = calls.borrow().v.len();
            assert!(!z.present(&view(1, XR24, &g)), "{step}");
            assert!(!z.present(&view(2, XR24, &g)), "{step}");
            assert!(!z.reshow() || z.copy_live());
            assert_eq!(calls.borrow().v.len(), before, "{step}: retried the device");
            let l = logs.borrow();
            let disabled: Vec<_> = l.iter().filter(|s| s.starts_with("zero-copy disabled")).collect();
            assert_eq!(disabled.len(), 1, "{step}");
            assert!(disabled[0].starts_with(&format!("zero-copy disabled: {step}: errno 22")), "{}", disabled[0]);
            assert!(!z.holding(), "{step}: still holding after failure");
            assert_eq!(z.tier(), Tier::KmsCopy, "{step}");
            assert!(z.cache_len() == 0, "{step}: leaked a cache entry");
        }
    }

    #[test]
    fn set_master_failure_is_sticky_with_no_ladder() {
        let (mut z, calls, logs) = pipe(Some("set-master"));
        assert!(!z.present(&view(1, XR24, &[1])));
        assert!(z.failed());
        assert_eq!(n(&calls, "export0"), 0);
        assert_eq!(count_logs(&logs, "zero-copy rung"), 0);
        assert!(logs.borrow().iter().any(|s| s.starts_with("zero-copy disabled: set-master: errno 22")));
    }

    #[test]
    fn ladder_advances_per_rung_remembers_the_winner_and_logs_once() {
        for (win, name) in [(1u32, "WC"), (2, "COHERENT")] {
            // Fail at addfb2 on every flag except `win`.
            let mut r = rig(Some("addfb2"), Some(win), 0);
            let g = [1u32];
            assert!(r.z.present(&view(1, XR24, &g)));
            assert_eq!(r.z.winner(), Some(win));
            let rungs = if win == 1 { 1 } else { 2 };
            assert_eq!(count_logs(&r.logs, "zero-copy rung flags="), rungs);
            assert_eq!(count_logs(&r.logs, "zero-copy: gntdev export flags="), 1);
            assert!(r.logs.borrow().iter().any(|s|
                s == &format!("zero-copy: gntdev export flags={win:#x} ({name}) worked")));
            assert!(r.logs.borrow().iter().any(|s| s == &format!("display tier: zero-copy (flags={win:#x})")));
            // A failed rung's handle is released (addfb2 failure -> rmfb0).
            assert_eq!(n(&r.calls, "rmfb0"), rungs);
            // The next buffer starts at the winner: no further rung failures.
            let before = r.logs.borrow().len();
            let exports_before = r.calls.borrow().v.iter().filter(|s| s.starts_with("export")).count();
            assert!(r.z.present(&view(2, XR24, &g)));
            let exports: Vec<_> = r.calls.borrow().v.iter().filter(|s| s.starts_with("export")).cloned().collect();
            assert_eq!(exports[exports_before], format!("export{win}"));
            assert_eq!(exports.len(), exports_before + 1);
            assert_eq!(r.logs.borrow().len(), before + 1); // just "imported dbuf"
            assert!(!r.z.failed());
        }
    }

    #[test]
    fn a_first_commit_failure_on_one_rung_retries_the_whole_chain() {
        let mut r = rig(Some("atomic-commit"), Some(2), 0);
        assert!(r.z.present(&view(1, XR24, &[1])));
        assert_eq!(r.z.winner(), Some(2));
        // The two failed rungs' fbs were removed again; only the winner is cached.
        assert_eq!(r.z.cache_len(), 1);
        assert_eq!(n(&r.calls, "rmfb41") + n(&r.calls, "rmfb42"), 2);
        assert_eq!(r.z.cached(1), Some(43));
    }

    #[test]
    fn rung_order_puts_the_winner_first() {
        assert_eq!(rung_order(None), [0, 1, 2]);
        assert_eq!(rung_order(Some(1)), [1, 0, 2]);
        assert_eq!(rung_order(Some(2)), [2, 0, 1]);
        assert_eq!(rung_order(Some(0)), [0, 1, 2]);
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

    // ---- stride-honouring copy

    #[test]
    fn copy_rows_honours_both_strides_and_never_overruns() {
        // 3 rows of 8 bytes; src stride 12, dst pitch 16.
        let src: Vec<u8> = (0..(2 * 12 + 8) as u8).collect();
        let mut dst = vec![0xEEu8; 2 * 16 + 8];
        assert!(copy_rows(&mut dst, 16, &src, 12, 8, 3).is_ok());
        for r in 0..3 {
            assert_eq!(&dst[r * 16..r * 16 + 8], &src[r * 12..r * 12 + 8], "row {r}");
        }
        // Padding in the destination is untouched.
        assert_eq!(&dst[8..16], &[0xEE; 8]);
        // Equal strides take the single-memcpy path with the same result.
        let mut d2 = vec![0u8; src.len()];
        assert!(copy_rows(&mut d2, 12, &src, 12, 8, 3).is_ok());
        assert_eq!(&d2[12..20], &src[12..20]);
        // Short source, short destination, stride shorter than a row: refused.
        assert!(copy_rows(&mut dst, 16, &src[..src.len() - 1], 12, 8, 3).is_err());
        let mut small = vec![0u8; 2 * 16 + 7];
        assert!(copy_rows(&mut small, 16, &src, 12, 8, 3).is_err());
        assert!(copy_rows(&mut dst, 16, &src, 7, 8, 3).is_err());
    }

    // ---- tier transitions and the KMS-copy tier

    fn copy_rig(fail_at: Option<&'static str>) -> Rig {
        // Dumb pitch wider than a 4x2 frame's rows (64 > 16) to prove strides.
        let mut r = rig(fail_at, None, 64);
        // Force zero-copy out first (fourcc is irrelevant: use a failing export).
        r.z.failed = true;
        r.z.tier = Tier::KmsCopy;
        r
    }
    fn frame(fill: u8) -> Vec<u8> {
        // 4x2 XR24 frame, source stride 24 (8 bytes of padding per row).
        let mut f = vec![0xAAu8; 24 * 2];
        for r in 0..2 { for b in 0..16 { f[r * 24 + b] = fill.wrapping_add((r * 16 + b) as u8); } }
        f
    }

    #[test]
    fn zero_copy_failure_then_kms_copy_then_cpu_scale() {
        let mut r = rig(Some("gntdev-dmabuf-export"), None, 0);
        assert!(!r.z.present(&view(1, XR24, &[1])));
        assert_eq!(r.z.tier(), Tier::KmsCopy);
        assert!(r.z.copy_live());
        // KMS copy works on this fake (the export step is not on its path).
        let f = frame(1);
        assert!(r.z.present_copy(&f, 24, 4, 2, XR24));
        assert!(r.z.copy_live());
        assert_eq!(r.z.tier(), Tier::KmsCopy);
        // Now KMS copy fails too (commit refused): sticky -> cpu-scale.
        r.z.ops.fail_at = Some("atomic-commit");
        assert!(!r.z.present_copy(&f, 24, 4, 2, XR24));
        assert_eq!(r.z.tier(), Tier::CpuScale);
        assert!(r.z.copy_failed() && !r.z.copy_live());
        let before = r.calls.borrow().v.len();
        assert!(!r.z.present_copy(&f, 24, 4, 2, XR24));
        assert!(!r.z.reshow());
        assert_eq!(r.calls.borrow().v.len(), before, "retried the device after sticky failure");
        let tiers: Vec<String> = r.logs.borrow().iter().filter(|s| s.starts_with("display tier:")).cloned().collect();
        assert_eq!(tiers, ["display tier: kms-copy", "display tier: cpu-scale"]);
        assert_eq!(count_logs(&r.logs, "kms-copy disabled: atomic-commit: errno 22"), 1);
        // Both dumb buffers were freed when the tier failed.
        assert_eq!(n(&r.calls, "dumbfree fb41 h100") + n(&r.calls, "dumbfree fb42 h101"), 2);
    }

    #[test]
    fn kms_copy_alternates_buffers_and_copies_rows_with_strides() {
        let mut r = copy_rig(None);
        let (f1, f2) = (frame(10), frame(50));
        assert!(r.z.present_copy(&f1, 24, 4, 2, XR24));
        assert!(r.z.present_copy(&f2, 24, 4, 2, XR24));
        assert!(r.z.present_copy(&f1, 24, 4, 2, XR24));
        // Buffers alternate: fb41, fb42, fb41 (first alloc used fb 41/42).
        let shows: Vec<String> = r.calls.borrow().v.iter().filter(|s| s.starts_with("show")).cloned().collect();
        assert_eq!(shows, ["show41", "show42", "show41"]);
        // Buffer 1 holds f2's rows at the dumb pitch (64), not the source stride.
        let mems = r.mems.borrow();
        let m1 = unsafe { &*mems[1].get() };
        for row in 0..2 {
            assert_eq!(&m1[row * 64..row * 64 + 16], &f2[row * 24..row * 24 + 16], "row {row}");
        }
        assert_eq!(count_logs(&r.logs, "kms-copy: two 4x2 dumb buffers"), 1);
        assert!(r.z.has_last());
    }

    #[test]
    fn kms_copy_reshow_and_mode_change() {
        let mut r = copy_rig(None);
        let f = frame(3);
        assert!(r.z.present_copy(&f, 24, 4, 2, XR24));
        r.z.release();
        assert!(!r.z.holding());
        assert!(r.z.has_last());
        assert!(r.z.reshow());
        assert!(r.z.holding());
        // New guest size: the old pair is freed, a new pair allocated.
        let big = vec![0u8; 8 * 4 * 4];
        assert!(r.z.present_copy(&big, 32, 8, 4, XR24));
        assert_eq!(n(&r.calls, "dumbfree fb41 h100") + n(&r.calls, "dumbfree fb42 h101"), 2);
        assert_eq!(count_logs(&r.logs, "kms-copy: two 8x4 dumb buffers"), 1);
    }

    #[test]
    fn dumb_buffers_are_freed_on_drop() {
        let r = {
            let mut r = copy_rig(None);
            assert!(r.z.present_copy(&frame(1), 24, 4, 2, XR24));
            r
        };
        let Rig { z, calls, .. } = r;
        assert_eq!(n(&calls, "dumbfree fb41 h100"), 0);
        drop(z);
        assert_eq!(n(&calls, "dumbfree fb41 h100"), 1);
        assert_eq!(n(&calls, "dumbfree fb42 h101"), 1);
        // ...and DRM master was handed back before they went.
        let v = calls.borrow().v.clone();
        let rel = v.iter().rposition(|s| s == "release").unwrap();
        let fr = v.iter().position(|s| s.starts_with("dumbfree")).unwrap();
        assert!(rel < fr);
    }

    #[test]
    fn kms_copy_failure_at_each_step_is_sticky_and_cleans_up() {
        for step in ["set-master", "create-dumb", "map-dumb", "addfb2", "atomic-commit"] {
            let mut r = copy_rig(Some(step));
            assert!(!r.z.present_copy(&frame(1), 24, 4, 2, XR24), "{step}");
            assert!(r.z.copy_failed(), "{step}");
            assert_eq!(r.z.tier(), Tier::CpuScale, "{step}");
            assert!(!r.z.holding(), "{step}");
            assert_eq!(count_logs(&r.logs, &format!("kms-copy disabled: {step}: errno 22")), 1, "{step}");
            let before = r.calls.borrow().v.len();
            assert!(!r.z.present_copy(&frame(1), 24, 4, 2, XR24));
            assert_eq!(r.calls.borrow().v.len(), before, "{step}");
        }
        // Source too small for the frame: refused without touching the plane.
        let mut r = copy_rig(None);
        assert!(!r.z.present_copy(&[0u8; 10], 24, 4, 2, XR24));
        assert_eq!(n(&r.calls, "show41"), 0);
        assert!(r.z.copy_failed());
    }

    #[test]
    fn a_pv_dom0_starts_at_kms_copy_and_never_tries_export() {
        let mut r = rig(None, None, 0);
        r.z.rule_out_zero_copy_if_pv("PVH\n");
        assert!(!r.z.failed());
        r.z.rule_out_zero_copy_if_pv("PV\n");
        assert!(r.z.failed() && r.z.copy_live());
        assert_eq!(r.z.tier(), Tier::KmsCopy);
    }

    #[test]
    fn announce_tier_names_the_start() {
        let r = rig(None, None, 0);
        r.z.announce_tier();
        assert_eq!(r.logs.borrow().as_slice(), ["display tier: zero-copy (flags=untested)"]);
        assert_eq!(Tier::CpuScale.describe(), "display tier: cpu-scale");
        assert_eq!(Tier::KmsCopy.describe(), "display tier: kms-copy");
    }

    /// An 80x70 frame whose every pixel is `v`.
    fn flat(v: u8) -> Vec<u8> { vec![v; 80 * 70 * 4] }
    fn px(r: &Rig, buf: usize, x: usize, y: usize) -> u8 {
        // Safety: nothing else touches the memory during the read.
        unsafe { (&*r.mems.borrow()[buf].get())[(y * 80 + x) * 4] }
    }
    fn region(x: u32, y: u32, w: u32, h: u32) -> Region { Region { x, y, w, h } }

    #[test]
    fn a_region_reaches_both_buffers_and_nothing_else_is_copied() {
        let mut r = copy_rig(None);
        let show = |r: &mut Rig, v, d| assert!(r.z.present_region(&flat(v), 320, 80, 70, XR24, d, true));
        show(&mut r, 1, region(0, 0, 80, 70)); // buffer 0: all of it
        show(&mut r, 2, region(4, 4, 2, 2)); // buffer 1: never written, so all of it
        assert_eq!((px(&r, 1, 0, 0), px(&r, 1, 4, 4)), (2, 2));
        show(&mut r, 3, region(10, 10, 1, 1)); // buffer 0: this one and the last
        assert_eq!((px(&r, 0, 10, 10), px(&r, 0, 4, 4)), (3, 3));
        assert_eq!((px(&r, 0, 0, 0), px(&r, 0, 79, 69)), (1, 1));
        show(&mut r, 4, region(0, 0, 1, 1)); // buffer 1: 10,10 from last time
        assert_eq!((px(&r, 1, 0, 0), px(&r, 1, 10, 10), px(&r, 1, 40, 40)), (4, 4, 2));
    }

    #[test]
    fn changes_made_while_the_panel_is_released_are_kept() {
        let mut r = copy_rig(None);
        assert!(r.z.present_region(&flat(1), 320, 80, 70, XR24, region(0, 0, 80, 70), true));
        r.z.release();
        let shows = r.calls.borrow().v.iter().filter(|c| c.starts_with("show")).count();
        assert!(r.z.present_region(&flat(9), 320, 80, 70, XR24, region(7, 7, 1, 1), false));
        assert!(!r.z.holding());
        assert_eq!(r.calls.borrow().v.iter().filter(|c| c.starts_with("show")).count(), shows);
        assert!(r.z.has_last() && r.z.reshow());
        assert_eq!(px(&r, 1, 7, 7), 9);
        assert_eq!(r.calls.borrow().v.last().unwrap(), "atomic-commit");
        assert_eq!(n(&r.calls, "show42"), 1, "the newer buffer is the one re-shown");
    }

    #[test]
    fn a_region_outside_the_frame_fails_instead_of_panicking() {
        let mut r = copy_rig(None);
        assert!(r.z.present_region(&flat(1), 320, 80, 70, XR24, region(0, 0, 80, 70), true));
        assert!(!r.z.present_region(&flat(1), 320, 80, 70, XR24, region(0, 69, 80, 2), true));
        assert!(r.z.copy_failed());
    }

    #[test]
    fn the_hardware_cursor_moves_without_a_frame() {
        let mut r = copy_rig(None);
        r.z.set_cursor(Some(&[255; 64 * 64 * 4])); // before there is a panel
        r.z.move_cursor(3, 4);
        assert!(r.z.present_region(&flat(1), 320, 80, 70, XR24, region(0, 0, 80, 70), true));
        // 80x70 in 3840x2400 is scaled 34 times and centred.
        assert_eq!(n(&r.calls, &format!("at{},{}", 560 + 3 * 34, 10 + 4 * 34)), 1);
        assert_eq!(n(&r.calls, "cursorSome(100)"), 1);
        let frames = n(&r.calls, "atomic-commit");
        r.z.move_cursor(-5, 0);
        assert_eq!(r.calls.borrow().v.last().unwrap(), &format!("at{},10", 560 - 5 * 34));
        assert_eq!(n(&r.calls, "atomic-commit"), frames);
        assert_eq!(px(&r, 1, 3, 4), 1, "nothing drawn into the frame");
        r.z.release();
        assert_eq!(n(&r.calls, "cursorNone"), 1, "it must not float over the console");
    }

    #[test]
    fn a_note_lies_over_the_picture_and_leaves_no_trace() {
        let mut r = copy_rig(None);
        assert!(r.z.present_region(&flat(10), 320, 80, 70, XR24, region(0, 0, 80, 70), true));
        r.z.set_note(Some(Note { w: 20, h: 10, pixels: vec![200; 800] })); // at 30,2
        assert_eq!((px(&r, 0, 29, 2), px(&r, 0, 30, 2), px(&r, 0, 49, 11), px(&r, 0, 49, 12)), (10, 200, 200, 10));
        // The guest draws under it.
        assert!(r.z.present_region(&flat(20), 320, 80, 70, XR24, region(35, 5, 40, 1), true));
        assert_eq!((px(&r, 1, 35, 5), px(&r, 1, 60, 5)), (200, 20));
        r.z.set_note(None);
        assert_eq!((px(&r, 1, 35, 5), px(&r, 1, 30, 2)), (20, 20));
        assert!(r.z.present_region(&flat(30), 320, 80, 70, XR24, region(0, 0, 1, 1), true));
        assert_eq!((px(&r, 0, 0, 0), px(&r, 0, 35, 5), px(&r, 0, 30, 9)), (30, 30, 10), "the other buffer too");
        // Larger than the screen.
        r.z.set_note(Some(Note { w: 200, h: 100, pixels: vec![1; 80000] }));
        r.z.set_note(None);
        assert_eq!(px(&r, 0, 40, 40), 10);
    }

    #[test]
    fn without_hardware_the_cursor_is_drawn_and_leaves_no_trail() {
        let mut r = copy_rig(Some("cursor"));
        assert!(r.z.present_region(&flat(10), 320, 80, 70, XR24, region(0, 0, 80, 70), true));
        r.z.set_cursor(Some(&[255; 64 * 64 * 4]));
        assert_eq!(count_logs(&r.logs, "no hardware cursor"), 1);
        // The image buffer came second and is freed, so the frames are 0 and 2.
        assert!(r.z.present_region(&flat(20), 320, 80, 70, XR24, region(70, 0, 1, 1), true));
        let second = r.mems.borrow().len() - 2;
        assert_eq!((px(&r, second, 0, 0), px(&r, second, 63, 63), px(&r, second, 64, 0)), (255, 255, 20));
        r.z.move_cursor(-60, 66); // four pixels wide, four high
        assert_eq!((px(&r, second, 0, 0), px(&r, second, 3, 66), px(&r, second, 4, 66)), (20, 255, 20));
        assert!(r.z.present_region(&flat(30), 320, 80, 70, XR24, region(0, 0, 1, 1), true));
        assert_eq!((px(&r, 0, 0, 0), px(&r, 0, 30, 30), px(&r, 0, 0, 69)), (30, 10, 255));
        r.z.set_cursor(None);
        assert_eq!(px(&r, 0, 0, 69), 10);
        r.z.move_cursor(5000, -5000);
    }

    #[test]
    fn the_built_in_panel_comes_first_and_other_cards_last() {
        let d = std::env::temp_dir().join(format!("ra-panel-{}", std::process::id()));
        for (c, id, status, modes, edid) in [
            ("card0-DP-1", "40\n", "connected", "1920x1080i\n", vec![]),
            ("card1-DP-3", "51\n", "connected", "1920x1080\n", vec![]),
            ("card1-eDP-1", "50\n", "connected", "3840x2400\n1920x1200\n", vec![7u8; 256]),
            ("card1-HDMI-A-1", "52\n", "disconnected", "", vec![]),
        ] {
            let c = d.join(c);
            std::fs::create_dir_all(&c).unwrap();
            for (f, v) in [("connector_id", id.as_bytes()), ("status", status.as_bytes()), ("modes", modes.as_bytes()), ("edid", &edid)] {
                std::fs::write(c.join(f), v).unwrap();
            }
        }
        std::fs::create_dir_all(d.join("card0")).unwrap();
        let names = || panels_in(&d).into_iter().map(|p| format!("{} {} {}", p.card, p.name, p.connector_id)).collect::<Vec<_>>();
        assert_eq!(names(), ["card1 eDP-1 50", "card1 DP-3 51", "card0 DP-1 40"]);
        let p = panels_in(&d).remove(0);
        assert_eq!((p.size, p.edid), ((3840, 2400), Some(vec![7; 256])));
        // An older kernel does not number them: then only the main one.
        std::fs::remove_file(d.join("card1-DP-3/connector_id")).unwrap();
        assert_eq!(names(), ["card1 eDP-1 50"]);
        std::fs::remove_dir_all(d.join("card1-eDP-1")).unwrap();
        assert_eq!(names(), ["card0 DP-1 40"]);
        assert_eq!(panels_in(&d)[0].size, (1920, 1080));
        std::fs::remove_dir_all(&d).unwrap();
        assert_eq!(names(), [""; 0]);
    }

    #[test]
    fn monitors_come_and_go_without_moving_the_others() {
        let d = std::env::temp_dir().join(format!("ra-monitors-{}", std::process::id()));
        let plug = |c: &str, id: u32, modes: &str| {
            let c = d.join(c);
            std::fs::create_dir_all(&c).unwrap();
            let status = if modes.is_empty() { "disconnected" } else { "connected" };
            for (f, v) in [("connector_id", id.to_string()), ("status", status.into()), ("modes", modes.into())] {
                std::fs::write(c.join(f), v).unwrap();
            }
        };
        plug("card1-eDP-1", 50, "3840x2400\n");
        plug("card1-DP-1", 51, "");
        plug("card1-DP-2", 52, "1920x1080\n");
        let mut m = Monitors::watching(d.clone(), panels_in(&d));
        let now = |m: &Monitors| m.places().iter().map(|p| p.as_ref().map_or("-".into(), |p| format!("{}x{}", p.name, p.size.0))).collect::<Vec<_>>().join(" ");
        assert!(!m.poll());
        assert_eq!(now(&m), "eDP-1x3840 DP-2x1920 - -");
        plug("card1-DP-1", 51, "2560x1440\n");
        assert!(m.poll());
        assert_eq!(now(&m), "eDP-1x3840 DP-2x1920 DP-1x2560 -");
        plug("card0-HDMI-A-1", 51, "800x600\n"); // another card's, same number
        assert!(m.poll());
        assert_eq!(now(&m), "eDP-1x3840 DP-2x1920 DP-1x2560 HDMI-A-1x800");
        std::fs::remove_dir_all(d.join("card0-HDMI-A-1")).unwrap(); // the card is lent
        assert!(m.poll());
        plug("card1-DP-2", 52, "");
        assert!(m.poll());
        assert_eq!(now(&m), "eDP-1x3840 - DP-1x2560 -");
        assert_eq!(std::fs::read_to_string(d.join("card1-DP-2/status")).unwrap(), "detect", "forget what it was");
        assert!(!m.poll());
        std::fs::remove_dir_all(d.join("card1-DP-1")).unwrap(); // a dock's sockets go with it
        plug("card1-DP-9", 60, "1280x720\n");
        assert!(m.poll());
        assert_eq!(now(&m), "eDP-1x3840 DP-9x1280 - -");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn half_transparent_pixels_are_mixed() {
        let mut d = [100, 0, 255, 7];
        blend(&mut d, &[64, 64, 64, 128]); // premultiplied
        assert_eq!(d, [64 + 50, 64, 64 + 127, 7]);
        blend(&mut d, &[0, 0, 0, 0]);
        assert_eq!(d[0], 114);
    }

    #[test]
    fn blank_clears_and_the_next_frame_is_whole() {
        let mut r = copy_rig(None);
        assert!(r.z.present_region(&flat(5), 320, 80, 70, XR24, region(0, 0, 80, 70), true));
        r.z.blank();
        assert_eq!((px(&r, 0, 9, 9), px(&r, 1, 9, 9)), (0, 0));
        assert!(r.z.present_region(&flat(6), 320, 80, 70, XR24, region(0, 0, 1, 1), true));
        assert_eq!(px(&r, 1, 79, 69), 6);
    }
}
