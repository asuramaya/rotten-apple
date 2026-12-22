//! The metal half of the presenter: a real [`XenStore`] over libxenstore,
//! and the backend daemon loop that drives [`Handshake`] against a live
//! `drm_xen_front` in the guest.
//!
//! Scope note (#19, increment 1): this file takes the handshake to
//! `Connected` on real hardware — the point where the guest's DRM device
//! materializes. Grant-mapping the framebuffers (libxengnttab), the event
//! ring (libxenevtchn), and the KMS sink are the next increments; the
//! traits in `lib.rs` are the seams they plug into.
//!
//! Polling, not watches: `Handshake::advance` is idempotent by design, so a
//! 200ms poll is correct (just fractionally lazier than `xs_watch`). The
//! watch upgrade is mechanical and can come with the ring work.

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_uint, c_ulong, c_void};

use crate::{Handshake, Step, XenStore, XenStoreError};

#[repr(C)]
struct XsHandle {
    _opaque: [u8; 0],
}

// libxenstore.so.4 — present in dom0 (xen-utils pulls it) and as a dev
// symlink on the build host. XBT_NULL (transaction 0) everywhere: the
// handshake is single-writer per node and needs no transactions.
#[link(name = "xenstore")]
unsafe extern "C" {
    fn xs_open(flags: c_ulong) -> *mut XsHandle;
    fn xs_close(h: *mut XsHandle);
    fn xs_read(
        h: *mut XsHandle,
        t: c_uint,
        path: *const c_char,
        len: *mut c_uint,
    ) -> *mut c_void;
    fn xs_write(
        h: *mut XsHandle,
        t: c_uint,
        path: *const c_char,
        data: *const c_void,
        len: c_uint,
    ) -> bool;
    fn xs_set_permissions(
        h: *mut XsHandle,
        t: c_uint,
        path: *const c_char,
        perms: *const XsPermissions,
        num: c_uint,
    ) -> bool;
    fn xs_directory(
        h: *mut XsHandle,
        t: c_uint,
        path: *const c_char,
        num: *mut c_uint,
    ) -> *mut *mut c_char;
}

unsafe extern "C" {
    fn free(p: *mut c_void);
}

const XBT_NULL: c_uint = 0;

/// `struct xs_permissions` (xenstore_lib.h). Entry 0 names the owner and the
/// default for everyone else; later entries grant one domain each.
#[repr(C)]
struct XsPermissions {
    id: c_uint,
    perms: c_uint,
}
const XS_PERM_NONE: c_uint = 0;
const XS_PERM_READ: c_uint = 1;

/// [`XenStore`] over the live xenstored. Root-only in practice: the
/// backend writes under `backend/vdispl/...`, which unprivileged handles
/// cannot touch.
pub struct RealXenStore {
    h: *mut XsHandle,
}

impl RealXenStore {
    pub fn open() -> Result<Self, XenStoreError> {
        // Safety: xs_open(0) returns NULL on failure, checked below.
        let h = unsafe { xs_open(0) };
        if h.is_null() {
            return Err(XenStoreError(
                "xs_open failed — is xenstored running and are we root?".into(),
            ));
        }
        Ok(RealXenStore { h })
    }

    /// Write a value only dom0 and `reader` can read. The permissions go on
    /// before the value does, so it is never exposed under inherited ones.
    pub fn write_private(
        &mut self, path: &str, value: &str, reader: u32,
    ) -> Result<(), XenStoreError> {
        self.write(path, "")?;
        let cpath = CString::new(path)
            .map_err(|_| XenStoreError(format!("NUL in path {path:?}")))?;
        let perms = [
            XsPermissions { id: 0, perms: XS_PERM_NONE },
            XsPermissions { id: reader, perms: XS_PERM_READ },
        ];
        // Safety: valid handle, NUL-terminated path, array + its length.
        if !unsafe { xs_set_permissions(self.h, XBT_NULL, cpath.as_ptr(), perms.as_ptr(), 2) } {
            return Err(XenStoreError(format!(
                "xs_set_permissions {path} failed: {}", std::io::Error::last_os_error())));
        }
        self.write(path, value)
    }
}

impl Drop for RealXenStore {
    fn drop(&mut self) {
        unsafe { xs_close(self.h) }
    }
}

// Safety: libxenstore handles are internally locked (a socket + mutex);
// we only ever use this from one thread at a time anyway.
unsafe impl Send for RealXenStore {}

impl XenStore for RealXenStore {
    fn read(&self, path: &str) -> Option<String> {
        let cpath = CString::new(path).ok()?;
        let mut len: c_uint = 0;
        // Safety: valid handle + NUL-terminated path; result is a malloc'd
        // buffer of `len` bytes (not NUL-terminated) freed below.
        unsafe {
            let p = xs_read(self.h, XBT_NULL, cpath.as_ptr(), &mut len);
            if p.is_null() {
                return None;
            }
            let bytes = std::slice::from_raw_parts(p as *const u8, len as usize);
            let s = String::from_utf8_lossy(bytes).into_owned();
            free(p);
            Some(s)
        }
    }

    fn write(&mut self, path: &str, value: &str) -> Result<(), XenStoreError> {
        let cpath = CString::new(path)
            .map_err(|_| XenStoreError(format!("NUL in path {path:?}")))?;
        // Safety: valid handle; data pointer + explicit length.
        let ok = unsafe {
            xs_write(
                self.h,
                XBT_NULL,
                cpath.as_ptr(),
                value.as_ptr() as *const c_void,
                value.len() as c_uint,
            )
        };
        if ok {
            Ok(())
        } else {
            Err(XenStoreError(format!(
                "xs_write {path} failed: {}",
                std::io::Error::last_os_error()
            )))
        }
    }

    fn directory(&self, path: &str) -> Vec<String> {
        let Ok(cpath) = CString::new(path) else { return Vec::new() };
        let mut num: c_uint = 0;
        // Safety: result is ONE malloc'd block — an array of pointers into
        // the same allocation — freed with a single free() (libxenstore's
        // documented contract).
        unsafe {
            let list = xs_directory(self.h, XBT_NULL, cpath.as_ptr(), &mut num);
            if list.is_null() {
                return Vec::new();
            }
            let mut out = Vec::with_capacity(num as usize);
            for i in 0..num as usize {
                let entry = *list.add(i);
                if !entry.is_null() {
                    out.push(CStr::from_ptr(entry).to_string_lossy().into_owned());
                }
            }
            free(list as *mut c_void);
            out
        }
    }
}

/// Drive the backend handshake for one vdispl device to Connected, then
/// hand off to the displif serve loop, which grant-maps the guest's
/// framebuffer and presents it via `sink` until the frontend closes (or
/// `should_quit`). Status lines go through `log`.
pub fn run_backend(
    frontend_domid: u32,
    devid: u32,
    sink: impl crate::displif_backend::Sink,
    should_quit: impl Fn() -> bool,
    log: impl Fn(&str),
) -> Result<(), XenStoreError> {
    let mut xs = RealXenStore::open()?;
    if !crate::wait_for_device(&xs, frontend_domid, "vdispl", devid, &should_quit, &log) {
        return Ok(());
    }

    // Already connected (e.g. a previous presenter drove the handshake then
    // exited, leaving the frontend's rings live)? Skip straight to serving —
    // re-driving the handshake from Unknown would regress the backend state
    // node and risk a frontend reconnect. The rings persist with the device.
    let be_dir = crate::protocol::backend_dir(frontend_domid, devid);
    let fe_dir = crate::protocol::frontend_dir(frontend_domid, devid);
    let both_connected = xs.read(&format!("{be_dir}/state")).as_deref() == Some("4")
        && xs.read(&format!("{fe_dir}/state")).as_deref() == Some("4");
    if both_connected {
        log("device already Connected — serving the live rings directly");
        drop(xs);
        return crate::displif_backend::serve(
            frontend_domid, devid, sink, &should_quit, &log,
        )
        .map_err(XenStoreError);
    }

    let mut hs = Handshake::new(frontend_domid, devid);
    let mut last: Option<Step> = None;
    loop {
        if should_quit() {
            log("quit requested — leaving backend state as-is");
            return Ok(());
        }
        let step = hs.advance(&mut xs)?;
        let connected = matches!(step, Step::Connected(_));
        if last.as_ref() != Some(&step) {
            match &step {
                Step::Progressed(s) => log(&format!("backend → {s:?}")),
                Step::WaitingForFrontend(s) => {
                    log(&format!("waiting for frontend to reach {s:?}"))
                }
                Step::Connected(conns) => {
                    log(&format!("CONNECTED — {} connector(s):", conns.len()));
                    for c in conns {
                        log(&format!(
                            "  connector {}: {}x{} req-ring-ref={} evtchn={}",
                            c.index, c.resolution.width, c.resolution.height,
                            c.req_ring_ref, c.req_event_channel
                        ));
                    }
                }
                Step::FrontendClosed => {
                    log("frontend closed — backend done");
                    return Ok(());
                }
            }
            last = Some(step);
        }
        if connected {
            // Hand the live link to the serve loop — it owns the ring,
            // event channels, grant maps, and the panel until close/quit.
            drop(xs);
            return crate::displif_backend::serve(
                frontend_domid, devid, sink, &should_quit, &log,
            )
            .map_err(XenStoreError);
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}
