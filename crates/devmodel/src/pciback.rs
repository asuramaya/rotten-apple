//! Write a device's configuration space through xen-pciback.
//!
//! Under Secure Boot dom0's kernel is locked down and refuses such writes
//! through sysfs. xen-pciback takes them from a driver domain over a shared
//! page, and lets through only what is safe: command bits, and the MSI and
//! MSI-X enable bits when `allow_interrupt_control` is set. That switch exists
//! for QEMU in a stub domain, whose place we take: the "driver domain" is dom0.
//! Closing the link makes xen-pciback reset the device.

use crate::pthost::Bdf;
use crate::sys;
use std::ffi::{CStr, CString};
use std::io::Error;
use std::time::{Duration, Instant};

const ACTIVE: u32 = 1;
const CONF_WRITE: u32 = 1;
const PATIENCE: Duration = Duration::from_secs(5);

/// `struct xen_pci_sharedinfo` up to what we use (xen/io/pciif.h).
#[repr(C)]
struct Shared { flags: u32, cmd: u32, err: i32, domain: u32, bus: u32, devfn: u32, offset: i32, size: i32, value: u32 }

pub(crate) struct Pciback {
    xs: *mut sys::xs_handle,
    grants: *mut sys::xengntdev_handle,
    events: *mut sys::xenevtchn_handle,
    page: *mut Shared,
    port: u32,
    backend: String,
    frontend: String,
    /// Where xen-pciback put the device on its imaginary bus.
    at: (u32, u32, u32),
}

impl Pciback {
    /// `bdf` must be bound to pciback; `slot` tells several links apart.
    pub(crate) fn connect(bdf: Bdf, slot: u8) -> Result<Pciback, String> {
        let last = |what: &str| format!("xen-pciback link: {what}: {}", Error::last_os_error());
        let mut p = Pciback {
            xs: std::ptr::null_mut(), grants: std::ptr::null_mut(), events: std::ptr::null_mut(),
            page: std::ptr::null_mut(), port: 0, at: (0, 0, 0),
            backend: format!("/local/domain/0/backend/pci/0/{slot}"),
            frontend: format!("/local/domain/0/rotten-apple/pci/{slot}"),
        };
        let mut gref = 0u32;
        // SAFETY: plain opens; each result is checked before use, and Drop
        // closes whatever was opened.
        unsafe {
            p.xs = sys::xs_open(0);
            if p.xs.is_null() { return Err(last("xenstore")); }
            p.grants = sys::xengntshr_open(std::ptr::null_mut(), 0);
            if p.grants.is_null() { return Err(last("grants")); }
            p.events = sys::xenevtchn_open(std::ptr::null_mut(), 0);
            if p.events.is_null() { return Err(last("event channels")); }
            let page = sys::xengntshr_share_pages(p.grants, 0, 1, &mut gref, 1);
            if page.is_null() { return Err(last("share a page")); }
            p.page = page.cast();
            let port = sys::xenevtchn_bind_unbound_port(p.events, 0);
            p.port = u32::try_from(port).map_err(|_| last("event channel"))?;
        }
        // One left by a helper that was killed; its going away resets the device.
        if p.read("state").is_some() {
            p.remove();
            std::thread::sleep(Duration::from_millis(500));
        }
        for (k, v) in [("pci-op-ref", gref.to_string()), ("event-channel", p.port.to_string()), ("magic", "7".into()), ("state", "3".into())] {
            p.write(&format!("{}/{k}", p.frontend), &v)?;
        }
        // `state` last: xen-pciback looks at the rest when that appears.
        for (k, v) in [("frontend", p.frontend.clone()), ("frontend-id", "0".into()), ("online", "1".into()),
                       ("num_devs", "1".into()), ("dev-0", bdf.to_string()), ("state", "1".into())] {
            p.write(&format!("{}/{k}", p.backend), &v)?;
        }
        let start = Instant::now();
        while p.read("state").as_deref() != Some("4") {
            if start.elapsed() > PATIENCE { return Err(format!("xen-pciback did not take {bdf} (state {:?})", p.read("state"))); }
            std::thread::sleep(Duration::from_millis(5));
        }
        p.at = p.read("vdev-0").as_deref().and_then(parse_place).ok_or("xen-pciback did not say where the device is")?;
        Ok(p)
    }

    /// Write `size` bytes at `offset`; what xen-pciback refuses is an error.
    pub(crate) fn config_write(&self, offset: u16, size: u8, value: u32) -> Result<(), String> {
        let p = self.page;
        let (domain, bus, devfn) = self.at;
        // SAFETY: the live page shared above; only xen-pciback also uses it,
        // and only while the flag is up.
        unsafe {
            (&raw mut (*p).cmd).write_volatile(CONF_WRITE);
            (&raw mut (*p).err).write_volatile(0);
            (&raw mut (*p).domain).write_volatile(domain);
            (&raw mut (*p).bus).write_volatile(bus);
            (&raw mut (*p).devfn).write_volatile(devfn);
            (&raw mut (*p).offset).write_volatile(offset.into());
            (&raw mut (*p).size).write_volatile(size.into());
            (&raw mut (*p).value).write_volatile(value);
            let flags = std::sync::atomic::AtomicU32::from_ptr(&raw mut (*p).flags);
            flags.fetch_or(ACTIVE, std::sync::atomic::Ordering::SeqCst);
            if sys::xenevtchn_notify(self.events, self.port) != 0 {
                return Err(format!("notify xen-pciback: {}", Error::last_os_error()));
            }
            let start = Instant::now();
            while flags.load(std::sync::atomic::Ordering::SeqCst) & ACTIVE != 0 {
                if start.elapsed() > PATIENCE { return Err("xen-pciback does not answer".into()); }
                std::thread::sleep(Duration::from_micros(20));
            }
            match (&raw const (*p).err).read_volatile() {
                0 => Ok(()),
                e => Err(format!("xen-pciback refused to write {value:#x} at {offset:#x} (error {e})")),
            }
        }
    }

    fn read(&self, key: &str) -> Option<String> {
        let path = CString::new(format!("{}/{key}", self.backend)).ok()?;
        // SAFETY: a live handle; the result is ours to free, NUL-terminated.
        unsafe {
            let v = sys::xs_read(self.xs, 0, path.as_ptr(), &mut 0);
            if v.is_null() { return None; }
            let s = CStr::from_ptr(v.cast()).to_string_lossy().into_owned();
            libc::free(v);
            Some(s)
        }
    }

    fn write(&self, path: &str, value: &str) -> Result<(), String> {
        let c = CString::new(path).map_err(|e| e.to_string())?;
        // SAFETY: a live handle and `value`'s own bytes.
        let ok = unsafe { sys::xs_write(self.xs, 0, c.as_ptr(), value.as_ptr().cast(), value.len() as u32) };
        if ok { Ok(()) } else { Err(format!("write {path}: {}", Error::last_os_error())) }
    }

    fn remove(&self) {
        for path in [&self.backend, &self.frontend] {
            if let Ok(c) = CString::new(path.as_str()) {
                // SAFETY: a live handle. It may not exist, which is fine.
                unsafe { sys::xs_rm(self.xs, 0, c.as_ptr()) };
            }
        }
    }
}

impl Drop for Pciback {
    fn drop(&mut self) {
        // SAFETY: each only if it was opened; the page goes with its handle.
        unsafe {
            if !self.xs.is_null() { self.remove(); sys::xs_close(self.xs); }
            if !self.page.is_null() { sys::xengntshr_unshare(self.grants, self.page.cast(), 1); }
            if !self.grants.is_null() { sys::xengntshr_close(self.grants); }
            if !self.events.is_null() { sys::xenevtchn_close(self.events); }
        }
    }
}

/// "0000:00:01.02" (all hexadecimal) as segment, bus and devfn.
fn parse_place(s: &str) -> Option<(u32, u32, u32)> {
    let (rest, function) = s.trim().split_once('.')?;
    let mut n = rest.split(':').map(|x| u32::from_str_radix(x, 16).ok());
    let (segment, bus, device) = (n.next()??, n.next()??, n.next()??);
    Some((segment, bus, device << 3 | u32::from_str_radix(function, 16).ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn where_xen_pciback_put_it() {
        assert_eq!(parse_place("0000:00:00.00"), Some((0, 0, 0)));
        assert_eq!(parse_place("0001:02:1f.07"), Some((1, 2, 0xff)));
        for bad in ["", "0000:00:00", "0000:00.0", "x:0:0.0"] { assert_eq!(parse_place(bad), None, "{bad}"); }
    }

    #[test]
    fn the_shared_page_matches_the_header() {
        assert_eq!(std::mem::offset_of!(Shared, flags), std::mem::offset_of!(sys::xen_pci_sharedinfo, flags));
        let op = std::mem::offset_of!(sys::xen_pci_sharedinfo, op);
        assert_eq!(std::mem::offset_of!(Shared, cmd), op + std::mem::offset_of!(sys::xen_pci_op, cmd));
        assert_eq!(std::mem::offset_of!(Shared, devfn), op + std::mem::offset_of!(sys::xen_pci_op, devfn));
        assert_eq!(std::mem::offset_of!(Shared, value), op + std::mem::offset_of!(sys::xen_pci_op, value));
    }
}
