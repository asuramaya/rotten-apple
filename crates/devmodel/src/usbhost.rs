//! A real USB device of dom0's, driven through `/dev/bus/usb` for a guest.

use crate::xhci::{Done, Fault, Kind, Speed, Transfer, UsbDevice};
use std::collections::{BTreeMap, VecDeque};
use std::ffi::{c_int, c_uint, c_ulong, c_void};
use std::io::{Error, Result};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::Arc;

/// `struct usbdevfs_urb`, without the packet descriptors that follow it.
#[repr(C)]
struct Urb {
    ty: u8,
    endpoint: u8,
    status: c_int,
    flags: c_uint,
    buffer: *mut c_void,
    buffer_length: c_int,
    actual_length: c_int,
    start_frame: c_int,
    packets: c_int,
    errors: c_int,
    signal: c_uint,
    context: *mut c_void,
}

const HEADER: usize = std::mem::size_of::<Urb>() / 4;
const _: () = assert!(std::mem::size_of::<Urb>() == 56);

const fn ioc(dir: c_ulong, nr: c_ulong, size: usize) -> c_ulong {
    dir << 30 | (size as c_ulong) << 16 | (b'U' as c_ulong) << 8 | nr
}
const SET_INTERFACE: c_ulong = ioc(2, 4, 8);
const SET_CONFIGURATION: c_ulong = ioc(2, 5, 4);
const SUBMIT: c_ulong = ioc(2, 10, 56);
const DISCARD: c_ulong = ioc(0, 11, 0);
const REAP_NOW: c_ulong = ioc(1, 13, 8);
const RELEASE: c_ulong = ioc(2, 16, 4);
const DRIVER_IOCTL: c_ulong = ioc(3, 18, 16);
const RESET: c_ulong = ioc(0, 20, 0);
const CLEAR_HALT: c_ulong = ioc(2, 21, 4);
const DISCONNECT_CLAIM: c_ulong = ioc(2, 27, 264);
const CONNECT: c_int = ioc(0, 23, 0) as c_int;

const START_SOON: c_uint = 2;

fn ioctl<T>(fd: RawFd, req: c_ulong, arg: *mut T) -> Result<c_int> {
    // SAFETY: every caller passes what `req` takes.
    match unsafe { libc::ioctl(fd, req as _, arg) } {
        -1 => Err(Error::last_os_error()),
        n => Ok(n),
    }
}

/// What must not simply be passed on, because dom0's kernel has to know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Request {
    Pass,
    SetConfiguration(u8),
    SetInterface(u8, u8),
    ClearHalt(u8),
    /// About power saving on the wire between dom0 and the device, which is
    /// not the guest's.
    Ignore,
}

fn classify(setup: &[u8; 8]) -> Request {
    let (value, index) = (u16::from_le_bytes([setup[2], setup[3]]), setup[4]);
    match (setup[0], setup[1]) {
        (0x00, 9) => Request::SetConfiguration(value as u8),
        (0x01, 11) => Request::SetInterface(index, value as u8),
        (0x02, 1) if value == 0 => Request::ClearHalt(index),
        // The address; remote wakeup, U1, U2 and LTM; SET_SEL; SET_ISOCH_DELAY.
        (0x00, 5 | 0x30 | 0x31) => Request::Ignore,
        (0x00, 1 | 3) if matches!(value, 1 | 48..=50) => Request::Ignore,
        _ => Request::Pass,
    }
}

/// A guest that believes a sleeping device will wake it puts it to sleep.
/// Nothing would: say the device cannot (bit 5 of `bmAttributes`).
fn hide_wakeup(setup: &[u8; 8], answer: &mut [u8]) {
    if setup[..2] == [0x80, 6] && setup[3] == 2 && let Some(b) = answer.get_mut(7) { *b &= !0x20; }
}

struct Pending { raw: Box<[u32]>, data: Vec<u8>, id: u64, setup: Option<[u8; 8]>, discarded: bool }

pub struct HostUsb {
    /// Where it is plugged in, as in /sys/bus/usb/devices.
    pub name: String,
    /// "bus-device", which is another one after replugging.
    pub number: String,
    speed: Speed,
    fd: Arc<OwnedFd>,
    sysfs: PathBuf,
    /// By the address of `raw`, which is what comes back from the kernel.
    pending: BTreeMap<usize, Pending>,
    done: VecDeque<Done>,
    slow: (Sender<Done>, Receiver<Done>),
    /// Requests that must wait for one that takes long.
    queue: VecDeque<Transfer>,
    busy: bool,
    used: bool,
    wake: Arc<OwnedFd>,
}

fn interfaces(sysfs: &Path) -> Vec<u8> {
    let Some(name) = sysfs.file_name().and_then(|n| n.to_str()) else { return vec![] };
    let mut v: Vec<u8> = std::fs::read_dir(sysfs).into_iter().flatten().flatten().filter_map(|e| {
        e.file_name().to_str()?.strip_prefix(name)?.strip_prefix(':')?.split_once('.')?.1.parse().ok()
    }).collect();
    v.sort_unstable();
    v
}

/// Dom0's own drivers let go, and stay away.
fn claim(fd: RawFd, sysfs: &Path) -> Result<()> {
    for i in interfaces(sysfs) {
        let mut arg = [0u32; 66];
        arg[0] = i.into();
        ioctl(fd, DISCONNECT_CLAIM, arg.as_mut_ptr())?;
    }
    Ok(())
}

fn release(fd: RawFd, sysfs: &Path) {
    for i in interfaces(sysfs) { let _ = ioctl(fd, RELEASE, &mut u32::from(i)); }
}

impl HostUsb {
    /// Take the device from dom0. `wake` is an eventfd to write to when
    /// something is finished that polling [`Self::fd`] does not show.
    pub fn open(root: &Path, name: &str, expected: &str, wake: Arc<OwnedFd>) -> Result<Self> {
        let sysfs = root.join(name);
        let attr = |a: &str| Ok::<_, Error>(std::fs::read_to_string(sysfs.join(a))?.trim().to_string());
        let number = |a: &str| attr(a)?.parse::<u32>().map_err(Error::other);
        let speed = match attr("speed")?.as_str() { "1.5" => Speed::Low, "12" => Speed::Full, "480" => Speed::High, _ => Speed::Super };
        let (bus, device) = (number("busnum")?, number("devnum")?);
        if format!("{bus}-{device}") != expected { return Err(Error::other("something else is plugged in there now")); }
        let node = format!("/dev/bus/usb/{bus:03}/{device:03}");
        let fd = std::fs::OpenOptions::new().read(true).write(true).open(node)?;
        claim(fd.as_raw_fd(), &sysfs)?;
        Ok(HostUsb {
            name: name.into(), number: expected.into(), speed, fd: Arc::new(fd.into()), sysfs, pending: BTreeMap::new(), done: VecDeque::new(),
            slow: std::sync::mpsc::channel(), queue: VecDeque::new(), busy: false, used: false, wake,
        })
    }

    /// Ready to write when a transfer is done.
    pub fn fd(&self) -> RawFd { self.fd.as_raw_fd() }

    fn finished(&mut self, id: u64, data: Vec<u8>, r: Result<()>) {
        self.done.push_back(Done { id, data, actual: 0, fault: r.err().map(|e| fault(e.raw_os_error().unwrap_or(0))), packets: vec![] });
    }

    /// Some requests wait for the device inside the kernel. Not on the thread
    /// that serves all the others.
    fn slowly(&mut self, id: u64, f: impl FnOnce(RawFd, &Path) -> Result<()> + Send + 'static) {
        self.busy = true;
        let (tx, fd, sysfs, wake) = (self.slow.0.clone(), self.fd.clone(), self.sysfs.clone(), self.wake.clone());
        std::thread::spawn(move || {
            let r = f(fd.as_raw_fd(), &sysfs);
            let _ = tx.send(Done { id, data: vec![], actual: 0, fault: r.err().map(|e| fault(e.raw_os_error().unwrap_or(0))), packets: vec![] });
            wake_up(&wake);
        });
    }

    fn start(&mut self, t: Transfer) {
        if t.kind == Kind::Control {
            self.used = true;
            match classify(&t.setup) {
                Request::Pass => {}
                Request::Ignore => return self.finished(t.id, t.data, Ok(())),
                Request::SetConfiguration(c) => return self.slowly(t.id, move |fd, sysfs| {
                    let now = std::fs::read_to_string(sysfs.join("bConfigurationValue")).unwrap_or_default();
                    // Setting it again would only lose our claim to dom0's drivers.
                    if c == 0 || now.trim() == c.to_string() { return Ok(()); }
                    release(fd, sysfs);
                    ioctl(fd, SET_CONFIGURATION, &mut u32::from(c))?;
                    claim(fd, sysfs)
                }),
                Request::SetInterface(i, alt) => return self.slowly(t.id, move |fd, _| {
                    ioctl(fd, SET_INTERFACE, [u32::from(i), u32::from(alt)].as_mut_ptr()).map(drop)
                }),
                Request::ClearHalt(e) => return self.slowly(t.id, move |fd, _| ioctl(fd, CLEAR_HALT, &mut u32::from(e)).map(drop)),
            }
        }
        let control = t.kind == Kind::Control;
        let mut data = t.data;
        if control { data.splice(0..0, t.setup); }
        let mut raw = vec![0u32; HEADER + 3 * t.packets.len()].into_boxed_slice();
        for (i, n) in t.packets.iter().enumerate() { raw[HEADER + 3 * i] = *n; }
        let at = raw.as_mut_ptr();
        // SAFETY: `raw` is large enough. It is only 4-aligned by type, so do
        // not make a reference; the allocation is what the kernel gets.
        unsafe {
            at.cast::<Urb>().write_unaligned(Urb {
                ty: match t.kind { Kind::Isoch => 0, Kind::Interrupt => 1, Kind::Control => 2, Kind::Bulk => 3 },
                endpoint: if control { 0 } else { t.endpoint },
                status: 0,
                flags: if t.kind == Kind::Isoch { START_SOON } else { 0 },
                buffer: data.as_mut_ptr().cast(),
                buffer_length: data.len() as c_int,
                actual_length: 0, start_frame: 0, packets: t.packets.len() as c_int, errors: 0, signal: 0,
                context: std::ptr::null_mut(),
            });
        }
        let p = Pending { raw, data, id: t.id, setup: control.then_some(t.setup), discarded: false };
        // The kernel writes to both only while we reap, or not at all once
        // the file is closed.
        match ioctl(self.fd.as_raw_fd(), SUBMIT, at) {
            Ok(_) => { self.pending.insert(at as usize, p); }
            Err(e) => {
                let n = t.packets.len();
                self.done.push_back(Done { id: p.id, data: p.data, actual: 0, fault: Some(fault(e.raw_os_error().unwrap_or(0))), packets: vec![(0, false); n] });
            }
        }
    }

    fn collect(&mut self) {
        loop {
            let mut at: *mut Urb = std::ptr::null_mut();
            if ioctl(self.fd.as_raw_fd(), REAP_NOW, &mut at).is_err() { return; }
            let Some(mut p) = self.pending.remove(&(at as usize)) else { continue };
            // SAFETY: the start of `raw`, which `p` still owns.
            let urb = unsafe { p.raw.as_ptr().cast::<Urb>().read_unaligned() };
            let mut actual = usize::try_from(urb.actual_length).unwrap_or(0);
            if let Some(setup) = p.setup {
                p.data.drain(..8);
                hide_wakeup(&setup, &mut p.data);
            }
            actual = actual.min(p.data.len());
            let packets = p.raw[HEADER..].chunks_exact(3).map(|d| (d[1], d[2] == 0)).collect();
            let fault = match urb.status {
                0 => None,
                s if p.discarded && matches!(-s, libc::ENOENT | libc::ECONNRESET) => Some(Fault::Cancelled),
                s => Some(fault(-s)),
            };
            self.done.push_back(Done { id: p.id, data: p.data, actual, fault, packets });
        }
    }
}

fn fault(errno: i32) -> Fault {
    match errno { libc::EPIPE => Fault::Stall, libc::EOVERFLOW => Fault::Babble, _ => Fault::Error }
}

/// Make the thread that polls this eventfd look again.
pub fn wake_up(fd: &OwnedFd) {
    // SAFETY: eight bytes to a descriptor we own.
    unsafe { libc::write(fd.as_raw_fd(), 1u64.to_ne_bytes().as_ptr().cast(), 8) };
}

pub fn eventfd() -> Result<OwnedFd> {
    // SAFETY: a fresh descriptor, checked.
    unsafe {
        match libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) {
            -1 => Err(Error::last_os_error()),
            fd => Ok(OwnedFd::from_raw_fd(fd)),
        }
    }
}

impl UsbDevice for HostUsb {
    fn speed(&self) -> Speed { self.speed }

    fn submit(&mut self, t: Transfer) {
        if self.busy { self.queue.push_back(t) } else { self.start(t) }
    }

    fn cancel(&mut self, id: u64) {
        if let Some(i) = self.queue.iter().position(|t| t.id == id) {
            let t = self.queue.remove(i).unwrap();
            self.done.push_back(Done { id, data: t.data, actual: 0, fault: Some(Fault::Cancelled), packets: vec![] });
        } else if let Some((at, p)) = self.pending.iter_mut().find(|(_, p)| p.id == id) {
            p.discarded = true;
            // Waits until the device has let go of it. Fails if it is done.
            let _ = ioctl(self.fd.as_raw_fd(), DISCARD, *at as *mut c_void);
        }
    }

    fn reap(&mut self) -> Option<Done> {
        while let Ok(d) = self.slow.1.try_recv() {
            self.busy = false;
            if d.id != 0 { self.done.push_back(d); }
            while !self.busy && let Some(t) = self.queue.pop_front() { self.start(t); }
        }
        self.collect();
        self.done.pop_front()
    }

    fn reset(&mut self) {
        // Every driver resets a port before its first use of what is there.
        if !std::mem::take(&mut self.used) || self.busy { return; }
        self.slowly(0, |fd, sysfs| {
            // A reset gives claimed interfaces back to dom0's drivers.
            release(fd, sysfs);
            let r = ioctl(fd, RESET, std::ptr::null_mut::<c_void>()).map(drop);
            claim(fd, sysfs).and(r)
        });
    }
}

impl Drop for HostUsb {
    /// Back to dom0, in the state it would have after being plugged in.
    fn drop(&mut self) {
        let fd = self.fd.as_raw_fd();
        for at in self.pending.keys() { let _ = ioctl(fd, DISCARD, *at as *mut c_void); }
        release(fd, &self.sysfs);
        if self.used { let _ = ioctl(fd, RESET, std::ptr::null_mut::<c_void>()); }
        for i in interfaces(&self.sysfs) {
            #[repr(C)]
            struct ToDriver { interface: c_int, code: c_int, data: *mut c_void }
            let _ = ioctl(fd, DRIVER_IOCTL, &mut ToDriver { interface: i.into(), code: CONNECT, data: std::ptr::null_mut() });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_the_kernel_must_make_itself() {
        assert_eq!(classify(&[0x80, 6, 0, 1, 0, 0, 18, 0]), Request::Pass);
        assert_eq!(classify(&[0, 9, 1, 0, 0, 0, 0, 0]), Request::SetConfiguration(1));
        assert_eq!(classify(&[1, 11, 3, 0, 2, 0, 0, 0]), Request::SetInterface(2, 3));
        assert_eq!(classify(&[2, 1, 0, 0, 0x81, 0, 0, 0]), Request::ClearHalt(0x81));
        assert_eq!(classify(&[0, 3, 48, 0, 0, 0, 0, 0]), Request::Ignore);
        assert_eq!(classify(&[0x21, 9, 0, 2, 0, 0, 8, 0]), Request::Pass, "a class request, not SET_CONFIGURATION");
    }

    #[test]
    fn no_device_can_wake_the_guest() {
        let mut d = [9, 2, 34, 0, 1, 1, 0, 0xa0, 50];
        hide_wakeup(&[0x80, 6, 0, 2, 0, 0, 9, 0], &mut d);
        assert_eq!(d[7], 0x80);
        hide_wakeup(&[0x80, 6, 0, 2, 0, 0, 4, 0], &mut d[..4]);
    }

    #[test]
    fn interfaces_are_those_of_the_device_itself() {
        let root = std::env::temp_dir().join(format!("ra-usbhost-{}", std::process::id()));
        for d in ["1-2:1.0", "1-2:1.3", "1-2.4", "ep_00"] { std::fs::create_dir_all(root.join("1-2").join(d)).unwrap(); }
        assert_eq!(interfaces(&root.join("1-2")), [0, 3]);
        std::fs::remove_dir_all(root).unwrap();
    }
}
