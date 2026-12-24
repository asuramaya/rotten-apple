//! `rotten-apple input-clone` — the guest half of evclone.
//!
//! libinput lives here in the guest, and it only gives stock Ubuntu
//! touchpad behaviour (tap-to-click, two-finger scroll, gestures,
//! acceleration) when it sees a faithful device. kbdif cannot express a
//! touchpad, so dom0's presenter streams each pointer node's descriptor
//! and raw events (wire format: `rotten_apple_presenter::evclone`) and this
//! client re-creates them through /dev/uinput with identical identity,
//! capability bits, absinfo and props. dom0 keeps ownership and the
//! Super+Shift+Esc chord; virtio-input will later replace the transport.
//!
//! Runs as root under `rotten-apple-input-clone.service`. The same rootfs
//! boots bare metal too, so the whole command is a no-op there (and in
//! dom0, which has /sys/hypervisor/type = xen but is the control domain).

use std::io::Write;
use std::os::unix::io::AsRawFd;
use std::process::ExitCode;
use std::time::Duration;

use rotten_apple_presenter::evclone::{
    check_hello, read_frame, set_bits, DeviceDescriptor, Frame, RawEvent,
};

// ---------------------------------------------------------------------
// Kernel ABI: linux/uinput.h and linux/input.h, in one place.

/// `_IOC(dir, type, nr, size)` from asm-generic/ioctl.h.
const fn ioc(dir: u32, ty: u32, nr: u32, size: u32) -> libc::c_ulong {
    ((dir << 30) | (size << 16) | (ty << 8) | nr) as libc::c_ulong
}
const IOC_NONE: u32 = 0;
const IOC_WRITE: u32 = 1;
const UINPUT: u32 = b'U' as u32;

/// `struct uinput_setup` (linux/uinput.h): `struct input_id id` (4 x u16 =
/// 8 bytes) + `char name[UINPUT_MAX_NAME_SIZE=80]` + `__u32 ff_effects_max`.
const UINPUT_SETUP_SIZE: u32 = 8 + 80 + 4;
/// `struct uinput_abs_setup`: `__u16 code` + 2 bytes padding +
/// `struct input_absinfo` (6 x i32 = 24 bytes) (linux/uinput.h).
const UINPUT_ABS_SETUP_SIZE: u32 = 4 + 24;
const UINPUT_MAX_NAME_SIZE: usize = 80;

const UI_DEV_CREATE: libc::c_ulong = ioc(IOC_NONE, UINPUT, 1, 0);
const UI_DEV_DESTROY: libc::c_ulong = ioc(IOC_NONE, UINPUT, 2, 0);
const UI_DEV_SETUP: libc::c_ulong = ioc(IOC_WRITE, UINPUT, 3, UINPUT_SETUP_SIZE);
const UI_ABS_SETUP: libc::c_ulong = ioc(IOC_WRITE, UINPUT, 4, UINPUT_ABS_SETUP_SIZE);
// UI_SET_*BIT are _IOW('U', n, int).
const fn ui_set(nr: u32) -> libc::c_ulong { ioc(IOC_WRITE, UINPUT, nr, 4) }
const UI_SET_EVBIT: libc::c_ulong = ui_set(100);
const UI_SET_KEYBIT: libc::c_ulong = ui_set(101);
const UI_SET_RELBIT: libc::c_ulong = ui_set(102);
const UI_SET_ABSBIT: libc::c_ulong = ui_set(103);
const UI_SET_MSCBIT: libc::c_ulong = ui_set(104);
const UI_SET_SWBIT: libc::c_ulong = ui_set(109);
const UI_SET_PROPBIT: libc::c_ulong = ui_set(110);

// ---------------------------------------------------------------------
// Pure pieces

/// An ioctl's argument: a plain int (UI_SET_*BIT), a struct's bytes, or none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Arg {
    Int(i32),
    Bytes(Vec<u8>),
    None,
}

/// Bare-metal guard. True only on a Xen DOMAIN-U: `/sys/hypervisor/type`
/// reads "xen" and `/proc/xen/capabilities` does not contain `control_d`
/// (dom0 does; a domU's file is empty or absent).
pub fn should_run(hypervisor_type: Option<&str>, xen_capabilities: Option<&str>) -> bool {
    hypervisor_type.is_some_and(|t| t.trim() == "xen")
        && !xen_capabilities.is_some_and(|c| c.contains("control_d"))
}

/// `struct uinput_setup` bytes for a descriptor (native endian, as the
/// kernel reads it).
fn setup_bytes(d: &DeviceDescriptor) -> Vec<u8> {
    let mut b = Vec::with_capacity(UINPUT_SETUP_SIZE as usize);
    for v in [d.bustype, d.vendor, d.product, d.version] {
        b.extend_from_slice(&v.to_ne_bytes());
    }
    let mut name = [0u8; UINPUT_MAX_NAME_SIZE];
    let n = d.name.len().min(UINPUT_MAX_NAME_SIZE - 1);
    name[..n].copy_from_slice(&d.name.as_bytes()[..n]);
    b.extend_from_slice(&name);
    b.extend_from_slice(&0u32.to_ne_bytes()); // ff_effects_max
    b
}

/// The complete uinput setup sequence for a descriptor, as data: bits
/// first (EV bits, then each type's codes, then props), then identity,
/// then per-axis absinfo (the ABS bit must already be set), then CREATE.
pub fn setup_ops(d: &DeviceDescriptor) -> Vec<(libc::c_ulong, Arg)> {
    use rotten_apple_presenter::evclone::{EV_ABS, EV_KEY, EV_MSC, EV_REL, EV_SW};
    let mut ops = Vec::new();
    for ev in set_bits(&d.ev) {
        ops.push((UI_SET_EVBIT, Arg::Int(ev as i32)));
    }
    for (ev, ioctl, map) in [
        (EV_KEY, UI_SET_KEYBIT, &d.key), (EV_REL, UI_SET_RELBIT, &d.rel),
        (EV_ABS, UI_SET_ABSBIT, &d.abs), (EV_MSC, UI_SET_MSCBIT, &d.msc),
        (EV_SW, UI_SET_SWBIT, &d.sw),
    ] {
        // Only for types the device actually advertises.
        if rotten_apple_presenter::evclone::bit(&d.ev, ev) {
            for code in set_bits(map) {
                ops.push((ioctl, Arg::Int(code as i32)));
            }
        }
    }
    for p in set_bits(&d.prop) {
        ops.push((UI_SET_PROPBIT, Arg::Int(p as i32)));
    }
    ops.push((UI_DEV_SETUP, Arg::Bytes(setup_bytes(d))));
    for (code, a) in &d.absinfo {
        let mut b = Vec::with_capacity(UINPUT_ABS_SETUP_SIZE as usize);
        b.extend_from_slice(&code.to_ne_bytes());
        b.extend_from_slice(&[0, 0]); // padding before struct input_absinfo
        for v in [a.value, a.minimum, a.maximum, a.fuzz, a.flat, a.resolution] {
            b.extend_from_slice(&v.to_ne_bytes());
        }
        ops.push((UI_ABS_SETUP, Arg::Bytes(b)));
    }
    ops.push((UI_DEV_CREATE, Arg::None));
    ops
}

// ---------------------------------------------------------------------
// uinput device

struct Uinput {
    file: std::fs::File,
}

impl Uinput {
    fn create(d: &DeviceDescriptor) -> Result<Self, String> {
        let file = std::fs::OpenOptions::new().write(true).open("/dev/uinput")
            .map_err(|e| format!("open /dev/uinput: {e} (modprobe uinput?)"))?;
        let fd = file.as_raw_fd();
        for (req, arg) in setup_ops(d) {
            // Safety: each request's argument is the exact ABI shape built
            // by setup_ops (int by value, or a struct of the encoded size).
            let r = unsafe {
                match &arg {
                    Arg::Int(v) => libc::ioctl(fd, req, *v as libc::c_long),
                    Arg::Bytes(b) => libc::ioctl(fd, req, b.as_ptr()),
                    Arg::None => libc::ioctl(fd, req, 0),
                }
            };
            if r < 0 {
                return Err(format!("uinput ioctl {req:#x} for \"{}\": {}",
                                   d.name, std::io::Error::last_os_error()));
            }
        }
        Ok(Uinput { file })
    }

    fn inject(&mut self, events: &[RawEvent]) -> std::io::Result<()> {
        // struct input_event with a zero timestamp: uinput stamps it.
        let evs: Vec<libc::input_event> = events.iter().map(|e| libc::input_event {
            time: libc::timeval { tv_sec: 0, tv_usec: 0 },
            type_: e.etype, code: e.code, value: e.value,
        }).collect();
        // Safety: input_event is plain-old-data.
        let bytes = unsafe {
            std::slice::from_raw_parts(evs.as_ptr() as *const u8,
                                       evs.len() * std::mem::size_of::<libc::input_event>())
        };
        self.file.write_all(bytes)
    }
}

impl Drop for Uinput {
    fn drop(&mut self) {
        unsafe { libc::ioctl(self.file.as_raw_fd(), UI_DEV_DESTROY, 0) };
    }
}

// ---------------------------------------------------------------------
// Connection loop

fn keepalive(s: &std::net::TcpStream) {
    // A dom0 that dies without a FIN must still be noticed (~25 s).
    let fd = s.as_raw_fd();
    for (lvl, opt, v) in [
        (libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1),
        (libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, 10),
        (libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 5),
        (libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 3),
    ] {
        unsafe {
            libc::setsockopt(fd, lvl, opt, &v as *const i32 as *const libc::c_void, 4);
        }
    }
}

/// The token dom0 left for this domain. Read per connection: every presenter
/// start makes a new one. libxenstore reaches xenstored from a guest through
/// the kernel's /dev/xen/xenbus, so no Xen userspace daemon is needed here.
fn read_token() -> Result<String, String> {
    use rotten_apple_presenter::{XenStore as _, evclone::TOKEN_NODE, metal::RealXenStore};
    RealXenStore::open().map_err(|e| e.to_string())?
        .read(TOKEN_NODE)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| format!("dom0 left no token at {TOKEN_NODE}"))
}

fn own_port() -> Option<u16> {
    use rotten_apple_presenter::{XenStore as _, evclone::PORT_NODE, metal::RealXenStore};
    RealXenStore::open().ok()?.read(PORT_NODE)?.trim().parse().ok()
}

/// One connection's lifetime. Returns when the stream ends; dropping the
/// map destroys every uinput device.
fn run_connection(mut s: std::net::TcpStream) -> Result<(), String> {
    keepalive(&s);
    let token = read_token()?;
    std::io::Write::write_all(&mut s, &rotten_apple_presenter::evclone::encode_auth(&token))
        .map_err(|e| e.to_string())?;
    let hello = read_frame(&mut s).map_err(|e| e.to_string())?;
    check_hello(&hello).map_err(|e| e.to_string())?;
    let mut devs: std::collections::HashMap<u8, Uinput> = Default::default();
    loop {
        match read_frame(&mut s).map_err(|e| e.to_string())? {
            Frame::Hello { .. } => {}
            Frame::Device(d) => {
                match Uinput::create(&d) {
                    Ok(u) => {
                        eprintln!("input-clone: created \"{}\" as dev {}", d.name, d.id);
                        devs.insert(d.id, u);
                    }
                    Err(e) => eprintln!("input-clone: {e}"),
                }
            }
            Frame::Events { dev, events } => {
                if let Some(u) = devs.get_mut(&dev) {
                    u.inject(&events).map_err(|e| format!("uinput write: {e}"))?;
                }
            }
        }
    }
}

pub fn cmd_input_clone(connect: &str) -> ExitCode {
    let hyp = std::fs::read_to_string("/sys/hypervisor/type").ok();
    let caps = std::fs::read_to_string("/proc/xen/capabilities").ok();
    if !should_run(hyp.as_deref(), caps.as_deref()) {
        return ExitCode::SUCCESS; // bare metal or dom0: nothing to clone
    }
    let addr = match std::net::ToSocketAddrs::to_socket_addrs(connect)
        .ok().and_then(|mut a| a.next()) {
        Some(a) => a,
        None => {
            eprintln!("input-clone: cannot resolve --connect {connect}");
            return ExitCode::from(2);
        }
    };
    std::thread::spawn(crate::pci::follow);
    std::thread::spawn(crate::sleep::follow);
    let mut backoff = 1u64;
    loop {
        let addr = own_port().map_or(addr, |p| std::net::SocketAddr::new(addr.ip(), p));
        match std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(3)) {
            Ok(s) => {
                backoff = 1;
                eprintln!("input-clone: connected to {addr}");
                if let Err(e) = run_connection(s) {
                    eprintln!("input-clone: connection ended: {e}");
                }
            }
            // Quiet by design: dom0 simply may not be serving (yet).
            Err(_) => backoff = (backoff * 2).min(10),
        }
        std::thread::sleep(Duration::from_secs(backoff));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rotten_apple_presenter::evclone::AbsInfo;

    #[test]
    fn bare_metal_guard() {
        assert!(should_run(Some("xen\n"), Some("")), "domU");
        assert!(should_run(Some("xen"), None), "domU without the proc file");
        assert!(!should_run(Some("xen\n"), Some("control_d\n")), "dom0");
        assert!(!should_run(None, None), "bare metal: no /sys/hypervisor");
        assert!(!should_run(Some("kvm"), Some("")));
        assert!(!should_run(Some(""), Some("")));
    }

    #[test]
    fn ioctl_numbers_match_uinput_h() {
        assert_eq!(UI_DEV_CREATE, 0x5501);
        assert_eq!(UI_DEV_DESTROY, 0x5502);
        assert_eq!(UI_DEV_SETUP, 0x405c_5503);
        assert_eq!(UI_ABS_SETUP, 0x401c_5504);
        assert_eq!(UI_SET_EVBIT, 0x4004_5564);
        assert_eq!(UI_SET_KEYBIT, 0x4004_5565);
        assert_eq!(UI_SET_ABSBIT, 0x4004_5567);
        assert_eq!(UI_SET_PROPBIT, 0x4004_556e);
    }

    #[test]
    fn setup_sequence_for_a_touchpad_fixture() {
        // EV: SYN, KEY, ABS. KEY: BTN_LEFT(0x110). ABS: X(0), MT_SLOT(0x2f).
        // PROP: POINTER(0) | BUTTONPAD(2).
        let mut ev = vec![0u8; 4];
        ev[0] = 0b0000_1011;
        let mut key = vec![0u8; 96];
        key[0x110 / 8] |= 1 << (0x110 % 8);
        let mut abs = vec![0u8; 8];
        abs[0] |= 1;
        abs[0x2f / 8] |= 1 << (0x2f % 8);
        let d = DeviceDescriptor {
            id: 0, name: "TP".into(), bustype: 0x18, vendor: 0x06cb, product: 0xce7e,
            version: 1, ev, key, abs, prop: vec![0b101],
            absinfo: vec![
                (0, AbsInfo { value: 5, minimum: 0, maximum: 1215, fuzz: 1, flat: 2, resolution: 12 }),
                (0x2f, AbsInfo { maximum: 4, ..Default::default() }),
            ],
            ..Default::default()
        };
        let ops = setup_ops(&d);
        let mut setup = vec![0x18, 0, 0xcb, 0x06, 0x7e, 0xce, 1, 0, b'T', b'P'];
        setup.resize(8 + 80 + 4, 0);
        let mut abs0 = vec![0, 0, 0, 0];
        for v in [5i32, 0, 1215, 1, 2, 12] { abs0.extend(v.to_ne_bytes()); }
        let mut abs1 = vec![0x2f, 0, 0, 0];
        for v in [0i32, 0, 4, 0, 0, 0] { abs1.extend(v.to_ne_bytes()); }
        let want: Vec<(libc::c_ulong, Arg)> = vec![
            (UI_SET_EVBIT, Arg::Int(0)), (UI_SET_EVBIT, Arg::Int(1)), (UI_SET_EVBIT, Arg::Int(3)),
            (UI_SET_KEYBIT, Arg::Int(0x110)),
            (UI_SET_ABSBIT, Arg::Int(0)), (UI_SET_ABSBIT, Arg::Int(0x2f)),
            (UI_SET_PROPBIT, Arg::Int(0)), (UI_SET_PROPBIT, Arg::Int(2)),
            (UI_DEV_SETUP, Arg::Bytes(setup)),
            (UI_ABS_SETUP, Arg::Bytes(abs0)),
            (UI_ABS_SETUP, Arg::Bytes(abs1)),
            (UI_DEV_CREATE, Arg::None),
        ];
        assert_eq!(ops, want);
        assert_eq!(match &ops[8].1 { Arg::Bytes(b) => b.len(), _ => 0 }, 92);
    }
}
