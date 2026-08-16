//! Read a Linux evdev node's full self-description.
//!
//! This is Phase D's foundation, not a diagnostic side-trip. virtio-input's
//! DEVICE_CFG is a `select`/`subsel` window whose every answer comes from
//! one of these ioctls — `VIRTIO_INPUT_CFG_ID_NAME` is `EVIOCGNAME`,
//! `CFG_ID_DEVIDS` is `EVIOCGID`, `CFG_PROP_BITS` is `EVIOCGPROP`,
//! `CFG_EV_BITS(t)` is `EVIOCGBIT(t)`, `CFG_ABS_INFO(a)` is `EVIOCGABS(a)`.
//! So the honest way to build that config space is to read the real device
//! and replay it verbatim — never to synthesize a plausible-looking one.
//!
//! WHY VERBATIM MATTERS HERE SPECIFICALLY (ruling 9957d3a1): the guest's
//! `virtio_input.ko` transports PROP bits faithfully and calls
//! `input_mt_init_slots(.., 0)` — flags ZERO, not `INPUT_MT_DIRECT`. So the
//! device is exactly what we advertise. That is the opposite of
//! `xen-kbdfront.c`, which hardcodes `INPUT_MT_DIRECT` and therefore stamps
//! `INPUT_PROP_DIRECT` on every device it creates — which is precisely why
//! the operator's touchpad arrives in the guest as a touchscreen today, and
//! why replaying the real bits is the whole fix.
//!
//! `/proc/bus/input/devices` (what `presenter` parses) carries the bitmaps
//! but NOT absinfo — no min/max/fuzz/flat/resolution. A touchpad without
//! its axis ranges is not a touchpad, so parsing that file is not an
//! option here; these are real ioctls against the node.

// This module MODELS the evdev interface — the whole surface virtio-input's
// DEVICE_CFG has to answer. Each consumer uses a different subset (the dump
// tool wants rendering, the device model will want the accessors), so
// "unused here" is the normal case rather than a smell.
#![allow(dead_code)]

use std::fs::File;
use std::os::unix::io::AsRawFd;
use std::path::Path;

// _IOC(dir,type,nr,size) = (dir<<30)|(size<<16)|(type<<8)|nr, dir READ = 2,
// type 'E' = 0x45. Spelled out rather than macro'd so each constant can be
// checked against linux/input.h by eye.
const IOC_READ: u64 = 2 << 30;
const IOC_TYPE_E: u64 = 0x45 << 8;

const fn eviocg(nr: u64, size: u64) -> u64 {
    IOC_READ | (size << 16) | IOC_TYPE_E | nr
}
/// `EVIOCGID` — struct input_id: 4 x __u16.
const fn eviocgid() -> u64 { eviocg(0x02, 8) }
/// `EVIOCGNAME(len)`.
const fn eviocgname(len: u64) -> u64 { eviocg(0x06, len) }
/// `EVIOCGPROP(len)`.
const fn eviocgprop(len: u64) -> u64 { eviocg(0x09, len) }
/// `EVIOCGBIT(ev, len)`.
const fn eviocgbit(ev: u64, len: u64) -> u64 { eviocg(0x20 + ev, len) }
/// `EVIOCGABS(abs)` — struct input_absinfo: 6 x __s32.
const fn eviocgabs(abs: u64) -> u64 { eviocg(0x40 + abs, 24) }

pub const EV_SYN: u16 = 0x00;
pub const EV_KEY: u16 = 0x01;
pub const EV_REL: u16 = 0x02;
pub const EV_ABS: u16 = 0x03;
pub const EV_MSC: u16 = 0x04;
pub const EV_SW: u16 = 0x05;
pub const EV_LED: u16 = 0x11;
pub const EV_SND: u16 = 0x12;
pub const EV_REP: u16 = 0x14;
pub const EV_FF: u16 = 0x15;
pub const EV_MAX: u16 = 0x1f;
pub const ABS_MAX: u16 = 0x3f;
pub const INPUT_PROP_MAX: u16 = 0x1f;

/// `struct input_absinfo`, verbatim layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(C)]
pub struct AbsInfo {
    pub value: i32,
    pub minimum: i32,
    pub maximum: i32,
    pub fuzz: i32,
    pub flat: i32,
    pub resolution: i32,
}

/// `struct input_id`, verbatim layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(C)]
pub struct InputId {
    pub bustype: u16,
    pub vendor: u16,
    pub product: u16,
    pub version: u16,
}

/// Everything virtio-input's config space has to be able to answer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Descriptor {
    pub name: String,
    pub id: InputId,
    /// INPUT_PROP_* bitmap. THE field: absence of `INPUT_PROP_DIRECT`
    /// (bit 1) together with BTN_TOOL_FINGER is what makes udev call this
    /// a touchpad rather than a touchscreen.
    pub prop_bits: Vec<u8>,
    /// Supported event types (EV_*) as a bitmap.
    pub ev_bits: Vec<u8>,
    /// Per-type code bitmaps, indexed by event type.
    pub code_bits: Vec<(u16, Vec<u8>)>,
    /// Per-axis absinfo, only for axes the device actually reports.
    pub abs_info: Vec<(u16, AbsInfo)>,
}

fn bit_set(bits: &[u8], n: u16) -> bool {
    let (byte, off) = (n as usize / 8, n as usize % 8);
    bits.get(byte).is_some_and(|b| b & (1 << off) != 0)
}

impl Descriptor {
    pub fn has_ev(&self, t: u16) -> bool { bit_set(&self.ev_bits, t) }
    pub fn has_prop(&self, p: u16) -> bool { bit_set(&self.prop_bits, p) }
    pub fn has_code(&self, t: u16, c: u16) -> bool {
        self.code_bits.iter().find(|(ty, _)| *ty == t)
            .is_some_and(|(_, b)| bit_set(b, c))
    }
}

fn ioctl_buf(fd: i32, req: u64, buf: &mut [u8]) -> std::io::Result<i32> {
    // SAFETY: `req` encodes `buf.len()` in its size field at every call
    // site below, so the kernel never writes past the slice.
    let rc = unsafe { libc::ioctl(fd, req as libc::c_ulong, buf.as_mut_ptr()) };
    if rc < 0 { Err(std::io::Error::last_os_error()) } else { Ok(rc) }
}

/// Read a device's full descriptor. Opened read-only and NOT grabbed —
/// this must be safe to run against the operator's live touchpad while
/// they are using it.
pub fn read_descriptor(path: &Path) -> std::io::Result<Descriptor> {
    let f = File::open(path)?;
    let fd = f.as_raw_fd();

    let mut namebuf = [0u8; 256];
    let n = ioctl_buf(fd, eviocgname(namebuf.len() as u64), &mut namebuf)?;
    let name = String::from_utf8_lossy(&namebuf[..(n.max(1) as usize - 1).min(255)])
        .trim_end_matches('\0').to_string();

    let mut idbuf = [0u8; 8];
    ioctl_buf(fd, eviocgid(), &mut idbuf)?;
    let id = InputId {
        bustype: u16::from_ne_bytes([idbuf[0], idbuf[1]]),
        vendor:  u16::from_ne_bytes([idbuf[2], idbuf[3]]),
        product: u16::from_ne_bytes([idbuf[4], idbuf[5]]),
        version: u16::from_ne_bytes([idbuf[6], idbuf[7]]),
    };

    let mut prop = vec![0u8; (INPUT_PROP_MAX as usize / 8) + 1];
    ioctl_buf(fd, eviocgprop(prop.len() as u64), &mut prop)?;

    let mut ev = vec![0u8; (EV_MAX as usize / 8) + 1];
    ioctl_buf(fd, eviocgbit(0, ev.len() as u64), &mut ev)?;

    // 0x300 codes covers KEY_MAX (0x2ff), the largest of any type.
    let mut code_bits = Vec::new();
    for t in [EV_KEY, EV_REL, EV_ABS, EV_MSC, EV_SW, EV_LED, EV_SND, EV_REP, EV_FF] {
        if !bit_set(&ev, t) { continue; }
        let mut b = vec![0u8; 0x300 / 8];
        if ioctl_buf(fd, eviocgbit(t as u64, b.len() as u64), &mut b).is_ok() {
            code_bits.push((t, b));
        }
    }

    let mut abs_info = Vec::new();
    if bit_set(&ev, EV_ABS) {
        let absmap = code_bits.iter().find(|(t, _)| *t == EV_ABS).map(|(_, b)| b.clone())
            .unwrap_or_default();
        for a in 0..=ABS_MAX {
            if !bit_set(&absmap, a) { continue; }
            let mut buf = [0u8; 24];
            if ioctl_buf(fd, eviocgabs(a as u64), &mut buf).is_ok() {
                let g = |i: usize| i32::from_ne_bytes([buf[i], buf[i+1], buf[i+2], buf[i+3]]);
                abs_info.push((a, AbsInfo {
                    value: g(0), minimum: g(4), maximum: g(8),
                    fuzz: g(12), flat: g(16), resolution: g(20),
                }));
            }
        }
    }

    Ok(Descriptor { name, id, prop_bits: prop, ev_bits: ev, code_bits, abs_info })
}

/// Render a descriptor as a stable, diffable text fixture — the form a
/// test can pin and a human can read. Deliberately not JSON: no dependency,
/// and the point is reviewability, not machine exchange.
pub fn render_fixture(d: &Descriptor) -> String {
    let hex = |b: &[u8]| b.iter().rev().map(|x| format!("{x:02x}")).collect::<String>();
    let mut s = String::new();
    s.push_str(&format!("name    = {:?}\n", d.name));
    s.push_str(&format!("bustype = 0x{:04x}\nvendor  = 0x{:04x}\nproduct = 0x{:04x}\nversion = 0x{:04x}\n",
                        d.id.bustype, d.id.vendor, d.id.product, d.id.version));
    s.push_str(&format!("prop    = 0x{}\n", hex(&d.prop_bits)));
    s.push_str(&format!("ev      = 0x{}\n", hex(&d.ev_bits)));
    for (t, b) in &d.code_bits {
        let set: Vec<String> = (0..(b.len() * 8) as u16)
            .filter(|c| bit_set(b, *c)).map(|c| format!("0x{c:x}")).collect();
        s.push_str(&format!("codes[ev=0x{t:02x}] ({} set) = {}\n", set.len(), set.join(" ")));
    }
    for (a, i) in &d.abs_info {
        s.push_str(&format!(
            "abs[0x{a:02x}] min={} max={} fuzz={} flat={} res={}\n",
            i.minimum, i.maximum, i.fuzz, i.flat, i.resolution));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_numbers_match_linux_input_h() {
        // Checked by hand against linux/input.h's _IOR/_IOC expansion. If
        // any of these drift, every read below returns ENOTTY and the
        // descriptor silently comes back empty — so pin them.
        assert_eq!(eviocgid(), 0x8008_4502, "EVIOCGID");
        assert_eq!(eviocgname(256), 0x8100_4506, "EVIOCGNAME(256)");
        assert_eq!(eviocgprop(4), 0x8004_4509, "EVIOCGPROP(4)");
        assert_eq!(eviocgbit(0, 4), 0x8004_4520, "EVIOCGBIT(0,4)");
        assert_eq!(eviocgbit(EV_ABS as u64, 96), 0x8060_4523, "EVIOCGBIT(EV_ABS,96)");
        assert_eq!(eviocgabs(0), 0x8018_4540, "EVIOCGABS(ABS_X)");
        assert_eq!(eviocgabs(0x35), 0x8018_4575, "EVIOCGABS(ABS_MT_POSITION_X)");
    }

    #[test]
    fn bit_set_reads_little_endian_byte_order() {
        // evdev bitmaps are byte arrays, bit n at byte n/8 offset n%8.
        let b = [0b0000_0101u8, 0b0000_0010];
        assert!(bit_set(&b, 0) && !bit_set(&b, 1) && bit_set(&b, 2));
        assert!(bit_set(&b, 9), "bit 9 lives in byte 1 offset 1");
        assert!(!bit_set(&b, 64), "past the end must read false, never panic");
    }

    #[test]
    fn a_touchpad_shaped_descriptor_reports_its_own_shape() {
        let mut d = Descriptor {
            prop_bits: vec![0b0000_0101, 0, 0, 0], // POINTER(0) + BUTTONPAD(2)
            ev_bits: vec![0b0000_1011, 0, 0, 0],   // SYN, KEY, ABS
            ..Default::default()
        };
        d.code_bits.push((EV_KEY, {
            let mut b = vec![0u8; 0x300 / 8];
            b[0x145 / 8] |= 1 << (0x145 % 8); // BTN_TOOL_FINGER
            b
        }));
        assert!(d.has_prop(0), "INPUT_PROP_POINTER");
        assert!(!d.has_prop(1), "INPUT_PROP_DIRECT must be ABSENT on a touchpad");
        assert!(d.has_ev(EV_ABS));
        assert!(d.has_code(EV_KEY, 0x145), "BTN_TOOL_FINGER");
    }
}
