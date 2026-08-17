//! `uinput-replica` — rebuild a measured device as a live `/dev/input/eventN`.
//!
//! WHAT IT IS FOR. The T2 harness's `oracle` arm needs a real evdev node to
//! hand to QEMU's `virtio-input-host-pci`, which is a known-good device
//! model presenting the same device our backend presents. Comparing the
//! two isolates the one thing we want isolated: **who answers the config
//! window**. Everything else — kernel, initramfs, udev rules, the
//! `input_id` builtin — is byte-identical between the arms.
//!
//! WHY IT READS THE FIXTURE INSTEAD OF A TABLE OF CONSTANTS. `uinput-verdict`
//! retyped the measured numbers into Rust, and an earlier attempt at those
//! numbers was 1224x704 for a panel that is 1770x1039 (ruling `786583c7`).
//! This binary parses `fixtures/precision-5770-input.txt` through
//! `fixture::parse`, so a run of the oracle arm is also a live assertion
//! that the parser produces the device the operator measured — if the
//! parser drops an axis or reverses a bitmap, the oracle arm stops saying
//! TOUCHPAD and tells us so before we blame our own backend.
//!
//! SAFE BY CONSTRUCTION, same as `uinput-verdict`: it creates a throwaway
//! virtual device via `/dev/uinput` and destroys it on exit. It never
//! opens, grabs or perturbs the operator's real touchpad.

use rotten_apple_devmodel::evdev::{
    Descriptor, EV_ABS, EV_FF, EV_KEY, EV_LED, EV_MSC, EV_REL, EV_SND, EV_SW, EV_SYN,
};
use rotten_apple_devmodel::fixture;

use std::fs::OpenOptions;
use std::io;
use std::os::unix::io::AsRawFd;
use std::process::ExitCode;

// _IOW(type,nr,size) = (1<<30)|(size<<16)|(type<<8)|nr ; 'U' = 0x55
const fn uiow(nr: u64, size: u64) -> u64 {
    (1 << 30) | (size << 16) | (0x55 << 8) | nr
}
const UI_DEV_CREATE: u64 = (0x55 << 8) | 1;
const UI_DEV_DESTROY: u64 = (0x55 << 8) | 2;
const fn ui_dev_setup() -> u64 { uiow(3, 92) }
const fn ui_abs_setup() -> u64 { uiow(4, 28) }
const fn ui_set_evbit() -> u64 { uiow(100, 4) }
const fn ui_set_bit_for(ev: u16) -> Option<u64> {
    // UI_SET_KEYBIT=101, RELBIT=102, ABSBIT=103, MSCBIT=104, LEDBIT=105,
    // SNDBIT=106, FFBIT=107, SWBIT=109.
    match ev {
        EV_KEY => Some(uiow(101, 4)),
        EV_REL => Some(uiow(102, 4)),
        EV_ABS => Some(uiow(103, 4)),
        EV_MSC => Some(uiow(104, 4)),
        EV_LED => Some(uiow(105, 4)),
        EV_SND => Some(uiow(106, 4)),
        EV_FF => Some(uiow(107, 4)),
        EV_SW => Some(uiow(109, 4)),
        _ => None,
    }
}
const fn ui_set_propbit() -> u64 { uiow(110, 4) }

fn ioctl_val(fd: i32, req: u64, val: i32) -> io::Result<()> {
    // SAFETY: every `req` here is a UI_SET_*/UI_DEV_* whose payload is one int.
    let rc = unsafe { libc::ioctl(fd, req as libc::c_ulong, val as libc::c_int) };
    if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}
fn ioctl_ptr(fd: i32, req: u64, buf: &[u8]) -> io::Result<()> {
    // SAFETY: `req` encodes `buf.len()` in its size field at both call sites.
    let rc = unsafe { libc::ioctl(fd, req as libc::c_ulong, buf.as_ptr()) };
    if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

fn bit_set(bits: &[u8], n: u16) -> bool {
    let (byte, off) = (n as usize / 8, n as usize % 8);
    bits.get(byte).is_some_and(|b| b & (1 << off) != 0)
}

fn create(d: &Descriptor) -> io::Result<std::fs::File> {
    let f = OpenOptions::new().write(true).open("/dev/uinput")?;
    let fd = f.as_raw_fd();

    // Event types. EV_SYN is set explicitly because a descriptor read from
    // a real node has the bit but no code bitmap, and uinput wants to be
    // told even so.
    ioctl_val(fd, ui_set_evbit(), EV_SYN as i32)?;
    for t in 0..=rotten_apple_devmodel::evdev::EV_MAX {
        if bit_set(&d.ev_bits, t) {
            ioctl_val(fd, ui_set_evbit(), t as i32)?;
        }
    }

    // Codes, per type, straight out of the measured bitmaps.
    for (t, bits) in &d.code_bits {
        let Some(req) = ui_set_bit_for(*t) else { continue };
        for c in 0..(bits.len() * 8) as u16 {
            if bit_set(bits, c) {
                ioctl_val(fd, req, c as i32)?;
            }
        }
    }

    // Properties. THE field: absence of INPUT_PROP_DIRECT is the whole
    // reason this device classifies as a touchpad.
    for p in 0..=rotten_apple_devmodel::evdev::INPUT_PROP_MAX {
        if bit_set(&d.prop_bits, p) {
            ioctl_val(fd, ui_set_propbit(), p as i32)?;
        }
    }

    // struct uinput_abs_setup { __u16 code; /* 2 pad */ struct input_absinfo; }
    for (code, info) in &d.abs_info {
        let mut b = [0u8; 28];
        b[0..2].copy_from_slice(&code.to_ne_bytes());
        b[4..8].copy_from_slice(&info.value.to_ne_bytes());
        b[8..12].copy_from_slice(&info.minimum.to_ne_bytes());
        b[12..16].copy_from_slice(&info.maximum.to_ne_bytes());
        b[16..20].copy_from_slice(&info.fuzz.to_ne_bytes());
        b[20..24].copy_from_slice(&info.flat.to_ne_bytes());
        b[24..28].copy_from_slice(&info.resolution.to_ne_bytes());
        ioctl_ptr(fd, ui_abs_setup(), &b)?;
    }

    // struct uinput_setup { struct input_id id; char name[80]; __u32 ff_effects_max; }
    let mut s = [0u8; 92];
    s[0..2].copy_from_slice(&d.id.bustype.to_ne_bytes());
    s[2..4].copy_from_slice(&d.id.vendor.to_ne_bytes());
    s[4..6].copy_from_slice(&d.id.product.to_ne_bytes());
    s[6..8].copy_from_slice(&d.id.version.to_ne_bytes());
    let n = d.name.as_bytes();
    let len = n.len().min(79);
    s[8..8 + len].copy_from_slice(&n[..len]);
    ioctl_ptr(fd, ui_dev_setup(), &s)?;

    ioctl_val(fd, UI_DEV_CREATE, 0)?;
    Ok(f)
}

/// Find the event node the kernel just made, by the name we set.
fn find_node(name: &str) -> Option<String> {
    let devices = std::fs::read_to_string("/proc/bus/input/devices").ok()?;
    let mut current = String::new();
    for line in devices.lines() {
        if let Some(n) = line.strip_prefix("N: Name=\"") {
            current = n.trim_end_matches('"').to_string();
        }
        if line.starts_with("H: Handlers=") && current == name {
            for tok in line.split_whitespace() {
                // `!rest.is_empty()` is not just clippy appeasement: a bare
                // `event` token would satisfy `all(is_ascii_digit)` vacuously
                // and yield the nonexistent path `/dev/input/event`.
                if let Some(rest) = tok.strip_prefix("event")
                    && !rest.is_empty()
                    && rest.chars().all(|c| c.is_ascii_digit())
                {
                    return Some(format!("/dev/input/{tok}"));
                }
            }
        }
    }
    None
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: uinput-replica [--device touchpad|touchscreen] [--hold]\n\
         \n\
         Recreates a device from fixtures/precision-5770-input.txt as a live\n\
         uinput node and prints `node=/dev/input/eventN`. With --hold it stays\n\
         up until killed (what the T2 harness's oracle arm wants); without, it\n\
         reports and exits, destroying the device."
    );
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut hold = false;
    let mut which = "touchpad".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--hold" => hold = true,
            "--device" => {
                i += 1;
                match args.get(i) {
                    Some(v) => which = v.clone(),
                    None => return usage(),
                }
            }
            _ => return usage(),
        }
        i += 1;
    }

    let desc = match which.as_str() {
        "touchpad" => fixture::precision_5770_touchpad(),
        "touchscreen" => fixture::precision_5770_touchscreen(),
        _ => return usage(),
    };

    // Rename so a replica is never confused with the operator's real
    // device — by a human reading /proc/bus/input/devices, or by a udev
    // rule keyed on a name.
    let mut desc = desc;
    desc.name = format!("rotten-apple T2 replica: {}", desc.name);
    let name = desc.name.clone();

    let dev = match create(&desc) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("failed to create the uinput device: {e}");
            eprintln!("(/dev/uinput is mode 0666 on this machine, so this is not a root problem)");
            return ExitCode::from(1);
        }
    };

    // The kernel registers the node synchronously with UI_DEV_CREATE, but
    // give udev a moment to run its rules before anyone reads properties.
    let mut node = None;
    for _ in 0..50 {
        node = find_node(&name);
        if node.is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let Some(node) = node else {
        eprintln!("the device was created but no event node appeared");
        let _ = ioctl_val(dev.as_raw_fd(), UI_DEV_DESTROY, 0);
        return ExitCode::from(1);
    };

    println!("node={node}");
    println!("name={name}");
    println!("props=0x{:02x} axes={}", desc.prop_bits[0], desc.abs_info.len());
    use std::io::Write as _;
    let _ = std::io::stdout().flush();

    if hold {
        // No signal handling on purpose: the harness kills this process,
        // and closing the uinput fd on exit destroys the device whether we
        // are tidy about it or not.
        loop {
            std::thread::sleep(std::time::Duration::from_secs(3600));
        }
    }

    let _ = ioctl_val(dev.as_raw_fd(), UI_DEV_DESTROY, 0);
    ExitCode::SUCCESS
}
