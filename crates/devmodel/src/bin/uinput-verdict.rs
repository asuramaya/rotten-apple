//! `uinput-verdict` — the cheapest possible answer to Phase D's biggest
//! question: **if we advertise exactly these bits, does Linux call it a
//! touchpad?**
//!
//! WHY THIS EXISTS. virtio-input is a transparent evdev pipe: the guest's
//! `virtio_input.ko` reads our PROP bits into `propbit` and calls
//! `input_mt_init_slots(.., 0)` — flags ZERO, not `INPUT_MT_DIRECT` — so
//! the device becomes exactly what we advertise (ruling 9957d3a1). That is
//! the opposite of `xen-kbdfront.c`, which hardcodes `INPUT_MT_DIRECT` and
//! therefore stamps every device it creates as a touchscreen, which is why
//! the operator's trackpad is dead under ThinDom0 today.
//!
//! So the whole of Phase D rests on one claim: replay the real touchpad's
//! properties and udev classifies it as a touchpad. I read that rule out of
//! systemd's `udev-builtin-input_id.c` — `finger_but_no_pen && !is_direct`
//! — but reading a rule is not running it. This runs it, on the operator's
//! own machine, against their own touchpad's real bits, with no
//! hypervisor, no guest, no QEMU and no Xen anywhere in the picture.
//!
//! If the verdict comes back wrong, we learn it for the cost of one
//! command instead of after building virtqueues, a device model, and a
//! boot.
//!
//! SAFE BY CONSTRUCTION: creates a throwaway virtual device via
//! `/dev/uinput` (mode 0666 here, so no root), asks udev what it thinks,
//! then destroys it. It never opens, grabs or perturbs the real touchpad —
//! the operator can keep using it while this runs.

use std::fs::OpenOptions;
use std::io;
use std::os::unix::io::AsRawFd;
use std::process::{Command, ExitCode};

// _IOW(type,nr,size) = (1<<30)|(size<<16)|(type<<8)|nr ; 'U' = 0x55
const fn uiow(nr: u64, size: u64) -> u64 { (1 << 30) | (size << 16) | (0x55 << 8) | nr }
const UI_DEV_CREATE: u64 = (0x55 << 8) | 1; // _IO
const UI_DEV_DESTROY: u64 = (0x55 << 8) | 2;
const fn ui_dev_setup() -> u64 { uiow(3, 92) }   // struct uinput_setup
const fn ui_abs_setup() -> u64 { uiow(4, 28) }   // struct uinput_abs_setup
const fn ui_set_evbit() -> u64 { uiow(100, 4) }
const fn ui_set_keybit() -> u64 { uiow(101, 4) }
const fn ui_set_absbit() -> u64 { uiow(103, 4) }
const fn ui_set_mscbit() -> u64 { uiow(104, 4) }
const fn ui_set_propbit() -> u64 { uiow(110, 4) }

const EV_SYN: i32 = 0x00;
const EV_KEY: i32 = 0x01;
const EV_ABS: i32 = 0x03;
const EV_MSC: i32 = 0x04;

/// The operator's real touchpad, read from
/// `/sys/class/input/event8/device/` on 2026-08-16. Every value here is
/// MEASURED, not invented — that is the entire point of the experiment.
///
///   name       "VEN_06CB:00 06CB:CE7E Touchpad"
///   bustype    0x0018 (BUS_I2C)  vendor 0x06cb (Synaptics)
///   product    0xce7e            version 0x0100
///   ev         0x1b  -> SYN, KEY, ABS, MSC
///   properties 0x05  -> INPUT_PROP_POINTER | INPUT_PROP_BUTTONPAD
///                       and crucially NOT INPUT_PROP_DIRECT
///   key        BTN_LEFT, BTN_TOOL_FINGER, BTN_TOUCH,
///              BTN_TOOL_{DOUBLE,TRIPLE,QUAD,QUINT}TAP, no BTN_TOOL_PEN
///   abs        ABS_X/Y, ABS_MT_SLOT, ABS_MT_POSITION_X/Y,
///              ABS_MT_TOOL_TYPE, ABS_MT_TRACKING_ID
struct Profile {
    name: &'static str,
    bustype: u16, vendor: u16, product: u16, version: u16,
    props: &'static [i32],
    keys: &'static [i32],
    /// (code, min, max, res)
    abs: &'static [(i32, i32, i32, i32)],
}

const TOUCHPAD: Profile = Profile {
    name: "rotten-apple verdict: VEN_06CB Touchpad replica",
    bustype: 0x0018, vendor: 0x06cb, product: 0xce7e, version: 0x0100,
    props: &[0x00, 0x02],                   // POINTER, BUTTONPAD — NO DIRECT
    keys:  &[0x110, 0x145, 0x148, 0x14a, 0x14d, 0x14e, 0x14f],
    // MEASURED via EVIOCGABS, not estimated (evdev-dump /dev/input/event8).
    abs:   &[(0x00, 0, 1770, 12), (0x01, 0, 1039, 12),
             (0x2f, 0, 4, 0),               // ABS_MT_SLOT — 5 contacts
             (0x35, 0, 1770, 12), (0x36, 0, 1039, 12),
             (0x37, 0, 2, 0),               // ABS_MT_TOOL_TYPE
             (0x39, 0, 65535, 0)],          // ABS_MT_TRACKING_ID
};

/// The operator's REAL touchscreen, also measured (`event4`). A second
/// control, and a stronger one than the synthetic arm below: this is what
/// an actual `INPUT_PROP_DIRECT` device looks like in the wild — 10
/// contacts, touch-major/minor, orientation, tool position, and
/// `BTN_TOUCH` with no `BTN_TOOL_FINGER`. If our classification story is
/// right, this must come back a touchscreen without us doing anything
/// special to it.
const ELAN_TOUCHSCREEN: Profile = Profile {
    name: "rotten-apple verdict: ELAN2097 Touchscreen replica",
    bustype: 0x0018, vendor: 0x04f3, product: 0x2a15, version: 0x0100,
    props: &[0x01],                         // INPUT_PROP_DIRECT, genuinely
    keys:  &[0x14a],                        // BTN_TOUCH only — no BTN_TOOL_FINGER
    abs:   &[(0x00, 0, 3900, 11), (0x01, 0, 2444, 11),
             (0x2f, 0, 9, 0),               // 10 contacts
             (0x30, 0, 255, 0), (0x31, 0, 255, 0),   // TOUCH_MAJOR/MINOR
             (0x34, 0, 1, 0),               // ABS_MT_ORIENTATION
             (0x35, 0, 3900, 11), (0x36, 0, 2444, 11),
             (0x39, 0, 65535, 0),
             (0x3c, 0, 3900, 11), (0x3d, 0, 2444, 11)], // TOOL_X/Y
};

/// The SAME device with one bit added: INPUT_PROP_DIRECT. This is the
/// control, and it is what makes the result mean something — if both
/// profiles classify identically then the test proves nothing about our
/// bits and everything about a broken harness. This one must come back a
/// touchscreen; it is exactly what kbdif forces on us today.
const TOUCHPAD_BUT_DIRECT: Profile = Profile {
    name: "rotten-apple verdict: same device but INPUT_PROP_DIRECT (kbdif's forced shape)",
    props: &[0x00, 0x01, 0x02],             // + DIRECT
    ..TOUCHPAD
};

fn ioctl_val(fd: i32, req: u64, val: i32) -> io::Result<()> {
    // SAFETY: every `req` here is a UI_SET_* whose payload is one int.
    let rc = unsafe { libc::ioctl(fd, req as libc::c_ulong, val as libc::c_int) };
    if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}
fn ioctl_ptr(fd: i32, req: u64, buf: &[u8]) -> io::Result<()> {
    // SAFETY: `req` encodes `buf.len()` in its size field at both call sites.
    let rc = unsafe { libc::ioctl(fd, req as libc::c_ulong, buf.as_ptr()) };
    if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

fn create(p: &Profile) -> io::Result<std::fs::File> {
    let f = OpenOptions::new().write(true).open("/dev/uinput")?;
    let fd = f.as_raw_fd();

    for ev in [EV_SYN, EV_KEY, EV_ABS, EV_MSC] { ioctl_val(fd, ui_set_evbit(), ev)?; }
    for k in p.keys { ioctl_val(fd, ui_set_keybit(), *k)?; }
    for pr in p.props { ioctl_val(fd, ui_set_propbit(), *pr)?; }
    ioctl_val(fd, ui_set_mscbit(), 0x05)?; // MSC_TIMESTAMP
    for (code, ..) in p.abs { ioctl_val(fd, ui_set_absbit(), *code)?; }

    // struct uinput_abs_setup { __u16 code; /*pad2*/ struct input_absinfo; }
    for (code, min, max, res) in p.abs {
        let mut b = [0u8; 28];
        b[0..2].copy_from_slice(&(*code as u16).to_ne_bytes());
        b[8..12].copy_from_slice(&min.to_ne_bytes());       // minimum
        b[12..16].copy_from_slice(&max.to_ne_bytes());      // maximum
        b[24..28].copy_from_slice(&res.to_ne_bytes());      // resolution
        ioctl_ptr(fd, ui_abs_setup(), &b)?;
    }

    // struct uinput_setup { struct input_id id; char name[80]; __u32 ff; }
    let mut s = [0u8; 92];
    s[0..2].copy_from_slice(&p.bustype.to_ne_bytes());
    s[2..4].copy_from_slice(&p.vendor.to_ne_bytes());
    s[4..6].copy_from_slice(&p.product.to_ne_bytes());
    s[6..8].copy_from_slice(&p.version.to_ne_bytes());
    let n = p.name.as_bytes();
    let len = n.len().min(79);
    s[8..8 + len].copy_from_slice(&n[..len]);
    ioctl_ptr(fd, ui_dev_setup(), &s)?;

    ioctl_val(fd, UI_DEV_CREATE, 0)?;
    Ok(f)
}

/// Find the event node udev just made for our device, by name.
fn find_node(name: &str) -> Option<String> {
    let devices = std::fs::read_to_string("/proc/bus/input/devices").ok()?;
    let mut current = String::new();
    for line in devices.lines() {
        if let Some(n) = line.strip_prefix("N: Name=\"") {
            current = n.trim_end_matches('"').to_string();
        }
        if line.starts_with("H: Handlers=") && current == name {
            for tok in line.split_whitespace() {
                if tok.starts_with("event") { return Some(format!("/dev/input/{tok}")); }
            }
        }
    }
    None
}

/// Ask udev what it decided. `udevadm info` reports the properties
/// `input_id` stamped — the same ones libinput and GNOME route on.
fn verdict(node: &str) -> (bool, bool, Vec<String>) {
    let out = Command::new("udevadm").args(["info", "--query=property", "--name", node])
        .output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let flags: Vec<String> = out.lines()
        .filter(|l| l.starts_with("ID_INPUT"))
        .map(|s| s.to_string()).collect();
    (flags.iter().any(|f| f == "ID_INPUT_TOUCHPAD=1"),
     flags.iter().any(|f| f == "ID_INPUT_TOUCHSCREEN=1"),
     flags)
}

fn run(p: &Profile, expect_touchpad: bool) -> bool {
    println!("\n── {}", p.name);
    println!("   props advertised: {:?}{}", p.props,
             if p.props.contains(&0x01) { "  (includes INPUT_PROP_DIRECT)" } else { "  (no DIRECT)" });
    let dev = match create(p) {
        Ok(d) => d,
        Err(e) => { println!("   FAILED to create uinput device: {e}"); return false; }
    };
    // udev needs a moment to process the uevent and run input_id.
    std::thread::sleep(std::time::Duration::from_millis(900));
    let ok = match find_node(p.name) {
        None => { println!("   FAILED: device created but no event node appeared"); false }
        Some(node) => {
            let (pad, screen, flags) = verdict(&node);
            println!("   node: {node}");
            for f in &flags { println!("   {f}"); }
            let got = if pad { "TOUCHPAD" } else if screen { "TOUCHSCREEN" } else { "neither" };
            let want = if expect_touchpad { "TOUCHPAD" } else { "TOUCHSCREEN" };
            let pass = pad == expect_touchpad && screen != expect_touchpad;
            println!("   => udev says {got}; expected {want}  [{}]",
                     if pass { "PASS" } else { "FAIL" });
            pass
        }
    };
    let _ = ioctl_val(dev.as_raw_fd(), UI_DEV_DESTROY, 0);
    ok
}

fn main() -> ExitCode {
    println!("Phase D verdict test — does replaying the real touchpad's bits");
    println!("actually yield a TOUCHPAD? No Xen, no guest, no QEMU involved.");
    println!("The real touchpad is untouched; these are throwaway uinput devices.");

    let a = run(&TOUCHPAD, true);
    let b = run(&TOUCHPAD_BUT_DIRECT, false);
    let c = run(&ELAN_TOUCHSCREEN, false);

    println!("\n────────────────────────────────────────────────────────");
    if a && b && c {
        println!("PASS, all three arms, on MEASURED values throughout:");
        println!("  the real touchpad's bits           -> TOUCHPAD");
        println!("  the same device + INPUT_PROP_DIRECT -> TOUCHSCREEN");
        println!("  the real touchscreen's bits         -> TOUCHSCREEN");
        println!();
        println!("One bit separates arm 1 from arm 2, and it is exactly the bit");
        println!("xen-kbdfront hardcodes via input_mt_init_slots(.., INPUT_MT_DIRECT).");
        println!("Arm 3 confirms a genuine DIRECT device classifies the same way");
        println!("without us doing anything special to it. Phase D's premise holds:");
        println!("replay the real bits and Linux classifies the real device.");
        ExitCode::SUCCESS
    } else {
        println!("FAIL. Do NOT build Phase D on the assumption that replaying");
        println!("properties is sufficient — something else is deciding. Read the");
        println!("ID_INPUT_* lines above before writing another line of device model.");
        ExitCode::from(1)
    }
}
