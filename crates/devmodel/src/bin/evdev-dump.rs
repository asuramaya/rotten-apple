//! `evdev-dump /dev/input/eventN` — capture a real input device's full
//! self-description as a diffable fixture.
//!
//! Run this on BARE METAL. Under ThinDom0 the presenter holds the
//! interesting devices under `EVIOCGRAB`, so the operator's real touchpad
//! is easiest to read exactly when Xen is not running — which is why this
//! exists as its own tool rather than a mode of the device model.
//!
//! The output is the ground truth Phase D replays: virtio-input's
//! DEVICE_CFG answers every `select`/`subsel` from these same values, so a
//! fixture captured here is what the guest will see, byte for byte.
//!
//! Opens read-only and never grabs — safe to run against the touchpad the
//! operator is currently using.

#[path = "../evdev.rs"]
mod evdev;

use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let Some(path) = args.get(1) else {
        eprintln!("usage: evdev-dump /dev/input/eventN [...]");
        eprintln!();
        eprintln!("hint: find the interesting ones with");
        eprintln!("  grep -E 'N: Name|H: Handlers|B: PROP' /proc/bus/input/devices");
        return ExitCode::from(2);
    };
    let mut failed = false;
    for p in &args[1..] {
        match evdev::read_descriptor(Path::new(p)) {
            Ok(d) => {
                println!("# ---- {p} ----");
                print!("{}", evdev::render_fixture(&d));
                println!();
            }
            Err(e) => {
                eprintln!("{p}: {e}");
                if e.kind() == std::io::ErrorKind::PermissionDenied {
                    eprintln!("  (evdev nodes are root/input-group; try: sudo evdev-dump {p})");
                }
                failed = true;
            }
        }
    }
    let _ = path;
    if failed { ExitCode::from(1) } else { ExitCode::SUCCESS }
}
