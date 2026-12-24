//! When the desktop shuts down. Its user pressed "Power Off" or "Restart" in
//! their desktop and means the computer, so that is what it does, unless
//! something else is still running on it.

use std::path::Path;
use std::time::{Duration, Instant};

/// How a guest stopped: Xen's shutdown reasons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended { PowerOff, Restart, Crash }

impl Ended {
    pub fn from_reason(r: u32) -> Option<Self> {
        match r {
            0 => Some(Ended::PowerOff),
            1 => Some(Ended::Restart),
            3 | 4 => Some(Ended::Crash), // 4: its watchdog
            _ => None, // suspended, or replacing its own kernel
        }
    }
}

/// The guest on the panel.
#[derive(Debug, Clone, Copy)]
pub struct Desktop { pub domid: u32, pub since: Instant }

#[derive(Debug, PartialEq, Eq)]
pub enum Then { PowerOff, Restart, Stay(&'static str) }

/// A desktop that restarts sooner than this never came up. Restarting the
/// computer for it could go on for ever.
const TOO_SOON: Duration = Duration::from_secs(20);

pub fn decide(ended: Ended, ran: Duration, others: usize) -> Then {
    match ended {
        Ended::Crash => Then::Stay("the desktop crashed"),
        _ if others > 0 => Then::Stay("the desktop is off; other guests are still running"),
        Ended::Restart if ran < TOO_SOON => Then::Stay("the desktop restarted before it was up"),
        Ended::PowerOff => Then::PowerOff,
        Ended::Restart => Then::Restart,
    }
}

const EFIVARS: &str = "/sys/firmware/efi/efivars";
const GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";

/// Have the firmware start the same entry again, once: a restart should come
/// back to this system even if the computer starts another by default.
fn same_entry_next(efivars: &Path) -> std::io::Result<()> {
    let now = std::fs::read(efivars.join(format!("BootCurrent-{GLOBAL}")))?;
    // Four bytes of attributes, then the entry's number.
    let entry = now.get(4..6).ok_or(std::io::ErrorKind::InvalidData)?;
    // Kept, and visible to both firmware and system. One write, as efivarfs wants.
    let next = [7, 0, 0, 0, entry[0], entry[1]];
    std::fs::write(efivars.join(format!("BootNext-{GLOBAL}")), next)
}

/// Only in our own dom0, where nothing else could do it.
pub fn is_ours() -> bool {
    !Path::new("/run/systemd/system").exists() && Path::new("/init").exists()
}

/// Turn the computer off or restart it. Returns only if that failed.
pub fn end(restart: bool) -> std::io::Error {
    if restart {
        let dir = Path::new(EFIVARS);
        if !dir.join(format!("BootCurrent-{GLOBAL}")).exists() {
            // SAFETY: constant strings. If it fails, the next step says so.
            unsafe { libc::mount(c"efivarfs".as_ptr(), c"/sys/firmware/efi/efivars".as_ptr(), c"efivarfs".as_ptr(), 0, std::ptr::null()) };
        }
        match same_entry_next(dir) {
            Ok(()) => eprintln!("power: the same boot entry comes next"),
            Err(e) => eprintln!("power: the firmware will choose what to start: {e}"),
        }
    }
    eprintln!("power: {}", if restart { "restarting" } else { "off" });
    // Everything to disk, then no more writing: 's' and 'u' of SysRq.
    // SAFETY: no arguments.
    unsafe { libc::sync() };
    let _ = std::fs::write("/proc/sysrq-trigger", "u");
    std::thread::sleep(Duration::from_secs(1));
    // SAFETY: a constant command.
    unsafe { libc::reboot(if restart { libc::RB_AUTOBOOT } else { libc::RB_POWER_OFF }) };
    std::io::Error::last_os_error()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_computer_follows_the_desktop_unless_it_should_not() {
        let hour = Duration::from_secs(3600);
        assert_eq!(decide(Ended::PowerOff, hour, 0), Then::PowerOff);
        assert_eq!(decide(Ended::PowerOff, Duration::ZERO, 0), Then::PowerOff);
        assert_eq!(decide(Ended::Restart, hour, 0), Then::Restart);
        for (e, ran, others) in [(Ended::Restart, Duration::from_secs(5), 0), (Ended::Crash, hour, 0), (Ended::PowerOff, hour, 1), (Ended::Restart, hour, 2)] {
            assert!(matches!(decide(e, ran, others), Then::Stay(_)), "{e:?}");
        }
        assert_eq!(Ended::from_reason(2), None);
    }

    #[test]
    fn a_restart_comes_back_here() {
        let d = std::env::temp_dir().join(format!("ra-efivars-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        assert!(same_entry_next(&d).is_err());
        std::fs::write(d.join(format!("BootCurrent-{GLOBAL}")), [6, 0, 0, 0, 4, 0]).unwrap();
        same_entry_next(&d).unwrap();
        assert_eq!(std::fs::read(d.join(format!("BootNext-{GLOBAL}"))).unwrap(), [7, 0, 0, 0, 4, 0]);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
