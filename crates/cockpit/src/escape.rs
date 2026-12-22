//! Super+Shift+Esc out of a program that owns the terminal.
//!
//! The presenter watches for the chord while it runs, but the text console
//! (`xl console`) has no presenter behind it. Metal 2026-12-05: the operator
//! sat in the guest's console, the chord did nothing, and dom0 had to kill
//! xenconsole over SSH to give the cockpit back. So the cockpit watches the
//! keyboards itself for exactly as long as the child has the terminal.
//!
//! Reads evdev WITHOUT EVIOCGRAB: the console still gets every key, and the
//! hatch can never wedge the keyboard. If a presenter holds the grab, the
//! desktop is on the panel and the chord is its to handle; one more press
//! then leaves the console underneath.

use std::fs::File;
use std::io::{self, Read as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::process::{Child, ExitStatus};
use std::time::{Duration, Instant};

/// How long one poll waits before checking on the child.
const POLL_MS: i32 = 100;
/// How often to look for newly plugged keyboards (docks).
const RESCAN: Duration = Duration::from_secs(2);
/// SIGTERM grace before SIGKILL.
const TERM_GRACE: Duration = Duration::from_secs(2);
/// `struct input_event`, 64-bit.
const EV_SIZE: usize = 24;

/// Why the child is no longer running.
#[derive(Debug)]
pub enum Ended {
    /// It exited by itself (Ctrl-], guest gone, error).
    Exited(ExitStatus),
    /// Super+Shift+Esc; we stopped it.
    Escaped,
}

/// Super+Shift+Esc on one keyboard.
#[derive(Default)]
struct Chord {
    meta: [bool; 2],
    shift: [bool; 2],
}

impl Chord {
    /// Feed one raw input_event; true when the chord completes.
    fn feed(&mut self, ev: &[u8]) -> bool {
        let etype = u16::from_ne_bytes([ev[16], ev[17]]);
        let code = u16::from_ne_bytes([ev[18], ev[19]]);
        let value = i32::from_ne_bytes([ev[20], ev[21], ev[22], ev[23]]);
        if etype != 1 || value == 2 {
            return false; // not a key, or autorepeat
        }
        let down = value == 1;
        match code {
            125 => self.meta[0] = down,
            126 => self.meta[1] = down,
            42 => self.shift[0] = down,
            54 => self.shift[1] = down,
            1 => return down && self.meta.contains(&true) && self.shift.contains(&true),
            _ => {}
        }
        false
    }
}

struct Keyboard {
    path: String,
    file: File,
    chord: Chord,
}

/// Every keyboard node in `/proc/bus/input/devices` text. KEY plus REP is
/// what separates a keyboard from a power button or lid switch.
fn keyboard_nodes(text: &str) -> Vec<String> {
    text.split("\n\n")
        .filter(|block| {
            block.lines().any(|l| {
                l.strip_prefix("B: EV=")
                    .and_then(|m| u64::from_str_radix(m.trim(), 16).ok())
                    .is_some_and(|m| m & (1 << 1) != 0 && m & (1 << 20) != 0)
            })
        })
        .flat_map(|block| block.lines())
        .filter_map(|l| l.strip_prefix("H: Handlers="))
        .flat_map(|h| h.split_whitespace())
        .filter_map(|tok| tok.strip_prefix("event"))
        .map(|n| format!("/dev/input/event{n}"))
        .collect()
}

fn rescan(kbds: &mut Vec<Keyboard>) {
    let text = std::fs::read_to_string("/proc/bus/input/devices").unwrap_or_default();
    for path in keyboard_nodes(&text) {
        if kbds.iter().any(|k| k.path == path) {
            continue;
        }
        if let Ok(file) = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&path)
        {
            kbds.push(Keyboard { path, file, chord: Chord::default() });
        }
    }
}

/// Wait for `child`, or stop it when Super+Shift+Esc is pressed on any
/// keyboard, including ones plugged in meanwhile.
pub fn wait_or_escape(child: &mut Child) -> io::Result<Ended> {
    let mut kbds = Vec::new();
    rescan(&mut kbds);
    wait_loop(child, &mut kbds, true)
}

fn wait_loop(child: &mut Child, kbds: &mut Vec<Keyboard>, hotplug: bool) -> io::Result<Ended> {
    let mut scanned = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Ended::Exited(status));
        }
        if hotplug && scanned.elapsed() >= RESCAN {
            rescan(kbds);
            scanned = Instant::now();
        }
        let mut fds: Vec<libc::pollfd> = kbds
            .iter()
            .map(|k| libc::pollfd { fd: k.file.as_raw_fd(), events: libc::POLLIN, revents: 0 })
            .collect();
        // Safety: `fds` outlives the call and its length is passed with it.
        // With no keyboards this is just the sleep.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, POLL_MS) };
        if n <= 0 {
            continue;
        }
        let mut escaped = false;
        let mut ready = fds.iter().map(|f| f.revents != 0);
        kbds.retain_mut(|k| {
            if !ready.next().unwrap_or(false) {
                return true;
            }
            let mut buf = [0u8; EV_SIZE * 32];
            match k.file.read(&mut buf) {
                Ok(0) => false,
                Ok(len) => {
                    for ev in buf[..len].chunks_exact(EV_SIZE) {
                        escaped |= k.chord.feed(ev);
                    }
                    true
                }
                Err(e) => matches!(e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted),
            }
        });
        if escaped {
            stop(child)?;
            return Ok(Ended::Escaped);
        }
    }
}

/// SIGTERM (xenconsole restores the terminal and exits on it), then SIGKILL.
fn stop(child: &mut Child) -> io::Result<()> {
    // Safety: the child has not been reaped, so its pid is still its own.
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    let start = Instant::now();
    while start.elapsed() < TERM_GRACE {
        if child.try_wait()?.is_some() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.kill()?;
    child.wait().map(|_| ())
}

/// Stdin's terminal settings, put back on drop. A child that had to be
/// SIGKILLed leaves the terminal raw. Typed-ahead bytes (the chord's own
/// Esc) are discarded so they don't reach the cockpit as a keypress.
pub struct TermGuard(Option<libc::termios>);

impl TermGuard {
    pub fn save() -> Self {
        // Safety: termios is plain data, filled by tcgetattr on success.
        unsafe {
            let mut t = std::mem::zeroed::<libc::termios>();
            TermGuard((libc::tcgetattr(0, &mut t) == 0).then_some(t))
        }
    }
}

impl Drop for TermGuard {
    fn drop(&mut self) {
        if let Some(t) = &self.0 {
            // Safety: `t` came from tcgetattr on this same descriptor.
            unsafe { libc::tcsetattr(0, libc::TCSAFLUSH, t) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;
    use std::os::fd::{FromRawFd as _, IntoRawFd as _};
    use std::process::Command;

    fn key(code: u16, value: i32) -> [u8; EV_SIZE] {
        let mut e = [0u8; EV_SIZE];
        e[16..18].copy_from_slice(&1u16.to_ne_bytes());
        e[18..20].copy_from_slice(&code.to_ne_bytes());
        e[20..24].copy_from_slice(&value.to_ne_bytes());
        e
    }

    /// A pipe standing in for an evdev node.
    fn fake_keyboard() -> (File, Keyboard) {
        let (r, w) = io::pipe().unwrap();
        // Safety: ownership of both descriptors moves into the Files.
        let (r, w) = unsafe {
            (File::from_raw_fd(r.into_raw_fd()), File::from_raw_fd(w.into_raw_fd()))
        };
        (w, Keyboard { path: "fake".into(), file: r, chord: Chord::default() })
    }

    #[test]
    fn chord_needs_super_and_shift_held() {
        let mut c = Chord::default();
        assert!(!c.feed(&key(1, 1)), "bare Esc belongs to the guest");
        c.feed(&key(125, 1));
        assert!(!c.feed(&key(1, 1)), "Super+Esc is not the chord");
        c.feed(&key(54, 1));
        assert!(c.feed(&key(1, 1)));
        assert!(!c.feed(&key(1, 2)), "autorepeat does not fire again");
        c.feed(&key(125, 0));
        assert!(!c.feed(&key(1, 1)), "Super was released");
    }

    #[test]
    fn releasing_one_shift_keeps_the_other() {
        let mut c = Chord::default();
        for k in [125, 42, 54] { c.feed(&key(k, 1)); }
        c.feed(&key(42, 0));
        assert!(c.feed(&key(1, 1)));
    }

    #[test]
    fn chord_stops_a_running_child() {
        let (mut w, kbd) = fake_keyboard();
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        for k in [125, 42, 1] { w.write_all(&key(k, 1)).unwrap(); }
        let start = Instant::now();
        let end = wait_loop(&mut child, &mut vec![kbd], false).unwrap();
        assert!(matches!(end, Ended::Escaped));
        assert!(child.try_wait().unwrap().is_some(), "child must be reaped");
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn child_that_exits_by_itself_keeps_its_status() {
        let mut child = Command::new("sh").args(["-c", "exit 3"]).spawn().unwrap();
        match wait_loop(&mut child, &mut Vec::new(), false).unwrap() {
            Ended::Exited(s) => assert_eq!(s.code(), Some(3)),
            e => panic!("{e:?}"),
        }
    }

    #[test]
    fn unplugged_keyboard_is_dropped_and_the_other_still_escapes() {
        let (gone, a) = fake_keyboard();
        drop(gone);
        // A child another test is spawning holds a copy of `gone` between its
        // fork and exec, so the hangup can arrive late. Wait for it.
        let mut hup = libc::pollfd { fd: a.file.as_raw_fd(), events: 0, revents: 0 };
        // Safety: one valid pollfd that outlives the call.
        assert_eq!(unsafe { libc::poll(&mut hup, 1, 10_000) }, 1);
        let (mut w, b) = fake_keyboard();
        let mut kbds = vec![a, b];
        for k in [126, 54, 1] { w.write_all(&key(k, 1)).unwrap(); }
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        assert!(matches!(wait_loop(&mut child, &mut kbds, false).unwrap(), Ended::Escaped));
        assert_eq!(kbds.len(), 1);
    }

    #[test]
    fn only_real_keyboards_are_watched() {
        let text = "N: Name=\"Power Button\"\nH: Handlers=kbd event1 \nB: EV=3\n\n\
                    N: Name=\"AT Translated Set 2 keyboard\"\nH: Handlers=sysrq kbd event3 leds \nB: EV=120013\n\n\
                    N: Name=\"Touchpad\"\nH: Handlers=mouse1 event11 \nB: EV=1b\n";
        assert_eq!(keyboard_nodes(text), ["/dev/input/event3"]);
    }
}
