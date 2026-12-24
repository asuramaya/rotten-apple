//! Several desktops, one screen and one keyboard. Each has a presenter of its
//! own; the one in front holds a lock, and whoever paints or reads the keyboard
//! holds it too, so that the next one gets it only when all of that is over.
//!
//! Ctrl+Alt+1 to 9 brings a desktop to the front.

use std::fs::File;
use std::io::{Read as _, Seek as _, Write as _};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const RUN: &str = "/run/rotten-apple/desktops";
const LOCK: &str = "front";
/// The one in front may be busy. After this it is stuck, and keeps the screen.
const PATIENCE: Duration = Duration::from_secs(5);

/// Being in front, for as long as anybody has it. Nothing to hold where no
/// [`Front`] was started.
#[derive(Clone, Default)]
pub struct Pass(#[allow(dead_code)] Option<Arc<File>>);

struct Front { dir: PathBuf, domid: u32, want: Arc<AtomicBool>, held: Mutex<Option<Arc<File>>>, since: Mutex<Option<Instant>> }

static FRONT: OnceLock<Front> = OnceLock::new();
static ASKED: AtomicBool = AtomicBool::new(false);

/// `None`: the screen and the keyboard are not ours to use now.
pub fn pass(want: &AtomicBool) -> Option<Pass> {
    if !want.load(Ordering::Relaxed) { return None; }
    match FRONT.get() {
        None => Some(Pass(None)),
        Some(f) => f.held.lock().unwrap_or_else(|e| e.into_inner()).clone().map(|h| Pass(Some(h))),
    }
}

/// Come to the front, as soon as may be. Safe in a signal handler.
pub fn ask() { ASKED.store(true, Ordering::Relaxed); }

/// Desktops by domid, with their presenters.
fn desktops_in(dir: &Path) -> Vec<(u32, i32)> {
    let mut v: Vec<(u32, i32)> = std::fs::read_dir(dir).into_iter().flatten().flatten().filter_map(|e| {
        let domid = e.file_name().to_str()?.parse().ok()?;
        let pid = std::fs::read_to_string(e.path()).ok()?.trim().parse().ok()?;
        is_presenter(pid).then_some((domid, pid))
    }).collect();
    v.sort();
    v
}

/// The number may belong to another program by now.
fn is_presenter(pid: i32) -> bool {
    pid > 1 && std::fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|c| c.split(|b| *b == 0).any(|a| a == b"presenter") || cfg!(test))
}

fn signal(pid: i32, signal: libc::c_int) {
    // SAFETY: a signal to a presenter.
    if is_presenter(pid) { unsafe { libc::kill(pid, signal) }; }
}

/// Wait until nobody else is in front.
fn take(dir: &Path, patience: Duration) -> std::io::Result<Option<File>> {
    std::fs::create_dir_all(dir)?;
    let mut f = File::options().create(true).truncate(false).read(true).write(true).open(dir.join(LOCK))?;
    let since = Instant::now();
    let mut told = 0;
    loop {
        // SAFETY: our own descriptor.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 { break; }
        if since.elapsed() >= patience { return Ok(None); }
        let mut who = String::new();
        f.rewind()?;
        f.read_to_string(&mut who)?;
        let who = who.trim().parse().unwrap_or(0);
        if who != told { signal(who, libc::SIGUSR2); told = who; }
        std::thread::sleep(Duration::from_millis(20));
    }
    f.set_len(0)?;
    f.rewind()?;
    write!(f, "{}", std::process::id())?;
    Ok(Some(f))
}

/// Take part. In front at once if nobody else is. SIGUSR2 must clear `want`.
pub fn start(domid: u32, want: Arc<AtomicBool>, log: impl Fn(&str) + Send + 'static) {
    let dir = PathBuf::from(RUN);
    let first = take(&dir, Duration::ZERO).unwrap_or_else(|e| { log(&format!("front: {e}")); None });
    if first.is_none() { want.store(false, Ordering::Relaxed); log("front: another desktop is there; Ctrl+Alt and a number brings this one"); }
    if let Err(e) = std::fs::write(dir.join(domid.to_string()), std::process::id().to_string()) { log(&format!("front: {e}")); }
    let f = FRONT.get_or_init(|| Front { dir, domid, want, held: Mutex::new(first.map(Arc::new)), since: Mutex::new(None) });
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_millis(100));
        let hold = |h| *f.held.lock().unwrap_or_else(|e| e.into_inner()) = h;
        if ASKED.swap(false, Ordering::Relaxed) {
            if f.want.load(Ordering::Relaxed) { continue; }
            // Our own last pass may still be with somebody.
            hold(None);
            match take(&f.dir, PATIENCE) {
                Ok(Some(l)) => {
                    hold(Some(Arc::new(l)));
                    *f.since.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
                    f.want.store(true, Ordering::Relaxed);
                    log("front: this desktop is in front");
                }
                Ok(None) => log("front: the other desktop does not let go of the screen"),
                Err(e) => log(&format!("front: {e}")),
            }
        } else if !f.want.load(Ordering::Relaxed) { hold(None); }
    });
}

/// Ctrl+Alt with a digit, on the keyboard of the desktop in front. With one
/// desktop only, that is for the guest.
pub fn tap(key: u16) -> bool {
    let (Some(f), Some(n)) = (FRONT.get(), key.checked_sub(2).filter(|n| *n < 9)) else { return false };
    let all = desktops_in(&f.dir);
    if all.len() < 2 { return false; }
    if let Some((domid, pid)) = all.get(n as usize) && *domid != f.domid { signal(*pid, libc::SIGUSR1); }
    true
}

/// Just after coming to the front: which of how many this is.
pub fn just_came() -> Option<(usize, usize)> {
    let f = FRONT.get()?;
    (*f.since.lock().unwrap_or_else(|e| e.into_inner())).filter(|t| t.elapsed() < Duration::from_secs(3))?;
    let all = desktops_in(&f.dir);
    Some((all.iter().position(|(d, _)| *d == f.domid)? + 1, all.len())).filter(|(_, n)| *n > 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_is_in_front_until_all_of_it_let_go() {
        let d = tempfile();
        let a = Arc::new(take(&d, Duration::ZERO).unwrap().expect("nobody is there"));
        let painter = a.clone();
        std::fs::write(d.join(LOCK), "0").unwrap(); // nobody to signal here
        drop(a);
        assert!(take(&d, Duration::from_millis(50)).unwrap().is_none(), "the painter is not done");
        let t = std::thread::spawn({ let d = d.clone(); move || take(&d, Duration::from_secs(5)).unwrap().is_some() });
        std::thread::sleep(Duration::from_millis(50));
        drop(painter);
        assert!(t.join().unwrap());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn desktops_are_numbered_in_the_order_they_came() {
        let d = tempfile();
        let me = std::process::id();
        for (f, pid) in [("12", me), ("3", me), ("7", 0), (LOCK, me)] { std::fs::write(d.join(f), pid.to_string()).unwrap(); }
        assert_eq!(desktops_in(&d), [(3, me as i32), (12, me as i32)]);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn without_several_there_is_nothing_to_wait_for() {
        assert!(pass(&AtomicBool::new(true)).is_some());
        assert!(pass(&AtomicBool::new(false)).is_none());
        assert!(!tap(2));
    }

    fn tempfile() -> PathBuf {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let d = std::env::temp_dir().join(format!("ra-front-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        std::fs::create_dir_all(&d).unwrap();
        d
    }
}
