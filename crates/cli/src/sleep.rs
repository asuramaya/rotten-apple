//! `rotten-apple sleep`: the laptop sleeps when its lid is closed. The guests
//! lock their screens and stand still, dom0 suspends to idle, and Xen leaves
//! the processor in its deepest state until the lid, a key or the power button
//! wakes it. How deep that was is measured by the hardware, and logged.
//!
//! dom0's kernel needs our module for the waking part (`kmod/xen-wake`).
//! Without it dom0 would never come back, so then nothing here sleeps.

use rotten_apple_presenter::metal::RealXenStore;
use rotten_apple_presenter::XenStore as _;
use std::os::fd::AsRawFd as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// "1" while the computer is about to sleep; the guest answers in the other.
const WANTED: &str = "data/rotten-apple/sleep";
const SEEN: &str = "data/rotten-apple/sleep-seen";
const RUN: &str = "/run/rotten-apple";
const MODULE: &str = "/sys/module/ra_xen_wake";

#[derive(clap::Subcommand, Debug)]
pub enum Action {
    /// Sleep now.
    Now {
        /// Wake after so many seconds, if nothing else does before.
        #[arg(long = "for", value_name = "SECONDS")]
        secs: Option<u32>,
    },
    /// Sleep whenever the lid is closed. The cockpit starts this.
    Watch,
    /// Say whether this computer can sleep.
    Status,
}

pub fn run(a: Action) -> Result<(), String> {
    match a {
        Action::Status => { can_sleep()?; println!("can sleep"); Ok(()) }
        Action::Now { secs } => { println!("{}", sleep(secs)?); Ok(()) }
        Action::Watch => watch(),
    }
}

fn can_sleep() -> Result<(), String> {
    let dom0 = std::fs::read_to_string("/proc/xen/capabilities").is_ok_and(|c| c.contains("control_d"));
    if !dom0 { return Err("only dom0 can put the computer to sleep".into()); }
    if !Path::new(MODULE).exists() { return Err("dom0 has no ra_xen_wake module, without which it could not wake up again (scripts/secureboot/wake-module.sh)".into()); }
    Ok(())
}

// ---- what the hardware says about it

/// The clock of the deepest state, which only runs while the whole computer is
/// in it, and the batteries' charge.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct Gauge { deep_us: Option<u64>, battery_mwh: Option<u64> }

fn number(p: &Path) -> Option<u64> { std::fs::read_to_string(p).ok()?.trim().parse().ok() }

fn gauge(sys: &Path) -> Gauge {
    let mwh = |b: PathBuf| {
        let n = |f: &str| number(&b.join(f));
        // In µWh, or in µAh.
        n("energy_now").map(|e| e / 1000).or_else(|| Some(n("charge_now")? * (n("voltage_min_design").or_else(|| n("voltage_now"))? / 1000) / 1_000_000))
    };
    let all: Vec<u64> = std::fs::read_dir(sys.join("class/power_supply")).into_iter().flatten().flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("BAT")).filter_map(|e| mwh(e.path())).collect();
    Gauge {
        // From intel_pmc_core or amd_pmc. The usual files under cpuidle are
        // not there in dom0, where idling is Xen's business.
        deep_us: number(&sys.join("power/suspend_stats/total_hw_sleep")),
        battery_mwh: (!all.is_empty()).then(|| all.iter().sum()),
    }
}

fn report(slept: Duration, before: Gauge, after: Gauge, woke: &str) -> String {
    let s = slept.as_secs_f64().max(0.001);
    let share = |a: Option<u64>, b: Option<u64>| match (a, b) {
        (Some(a), Some(b)) => format!("{:.0}%", b.saturating_sub(a) as f64 / 1e4 / s),
        _ => "unknown".into(),
    };
    let mut t = format!("slept {s:.0} s; deepest state {}", share(before.deep_us, after.deep_us));
    if let (Some(a), Some(b)) = (before.battery_mwh, after.battery_mwh) {
        let used = a as f64 - b as f64;
        t += &format!("; battery {a} -> {b} mWh ({:.0} mW)", used * 3600.0 / s);
    }
    t + "; woken by " + woke
}

/// The name of interrupt `irq` in /proc/interrupts.
fn irq_name(table: &str, irq: &str) -> Option<String> {
    let line = table.lines().find_map(|l| l.trim_start().strip_prefix(irq)?.strip_prefix(':'))?;
    line.split_whitespace().last().map(String::from)
}

fn woken_by() -> String {
    let irq = std::fs::read_to_string("/sys/power/pm_wakeup_irq").unwrap_or_default();
    let table = std::fs::read_to_string("/proc/interrupts").unwrap_or_default();
    match irq.trim() { "" => "nothing it can name".into(), i => irq_name(&table, i).unwrap_or_else(|| format!("interrupt {i}")) }
}

// ---- the guests

/// Guests that run, from `xl list`: name, id, memory, processors, state, time.
fn running(list: &str) -> Vec<u32> {
    list.lines().skip(1).filter_map(|l| {
        let mut w = l.split_whitespace().rev();
        let (_, state, _, _, id) = (w.next()?, w.next()?, w.next()?, w.next()?, w.next()?);
        // Paused, shut down, crashed or dying ones are left as they are.
        (!state.contains(['p', 's', 'c', 'd'])).then(|| id.parse().ok()).flatten()
    }).filter(|id| *id != 0).collect()
}

fn xl(verb: &str, domid: u32) -> bool {
    let ok = Command::new("xl").args([verb, &domid.to_string()]).status().is_ok_and(|s| s.success());
    if !ok { eprintln!("sleep: xl {verb} {domid} failed"); }
    ok
}

/// Guests that stand still because of us. They go on when this is dropped,
/// whatever happened in between.
struct Still { paused: Vec<u32>, told: Vec<u32> }

fn node(domid: u32, what: &str) -> String { format!("/local/domain/{domid}/{what}") }

fn tell(domids: &[u32], sleep: bool) {
    let Ok(mut xs) = RealXenStore::open() else { return };
    for d in domids { let _ = xs.write(&node(*d, WANTED), if sleep { "1" } else { "0" }); }
}

impl Still {
    fn new() -> Result<Still, String> {
        let out = Command::new("xl").arg("list").output().map_err(|e| format!("xl list: {e}"))?;
        if !out.status.success() { return Err("xl list failed".into()); }
        let all = running(&String::from_utf8_lossy(&out.stdout));
        tell(&all, true);
        let mut still = Still { paused: Vec::new(), told: all.clone() };
        // Those with our service answer once their screens are locked.
        if let Ok(xs) = RealXenStore::open() {
            let since = Instant::now();
            let waits = |d: &&u32| xs.read(&node(**d, SEEN)).is_some_and(|s| s != "1");
            while all.iter().any(|d| waits(&d)) && since.elapsed() < Duration::from_secs(4) { std::thread::sleep(Duration::from_millis(100)); }
            for d in all.iter().filter(waits) { eprintln!("sleep: guest {d} did not say that it is locked"); }
        }
        for d in all { if xl("pause", d) { still.paused.push(d); } }
        Ok(still)
    }
}

impl Drop for Still {
    fn drop(&mut self) {
        for d in &self.paused { xl("unpause", *d); }
        tell(&self.told, false);
    }
}

/// In the guest, for ever: lock the screens before the computer sleeps, as
/// they would be if it slept by itself.
pub fn follow() {
    let Ok(mut xs) = RealXenStore::open() else { return };
    let mut said = String::new();
    loop {
        let now = xs.read(WANTED).unwrap_or_else(|| "0".into());
        if now != said {
            if now == "1" { let _ = Command::new("loginctl").arg("lock-sessions").status(); }
            eprintln!("input-clone: {}", if now == "1" { "locked; the computer goes to sleep" } else { "the computer is awake" });
            if xs.write(SEEN, &now).is_ok() { said = now; }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

// ---- sleeping

fn alarm(secs: Option<u32>) -> Result<(), String> {
    let set = |v: &str| std::fs::write("/sys/class/rtc/rtc0/wakealarm", v);
    let _ = set("0"); // an old one
    secs.map_or(Ok(()), |s| set(&format!("+{s}")).map_err(|e| format!("cannot set the clock's alarm: {e}")))
}

/// Time that passes in sleep, too.
fn since_boot() -> Duration {
    // SAFETY: a zeroed timespec is valid, and the call fills it in.
    let t = unsafe { let mut t: libc::timespec = std::mem::zeroed(); libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut t); t };
    Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
}

fn lock(name: &str) -> Result<std::fs::File, String> {
    std::fs::create_dir_all(RUN).map_err(|e| format!("{RUN}: {e}"))?;
    let f = std::fs::File::create(Path::new(RUN).join(name)).map_err(|e| format!("{RUN}/{name}: {e}"))?;
    // SAFETY: a descriptor we own.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 { return Err("another one is at it".into()); }
    Ok(f)
}

fn sleep(secs: Option<u32>) -> Result<String, String> {
    can_sleep()?;
    let _one = lock("sleep.lock")?;
    let still = Still::new()?;
    // SAFETY: no arguments.
    unsafe { libc::sync() };
    alarm(secs)?;
    let (before, from) = (gauge(Path::new("/sys")), since_boot());
    let r = std::fs::write("/sys/power/state", "freeze");
    let (slept, after, woke) = (since_boot() - from, gauge(Path::new("/sys")), woken_by());
    drop(still);
    let _ = alarm(None);
    r.map_err(|e| {
        let dev = std::fs::read_to_string("/sys/power/suspend_stats/last_failed_dev").unwrap_or_default();
        format!("the kernel did not sleep: {e}; last device that refused: {}", dev.trim())
    })?;
    Ok(report(slept, before, after, &woke))
}

// ---- the lid

const SW_LID: u32 = 0;
/// EVIOCGSW(1): the switches' positions, one byte.
const EVIOCGSW_1: libc::c_ulong = 0x8001_451b;

/// The input devices that are a lid.
fn lids(class: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(class).into_iter().flatten().flatten().filter_map(|e| {
        let name = e.file_name().into_string().ok().filter(|n| n.starts_with("event"))?;
        let sw = std::fs::read_to_string(e.path().join("device/capabilities/sw")).ok()?;
        let low = u64::from_str_radix(sw.split_whitespace().last()?, 16).ok()?;
        (low & 1 << SW_LID != 0).then(|| Path::new("/dev/input").join(name))
    }).collect()
}

fn closed(f: &std::fs::File) -> bool {
    let mut b = [0u8; 1];
    // SAFETY: the request writes at most the one byte it names.
    unsafe { libc::ioctl(f.as_raw_fd(), EVIOCGSW_1, b.as_mut_ptr()) >= 0 && b[0] & 1 << SW_LID != 0 }
}

/// A monitor is plugged in: with the lid closed, the computer is in use.
fn docked(drm: &Path) -> bool {
    const OUTSIDE: [&str; 4] = ["-DP-", "-HDMI-", "-DVI-", "-VGA-"];
    std::fs::read_dir(drm).into_iter().flatten().flatten().any(|e| {
        let n = e.file_name().to_string_lossy().into_owned();
        OUTSIDE.iter().any(|o| n.contains(o)) && std::fs::read_to_string(e.path().join("status")).is_ok_and(|s| s.trim() == "connected")
    })
}

/// When a closed lid means sleep: not for a moment's bump, and not at once
/// after waking, when somebody may be busy with a cable.
struct Lid { shut: Option<Instant>, wait: Duration }

impl Lid {
    const BUMP: Duration = Duration::from_secs(2);
    const AGAIN: Duration = Duration::from_secs(20);
    fn new() -> Lid { Lid { shut: None, wait: Lid::BUMP } }

    fn is(&mut self, shut: bool, docked: bool, now: Instant) -> bool {
        if !shut || docked { *self = Lid::new(); return false; }
        now.duration_since(*self.shut.get_or_insert(now)) >= self.wait
    }

    fn woke(&mut self, now: Instant) { *self = Lid { shut: Some(now), wait: Lid::AGAIN } }
}

fn watch() -> Result<(), String> {
    let Ok(_one) = lock("sleep-watch.lock") else { return Ok(()) }; // it is running
    can_sleep()?;
    let mut lid = Lid::new();
    let mut open: Vec<(PathBuf, std::fs::File)> = Vec::new();
    eprintln!("sleep: watching the lid");
    loop {
        let now = lids(Path::new("/sys/class/input"));
        open.retain(|(p, _)| now.contains(p));
        for p in now {
            if open.iter().any(|(o, _)| *o == p) { continue; }
            if let Ok(f) = std::fs::File::open(&p) { eprintln!("sleep: {} is a lid", p.display()); open.push((p, f)); }
        }
        let shut = open.iter().any(|(_, f)| closed(f));
        if lid.is(shut, shut && docked(Path::new("/sys/class/drm")), Instant::now()) {
            match sleep(None) { Ok(t) => eprintln!("sleep: {t}"), Err(e) => eprintln!("sleep: {e}") }
            lid.woke(Instant::now());
        }
        // Nothing to do until it moves; a closed one is waited for.
        let mut fds: Vec<libc::pollfd> = open.iter().map(|(_, f)| libc::pollfd { fd: f.as_raw_fd(), events: libc::POLLIN, revents: 0 }).collect();
        // SAFETY: as many entries as we say.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, if shut { 500 } else if open.is_empty() { 5_000 } else { 30_000 }) };
        if n > 0 {
            for (p, (_, f)) in fds.iter().zip(&open) {
                // What happened is read from the switch itself; this only empties the queue.
                if p.revents & libc::POLLIN != 0 { let _ = std::io::Read::read(&mut &*f, &mut [0u8; 24 * 64]); }
            }
            if fds.iter().any(|p| p.revents & !libc::POLLIN != 0) { std::thread::sleep(Duration::from_secs(1)); }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_running_guests_are_paused() {
        let l = "Name                ID   Mem VCPUs\tState\tTime(s)\n\
                 Domain-0             0  2048     1     r-----      12.3\n\
                 user-desktop         1  8192     8     -b----      99.0\n\
                 second               2  1024     1     --p---       0.1\n\
                 busy                 5  1024     2     r-----       0.1\n\
                 (null)               6     0     1     --ps-d       0.1\n";
        assert_eq!(running(l), [1, 5]);
    }

    #[test]
    fn the_lid_waits_and_waits_longer_after_waking() {
        let (t, s) = (Instant::now(), Duration::from_secs(1));
        let mut l = Lid::new();
        assert!(!l.is(true, false, t));
        assert!(!l.is(false, false, t + s)); // a bump
        assert!(!l.is(true, false, t + 2 * s) && !l.is(true, false, t + 3 * s) && l.is(true, false, t + 4 * s));
        l.woke(t + 10 * s);
        assert!(!l.is(true, false, t + 15 * s) && l.is(true, false, t + 30 * s));
        l.woke(t + 40 * s);
        assert!(!l.is(false, false, t + 41 * s)); // opened, so all is as before
        assert!(!l.is(true, false, t + 42 * s) && l.is(true, false, t + 44 * s));
        assert!(!l.is(true, true, t + 99 * s), "a monitor is in use");
        assert!(!l.is(true, false, t + 100 * s), "it was unplugged just now");
    }

    #[test]
    fn it_reads_the_hardware() {
        let d = std::env::temp_dir().join(format!("ra-sleep-{}", std::process::id()));
        let put = |p: &str, t: &str| { let p = d.join(p); std::fs::create_dir_all(p.parent().unwrap()).unwrap(); std::fs::write(p, t).unwrap(); };
        assert_eq!(gauge(&d), Gauge::default());
        put("power/suspend_stats/total_hw_sleep", "5000000\n");
        put("class/power_supply/BAT0/charge_now", "7000000\n");
        put("class/power_supply/BAT0/voltage_min_design", "11400000\n");
        put("class/power_supply/BAT1/energy_now", "1200000\n");
        put("class/power_supply/AC/online", "1\n");
        let a = gauge(&d);
        assert_eq!(a, Gauge { deep_us: Some(5_000_000), battery_mwh: Some(79_800 + 1200) });
        let b = Gauge { deep_us: Some(95_000_000), battery_mwh: Some(80_990), ..a };
        assert_eq!(report(Duration::from_secs(100), a, b, "acpi"), "slept 100 s; deepest state 90%; battery 81000 -> 80990 mWh (360 mW); woken by acpi");
        put("input/event3/device/capabilities/sw", "1\n");
        put("input/event4/device/capabilities/sw", "0\n");
        put("input/event5/device/capabilities/sw", "10\n"); // headphones
        assert_eq!(lids(&d.join("input")), [Path::new("/dev/input/event3")]);
        put("drm/card0-eDP-1/status", "connected\n");
        put("drm/card0-DP-1/status", "disconnected\n");
        assert!(!docked(&d.join("drm")));
        put("drm/card0-HDMI-A-1/status", "connected\n");
        assert!(docked(&d.join("drm")));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn it_names_what_woke_it() {
        let t = "           CPU0\n  8:          0 xen-pirq    -ioapic-edge  rtc0\n  9:          3 xen-pirq    -ioapic-level  acpi\n 99: 1 x i8042\n";
        assert_eq!(irq_name(t, "9").as_deref(), Some("acpi"));
        assert_eq!(irq_name(t, "7"), None);
    }
}
