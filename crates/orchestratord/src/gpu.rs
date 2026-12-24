//! The graphics card that guests take turns with: which one it is, who has it
//! and who waits. The bookkeeping is [`crate::lease`]; this keeps it in a file,
//! so that every program in dom0 sees the same, and says what is to be done.

use crate::lease::{Acquire, DeviceLease, LeaseStatus, Release};
use serde::{Deserialize, Serialize};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const RUN: &str = "/run/rotten-apple/gpu";
/// The card's address without the function, for a machine where the search
/// below picks the wrong one.
pub const CHOICE: &str = "/var/lib/rotten-apple/gpu-card";
/// Nobody plans in days.
const LONGEST: u64 = 7 * 24 * 3600;

fn attr(dir: &Path, name: &str) -> String { std::fs::read_to_string(dir.join(name)).unwrap_or_default().trim().to_string() }

/// Every function of the card to share, or none. It is the one that does not
/// drive the panel.
pub fn card(sysfs: &Path, choice: &Path) -> Vec<String> {
    let mut all: Vec<String> = std::fs::read_dir(sysfs).into_iter().flatten().flatten().filter_map(|e| e.file_name().into_string().ok()).collect();
    all.sort();
    let chosen = std::fs::read_to_string(choice).ok().map(|c| c.trim().to_string()).filter(|c| !c.is_empty());
    let slot = chosen.or_else(|| all.iter().find(|d| {
        let dir = sysfs.join(d);
        // On bus 0 are the processor's own.
        attr(&dir, "class").starts_with("0x03") && attr(&dir, "boot_vga") != "1" && !d.starts_with("0000:00:")
    }).and_then(|d| d.rsplit_once('.')).map(|(s, _)| s.to_string()));
    let Some(slot) = slot else { return vec![] };
    all.into_iter().filter(|d| d.rsplit_once('.').is_some_and(|(s, _)| s == slot)).collect()
}

#[derive(Default, Serialize, Deserialize)]
struct State { lease: Option<DeviceLease>, trouble: Option<String> }

/// What the machine has to do for the lease to be true.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next { Nothing, Give { bdf: String, domid: u32 }, Take { bdf: String } }

#[derive(Debug, Clone)]
pub struct Queue { dir: PathBuf }

impl Default for Queue { fn default() -> Self { Self::at(RUN) } }

fn now() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()) }

impl Queue {
    pub fn at(dir: impl Into<PathBuf>) -> Self { Queue { dir: dir.into() } }

    /// Nobody else changes it meanwhile.
    fn change<T>(&self, f: impl FnOnce(&mut State) -> T) -> std::io::Result<T> {
        std::fs::create_dir_all(&self.dir)?;
        let lock = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(self.dir.join("lock"))?;
        // SAFETY: our own descriptor; closing it unlocks.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 { return Err(std::io::Error::last_os_error()); }
        let mut s = self.read();
        let r = f(&mut s);
        let tmp = self.dir.join("state.new");
        std::fs::write(&tmp, serde_json::to_vec(&s)?)?;
        std::fs::rename(tmp, self.dir.join("state"))?;
        Ok(r)
    }

    fn read(&self) -> State {
        std::fs::read(self.dir.join("state")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    /// Ask for the card for about `secs`, which others are told. Not a limit.
    pub fn request(&self, domid: u32, owner: &str, secs: u64) -> Result<Acquire, String> {
        self.change(|s| {
            s.trouble = None;
            s.lease.get_or_insert_with(|| DeviceLease::new("gpu")).acquire(domid, owner, secs.min(LONGEST), now())
        }).map_err(|e| e.to_string())
    }

    /// Give it back, or stop waiting.
    pub fn release(&self, domid: u32) -> Result<Release, String> {
        self.change(|s| s.lease.as_mut().map_or(Release::NotPresent, |l| l.release(domid, now()))).map_err(|e| e.to_string())
    }

    /// The holder could not get it, and does not hold it any longer.
    pub fn failed(&self, domid: u32, why: &str) {
        let _ = self.change(|s| {
            if let Some(l) = &mut s.lease { l.release(domid, now()); }
            s.trouble = Some(why.into());
        });
    }

    pub fn status(&self) -> (Option<LeaseStatus>, Option<String>) {
        let s = self.read();
        (s.lease.map(|l| l.status(now())), s.trouble)
    }

    /// One step towards what the lease says. `has` is which guest has each of
    /// the card's functions now. Guests that are gone lose their place.
    pub fn next(&self, has: &[(String, Option<u32>)], alive: impl Fn(u32) -> bool) -> Next {
        let (status, _) = self.status();
        // A card given by hand is none of the queue's business.
        let Some(status) = status else { return Next::Nothing };
        let everyone = status.holder.iter().map(|h| h.domid).chain(status.queue.iter().map(|w| w.domid));
        for gone in everyone.filter(|d| !alive(*d)).collect::<Vec<_>>() { let _ = self.release(gone); }
        let holder = self.status().0.and_then(|s| s.holder).map(|h| h.domid);
        if let Some((bdf, _)) = has.iter().find(|(_, g)| g.is_some_and(|g| alive(g) && Some(g) != holder)) { return Next::Take { bdf: bdf.clone() }; }
        match (holder, has.iter().find(|(_, g)| g.is_none())) {
            (Some(domid), Some((bdf, _))) => Next::Give { bdf: bdf.clone(), domid },
            _ => Next::Nothing,
        }
    }
}

/// "12 of 60 minutes".
pub fn describe(s: &LeaseStatus) -> String {
    let m = |s: u64| s.div_ceil(60);
    let mut t = match &s.holder {
        None => "free".to_string(),
        Some(h) => format!("{} has it for {} of {} minutes{}", h.owner, m(h.held_secs), m(h.declared_secs), if h.overdue { ", overdue" } else { "" }),
    };
    for w in &s.queue { t += &format!("; {} waits, about {} minutes", w.owner, m(w.eta_secs)); }
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_card_is_the_one_without_the_panel() {
        let t = tempfile::tempdir().unwrap();
        for (d, class, boot) in [("0000:00:02.0", "0x030000", "1"), ("0000:01:00.0", "0x030000", "0"), ("0000:01:00.1", "0x040300", ""), ("0000:02:00.0", "0x010802", "")] {
            std::fs::create_dir_all(t.path().join(d)).unwrap();
            std::fs::write(t.path().join(d).join("class"), class).unwrap();
            std::fs::write(t.path().join(d).join("boot_vga"), boot).unwrap();
        }
        let choice = t.path().join("choice");
        assert_eq!(card(t.path(), &choice), ["0000:01:00.0", "0000:01:00.1"]);
        std::fs::write(&choice, "0000:02:00\n").unwrap();
        assert_eq!(card(t.path(), &choice), ["0000:02:00.0"]);
        assert!(card(&t.path().join("none"), &t.path().join("none")).is_empty());
    }

    #[test]
    fn guests_take_turns() {
        let t = tempfile::tempdir().unwrap();
        let q = Queue::at(t.path());
        let (a, b) = ("0000:01:00.0".to_string(), "0000:01:00.1".to_string());
        let has = |x, y| vec![(a.clone(), x), (b.clone(), y)];
        assert_eq!(q.next(&has(Some(9), None), |_| true), Next::Nothing, "given by hand");
        assert_eq!(q.request(3, "work", 600), Ok(Acquire::Granted));
        assert!(matches!(q.request(4, "games", 60), Ok(Acquire::Queued { position: 1, .. })));
        assert_eq!(q.next(&has(None, None), |_| true), Next::Give { bdf: a.clone(), domid: 3 });
        assert_eq!(q.next(&has(Some(3), None), |_| true), Next::Give { bdf: b.clone(), domid: 3 });
        assert_eq!(q.next(&has(Some(3), Some(3)), |_| true), Next::Nothing);
        q.release(3).unwrap();
        // All of it comes back before the next one gets any.
        assert_eq!(q.next(&has(Some(3), Some(3)), |_| true), Next::Take { bdf: a.clone() });
        assert_eq!(q.next(&has(None, Some(3)), |_| true), Next::Take { bdf: b.clone() });
        assert_eq!(q.next(&has(None, None), |_| true), Next::Give { bdf: a.clone(), domid: 4 });
        // The holder died.
        q.request(5, "late", 60).unwrap();
        assert_eq!(q.next(&has(Some(4), None), |d| d != 4), Next::Give { bdf: b.clone(), domid: 5 });
        q.failed(5, "no IOMMU");
        assert_eq!(q.status().1.as_deref(), Some("no IOMMU"));
        assert_eq!(q.next(&has(None, None), |_| true), Next::Nothing);
    }
}
