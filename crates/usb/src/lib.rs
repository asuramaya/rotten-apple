//! Which USB device belongs to which guest.
//!
//! dom0 owns every device. It keeps those it needs itself (keyboards, network
//! cards, its own disks) and lends the others to guests, one guest each. A
//! loan is a file under [`RUN`], so that anything in dom0 can make, see and end
//! one; `rotten-apple usb DOMID` acts on those of its guest.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Write as _};
use std::os::fd::AsRawFd as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const RUN: &str = "/run/rotten-apple/usb";
/// Devices the user always wants in their desktop. Kept over restarts.
pub const ALWAYS: &str = "/var/lib/rotten-apple/usb-always";
pub const SYSFS: &str = "/sys/bus/usb/devices";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// The port, as in /sys/bus/usb/devices: "9-2.3.2".
    pub port: String,
    /// Different each time something is plugged in.
    pub number: String,
    /// Vendor, product and serial number.
    pub id: String,
    /// For people. The device's own words, made harmless.
    pub label: String,
    pub built_in: bool,
    /// Why dom0 keeps it, if it does.
    pub kept: Option<&'static str>,
}

fn attr(dir: &Path, name: &str) -> String {
    fs::read_to_string(dir.join(name)).unwrap_or_default().trim().to_string()
}

/// A stranger's device chose this text, and it goes on a screen and in logs.
fn tidy(s: &str) -> String {
    let s: String = s.chars().map(|c| if c == '_' { ' ' } else { c }).filter(|c| c.is_ascii_graphic() || *c == ' ').take(40).collect();
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn directories(dir: &Path) -> Vec<PathBuf> {
    // A link's file type is that of the link, so this never leaves the device.
    fs::read_dir(dir).into_iter().flatten().flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| e.path()).collect()
}

/// Directories called `name` anywhere below `dir`.
fn find(dir: &Path, name: &str, depth: u8, out: &mut Vec<PathBuf>) {
    if depth == 0 { return; }
    for d in directories(dir) {
        if d.file_name().is_some_and(|n| n == name) { out.push(d) } else { find(&d, name, depth - 1, out) }
    }
}

fn found(dir: &Path, name: &str) -> Vec<PathBuf> {
    let mut v = Vec::new();
    find(dir, name, 9, &mut v);
    v
}

/// What dom0 uses block devices for: mounts, and disks lent to guests.
#[derive(Default)]
pub struct InUse { mounts: String, lent_disks: Vec<String> }

impl InUse {
    pub fn now() -> Self {
        let lent = fs::read_dir("/sys/bus/xen-backend/devices").into_iter().flatten().flatten()
            .map(|e| attr(&e.path(), "physical_device")).filter(|s| !s.is_empty()).collect();
        InUse { mounts: fs::read_to_string("/proc/mounts").unwrap_or_default(), lent_disks: lent }
    }

    fn disk(&self, disk: &Path) -> bool {
        let parts = directories(disk);
        std::iter::once(disk.to_path_buf()).chain(parts.into_iter().filter(|p| p.join("partition").exists())).any(|p| {
            let node = format!("/dev/{} ", p.file_name().unwrap_or_default().to_string_lossy());
            // Xen writes these in hexadecimal, sysfs does not.
            let number = attr(&p, "dev").split_once(':').and_then(|(a, b)| Some(format!("{:x}:{:x}", a.parse::<u32>().ok()?, b.parse::<u32>().ok()?)));
            self.mounts.lines().any(|l| l.starts_with(&node))
                || number.is_some_and(|n| self.lent_disks.contains(&n))
                || fs::read_dir(p.join("holders")).is_ok_and(|mut h| h.next().is_some())
        })
    }
}

fn why_kept(dir: &Path, interfaces: &[[u8; 3]], used: &InUse) -> Option<&'static str> {
    let any = |f: fn(&[u8; 3]) -> bool| interfaces.iter().any(f);
    if attr(dir, "idVendor") == "1050" { return Some("security key"); }
    if any(|i| matches!(i, [3, 1, 1 | 2])) { return Some("keyboard or mouse"); }
    if interfaces.iter().all(|i| i[0] == 3) {
        // Not a game controller, but the buttons of a dock or monitor; or a
        // touchscreen, which belongs to the panel.
        if attr(dir, "removable") == "fixed" || found(dir, "input").is_empty() { return Some("part of the computer"); }
    }
    if any(|i| i[0] == 1) && !any(|i| i[0] == 14) { return Some("sound"); }
    if !found(dir, "net").is_empty() { return Some("network"); }
    if found(dir, "block").iter().flat_map(|b| directories(b)).any(|d| used.disk(&d)) { return Some("disk in use"); }
    None
}

fn kind(class: u8, interfaces: &[[u8; 3]]) -> &'static str {
    let has = |c| class == c || interfaces.iter().any(|i| i[0] == c);
    match () {
        _ if has(14) => "camera",
        _ if has(8) => "drive",
        _ if has(7) => "printer",
        _ if has(0xe0) => "wireless adapter",
        _ if has(6) => "phone or camera",
        _ if has(3) => "controller",
        _ => "device",
    }
}

/// Everything plugged in but the hubs.
pub fn inventory(sysfs: &Path, used: &InUse) -> Vec<Device> {
    let mut all: Vec<Device> = fs::read_dir(sysfs).into_iter().flatten().flatten().filter_map(|e| {
        let port = e.file_name().to_str()?.to_string();
        if port.contains(':') || port.starts_with("usb") { return None; }
        let dir = fs::canonicalize(e.path()).ok()?;
        let class = u8::from_str_radix(&attr(&dir, "bDeviceClass"), 16).ok()?;
        if class == 9 { return None; }
        let interfaces: Vec<[u8; 3]> = directories(&dir).iter().filter(|d| d.join("bInterfaceClass").exists()).map(|d| {
            ["bInterfaceClass", "bInterfaceSubClass", "bInterfaceProtocol"].map(|a| u8::from_str_radix(&attr(d, a), 16).unwrap_or(0))
        }).collect();
        let product = tidy(&attr(&dir, "product"));
        let kind = kind(class, &interfaces);
        Some(Device {
            number: format!("{}-{}", attr(&dir, "busnum"), attr(&dir, "devnum")),
            id: format!("{}:{}:{}", attr(&dir, "idVendor"), attr(&dir, "idProduct"), tidy(&attr(&dir, "serial")).replace(' ', "_")),
            label: if product.is_empty() { format!("USB {kind}") } else { format!("{product} ({kind})") },
            built_in: attr(&dir, "removable") == "fixed",
            // Until it is configured there is nothing to know, and nothing to lend.
            kept: if interfaces.is_empty() { Some("not ready") } else { why_kept(&dir, &interfaces, used) },
            port,
        })
    }).collect();
    all.sort_by(|a, b| a.port.cmp(&b.port));
    all
}

/// Loans, as files `<port>` with "domid number vendor" in them.
#[derive(Debug, Clone)]
pub struct Loans { dir: PathBuf, always: PathBuf }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loan { pub port: String, pub domid: u32, pub number: String, vendor: String }

impl Default for Loans {
    fn default() -> Self { Loans::at(RUN, ALWAYS) }
}

impl Loans {
    pub fn at(dir: impl Into<PathBuf>, always: impl Into<PathBuf>) -> Self { Loans { dir: dir.into(), always: always.into() } }

    fn sub(&self, name: &str) -> PathBuf { self.dir.join(name) }

    /// Say that this process serves devices to `domid`, for as long as the
    /// result lives. A guest's loans end with it.
    pub fn serve(&self, domid: u32) -> io::Result<fs::File> {
        for d in ["loans", "guests", "trouble"] { fs::create_dir_all(self.sub(d))?; }
        let f = fs::File::create(self.sub("guests").join(domid.to_string()))?;
        // SAFETY: a descriptor we own.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 { return Err(io::Error::last_os_error()); }
        for l in self.list().iter().filter(|l| l.domid == domid) { self.end(&l.port)?; }
        Ok(f)
    }

    pub fn served(&self, domid: u32) -> bool {
        let Ok(f) = fs::File::open(self.sub("guests").join(domid.to_string())) else { return false };
        // SAFETY: a descriptor we own; closing it gives the lock back.
        unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) != 0 }
    }

    /// Guests that can be lent something.
    pub fn guests(&self) -> Vec<u32> {
        let mut v: Vec<u32> = fs::read_dir(self.sub("guests")).into_iter().flatten().flatten()
            .filter_map(|e| e.file_name().to_str()?.parse().ok()).filter(|d| self.served(*d)).collect();
        v.sort_unstable();
        v
    }

    pub fn list(&self) -> Vec<Loan> {
        fs::read_dir(self.sub("loans")).into_iter().flatten().flatten().filter_map(|e| {
            let port = e.file_name().to_str()?.to_string();
            if port.contains(':') { return None; }
            let text = fs::read_to_string(e.path()).ok()?;
            let mut w = text.split_whitespace();
            Some(Loan { port, domid: w.next()?.parse().ok()?, number: w.next()?.into(), vendor: w.next()?.into() })
        }).collect()
    }

    pub fn holder(&self, port: &str) -> Option<u32> {
        self.list().into_iter().find(|l| l.port == port && self.served(l.domid)).map(|l| l.domid)
    }

    /// Lend `d`. From another guest it has to be taken back first.
    pub fn lend(&self, d: &Device, domid: u32) -> Result<(), String> {
        if let Some(why) = d.kept { return Err(format!("{} stays here: {why}", d.label)); }
        if !self.served(domid) { return Err(format!("guest {domid} cannot be lent USB devices")); }
        match self.holder(&d.port) {
            Some(h) if h != domid => return Err(format!("{} is lent to guest {h}", d.label)),
            Some(_) => return Ok(()),
            None => {}
        }
        // What a guest that is gone left behind.
        let write = || -> io::Result<()> {
            self.end(&d.port)?;
            let tmp = self.sub("loans").join(format!("{}:{}", d.port, std::process::id()));
            fs::write(&tmp, format!("{domid} {} {}\n", d.number, d.id.split(':').next().unwrap_or("")))?;
            // Unlike a rename, this fails if somebody else was first.
            let r = fs::hard_link(&tmp, self.sub("loans").join(&d.port));
            fs::remove_file(&tmp)?;
            r
        };
        write().map_err(|e| format!("{}: {e}", d.label))
    }

    pub fn end(&self, port: &str) -> io::Result<()> {
        // The name may come from outside; it is one file here or nothing.
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'-' | b'.')) || port.starts_with('.') {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        for d in ["loans", "trouble"] {
            match fs::remove_file(self.sub(d).join(port)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        Ok(())
    }

    /// Why a loan did not work out.
    pub fn trouble(&self, port: &str) -> Option<String> { fs::read_to_string(self.sub("trouble").join(port)).ok() }

    pub fn set_trouble(&self, port: &str, why: &str) { let _ = fs::write(self.sub("trouble").join(port), why); }

    pub fn is_always(&self, id: &str) -> bool { fs::read_to_string(&self.always).is_ok_and(|t| t.lines().any(|l| l == id)) }

    pub fn set_always(&self, id: &str) -> io::Result<()> {
        if self.is_always(id) { return Ok(()); }
        writeln!(fs::OpenOptions::new().create(true).append(true).open(&self.always)?, "{id}")
    }

    /// Plugged in and already asked about, by whichever desktop.
    fn seen(&self) -> Option<HashSet<String>> {
        Some(fs::read_to_string(self.sub("seen")).ok()?.lines().map(String::from).collect())
    }

    fn set_seen(&self, now: &HashSet<String>) {
        let mut v: Vec<&str> = now.iter().map(String::as_str).collect();
        v.sort_unstable();
        let _ = fs::write(self.sub("seen"), v.join("\n"));
    }
}

/// One guest's loans, for the program that carries them out.
pub struct Mine { loans: Loans, domid: u32, sysfs: PathBuf, gone: HashMap<String, Instant> }

impl Mine {
    pub fn new(loans: Loans, domid: u32) -> Self { Mine { loans, domid, sysfs: SYSFS.into(), gone: HashMap::new() } }

    /// Ports and device numbers of what the guest should have now.
    ///
    /// Some devices leave and come back as another: a phone that is switched
    /// to file transfer, a gadget that got its firmware. That is no reason to
    /// ask again, so a loan outlives its device a little.
    pub fn now(&mut self) -> Vec<(String, String)> {
        let mut v = Vec::new();
        for l in self.loans.list().into_iter().filter(|l| l.domid == self.domid) {
            let dir = self.sysfs.join(&l.port);
            let number = format!("{}-{}", attr(&dir, "busnum"), attr(&dir, "devnum"));
            if number == l.number {
                self.gone.remove(&l.port);
                v.push((l.port, l.number));
                continue;
            }
            let since = *self.gone.entry(l.port.clone()).or_insert_with(Instant::now);
            if since.elapsed() > Duration::from_secs(10) || number != "-" && attr(&dir, "idVendor") != l.vendor {
                self.gone.remove(&l.port);
                let _ = self.loans.end(&l.port);
            } else if number != "-" && !directories(&dir).is_empty() {
                let _ = fs::write(self.loans.sub("loans").join(&l.port), format!("{} {number} {}\n", l.domid, l.vendor));
            }
        }
        v.sort_unstable();
        v
    }
}

/// Decides what a desktop gets by itself, and what its user is asked about.
pub struct Watch { loans: Loans, domid: u32, fresh: HashMap<String, Instant>, pub asking: Option<(Device, Instant)> }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer { Yes, No, Always }

/// Long enough to read, short enough not to be in the way.
const PATIENCE: Duration = Duration::from_secs(20);
/// Until dom0's drivers have had a look, nobody knows what a device is.
const SETTLE: Duration = Duration::from_millis(1500);

impl Watch {
    pub fn new(loans: Loans, domid: u32) -> Self { Watch { loans, domid, fresh: HashMap::new(), asking: None } }

    /// Look at what is plugged in. Returns what happened, for the log.
    pub fn look(&mut self, devices: &[Device]) -> Vec<String> {
        if !self.loans.served(self.domid) { return vec![]; }
        let key = |d: &Device| format!("{}@{}", d.port, d.number);
        let present: HashSet<String> = devices.iter().map(key).collect();
        // The first desktop gets what was there before it, without questions.
        let (first, mut seen) = self.loans.seen().map_or((true, HashSet::new()), |s| (false, s));
        let before = seen.len();
        seen.retain(|s| present.contains(s));
        self.fresh.retain(|s, _| present.contains(s));
        if self.asking.as_ref().is_some_and(|(d, since)| !present.contains(&key(d)) || since.elapsed() > PATIENCE) { self.asking = None; }
        let mut said = Vec::new();
        let mut changed = first || seen.len() != before;
        for d in devices {
            if seen.contains(&key(d)) { continue; }
            let since = *self.fresh.entry(key(d)).or_insert_with(Instant::now);
            if !first && since.elapsed() < SETTLE { continue; }
            // One question at a time.
            let give = first || d.built_in || self.loans.is_always(&d.id);
            if d.kept.is_none() && self.loans.holder(&d.port).is_none() {
                if give {
                    said.push(self.loans.lend(d, self.domid).map_or_else(|e| e, |()| format!("gave {} to the desktop", d.label)));
                } else if self.asking.is_none() {
                    said.push(format!("asking about {}", d.label));
                    self.asking = Some((d.clone(), Instant::now()));
                } else {
                    continue;
                }
            }
            seen.insert(key(d));
            changed = true;
        }
        if changed { self.loans.set_seen(&seen); }
        said
    }

    pub fn answer(&mut self, a: Answer) -> Option<String> {
        let (d, _) = self.asking.take()?;
        if a == Answer::No { return Some(format!("{} stays out", d.label)); }
        if a == Answer::Always && let Err(e) = self.loans.set_always(&d.id) { return Some(format!("cannot remember {}: {e}", d.label)); }
        Some(self.loans.lend(&d, self.domid).map_or_else(|e| e, |()| format!("gave {} to the desktop", d.label)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Tmp(PathBuf);
    impl Tmp {
        fn new(name: &str) -> Self {
            let d = std::env::temp_dir().join(format!("ra-usb-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&d);
            fs::create_dir_all(&d).unwrap();
            Tmp(d)
        }
        fn put(&self, port: &str, files: &str, interfaces: &[&str]) {
            let d = self.0.join(port);
            fs::create_dir_all(&d).unwrap();
            for (k, v) in files.split(',').map(|f| f.split_once('=').unwrap()) { fs::write(d.join(k), v).unwrap(); }
            for (i, c) in interfaces.iter().enumerate() {
                let d = d.join(format!("{port}:1.{i}"));
                fs::create_dir_all(&d).unwrap();
                for (a, v) in ["bInterfaceClass", "bInterfaceSubClass", "bInterfaceProtocol"].iter().zip(c.split(' ')) { fs::write(d.join(a), v).unwrap(); }
            }
        }
        fn dir(&self, d: &str) { fs::create_dir_all(self.0.join(d)).unwrap(); }
        fn loans(&self) -> Loans { Loans::at(self.0.join("run"), self.0.join("always")) }
    }
    impl Drop for Tmp { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }

    fn device(port: &str, number: &str) -> Device {
        Device { port: port.into(), number: number.into(), id: format!("1234:{number}:"), label: port.into(), built_in: false, kept: None }
    }

    /// From a Dell laptop in its dock.
    #[test]
    fn dom0_keeps_what_it_needs() {
        let t = Tmp::new("rules");
        t.put("9-2.3", "bDeviceClass=09", &["09 00 02"]);
        t.put("1-4", "bDeviceClass=00,idVendor=1050", &["03 01 01", "0b 00 00"]);
        t.put("1-6", "bDeviceClass=ef,removable=fixed,product=Integrated_Webcam_HD", &["0e 01 00", "0e 02 00", "fe 01 01"]);
        t.put("1-9", "bDeviceClass=ef,removable=fixed", &["ff 00 00"]);
        t.put("1-10", "bDeviceClass=e0,removable=fixed", &["e0 01 01"]);
        t.put("9-2.3.1", "bDeviceClass=00", &["03 01 01", "03 01 02", "03 00 00"]);
        t.put("9-2.3.2", "bDeviceClass=00,product=Smart Tank 5100 series,idVendor=03f0,idProduct=5054,serial=A B", &["07 01 04", "ff 04 01"]);
        t.put("9-2.3.4", "bDeviceClass=00", &["01 01 00", "01 02 00"]);
        t.put("9-2.3.5", "bDeviceClass=00", &["03 00 00"]);
        t.put("10-2.4", "bDeviceClass=00", &["ff ff 00"]);
        t.dir("10-2.4/10-2.4:1.0/net/eth0");
        t.put("3-1", "bDeviceClass=00,product=Pad\u{1b}[2J", &["03 00 00"]);
        t.dir("3-1/3-1:1.0/0003:1/input/input9");
        for (p, disk) in [("3-2", "sda"), ("3-3", "sdb"), ("3-4", "sdc")] {
            t.put(p, "bDeviceClass=00", &["08 06 50"]);
            t.dir(&format!("{p}/{p}:1.0/host0/target0/0/block/{disk}/{disk}1"));
            fs::write(t.0.join(format!("{p}/{p}:1.0/host0/target0/0/block/{disk}/{disk}1/partition")), "1").unwrap();
        }
        fs::write(t.0.join("3-4/3-4:1.0/host0/target0/0/block/sdc/dev"), "8:32").unwrap();
        t.put("3-5", "bDeviceClass=00", &[]);
        let used = InUse { mounts: "/dev/sda1 /mnt ext4 rw 0 0\n/dev/sdb10 /x ext4\n".into(), lent_disks: vec!["8:20".into()] };
        let all = inventory(&t.0, &used);
        let kept: Vec<(&str, &str)> = all.iter().filter_map(|d| Some((d.port.as_str(), d.kept?))).collect();
        assert_eq!(kept, [("1-4", "security key"), ("10-2.4", "network"), ("3-2", "disk in use"), ("3-4", "disk in use"), ("3-5", "not ready"),
            ("9-2.3.1", "keyboard or mouse"), ("9-2.3.4", "sound"), ("9-2.3.5", "part of the computer")]);
        let free: Vec<(&str, bool)> = all.iter().filter(|d| d.kept.is_none()).map(|d| (d.label.as_str(), d.built_in)).collect();
        assert_eq!(free, [("USB wireless adapter", true), ("Integrated Webcam HD (camera)", true), ("USB device", true),
            ("Pad[2J (controller)", false), ("USB drive", false), ("Smart Tank 5100 series (printer)", false)]);
        assert_eq!(all.last().unwrap().port, "9-2.3.5");
        assert_eq!(all.iter().find(|d| d.port == "9-2.3.2").unwrap().id, "03f0:5054:A_B");
    }

    #[test]
    fn a_device_has_one_holder_and_a_loan_ends_with_its_guest() {
        let t = Tmp::new("loans");
        let l = t.loans();
        let d = device("1-2.3", "1-7");
        assert!(l.lend(&d, 4).is_err(), "nobody serves guest 4");
        let four = l.serve(4).unwrap();
        let _five = l.serve(5).unwrap();
        assert!(l.serve(4).is_err());
        assert_eq!(l.guests(), [4, 5]);
        l.lend(&d, 4).unwrap();
        l.lend(&d, 4).unwrap();
        assert!(l.lend(&d, 5).unwrap_err().contains("guest 4"));
        assert!(l.lend(&Device { kept: Some("network"), ..d.clone() }, 5).is_err());
        assert_eq!(l.holder("1-2.3"), Some(4));
        drop(four);
        assert_eq!((l.holder("1-2.3"), l.guests()), (None, vec![5]));
        l.lend(&d, 5).unwrap();
        l.end("1-2.3").unwrap();
        assert_eq!(l.list(), []);
        for bad in ["", "..", "../seen", "1-2:1.0", "a"] { assert!(l.end(bad).is_err(), "{bad}"); }
    }

    #[test]
    fn a_loan_survives_a_device_that_changes_itself() {
        let t = Tmp::new("mine");
        let l = t.loans();
        let _s = l.serve(1).unwrap();
        t.put("1-2", "busnum=1,devnum=7,idVendor=1234", &["ff 00 00"]);
        l.lend(&device("1-2", "1-7"), 1).unwrap();
        let mut m = Mine { sysfs: t.0.clone(), ..Mine::new(l.clone(), 1) };
        let is = |n: &str| vec![("1-2".to_string(), n.to_string())];
        assert_eq!(m.now(), is("1-7"));
        fs::rename(t.0.join("1-2"), t.0.join("away")).unwrap();
        assert_eq!(m.now(), []);
        t.put("1-2", "busnum=1,devnum=8,idVendor=1234", &["06 00 00"]);
        assert_eq!(m.now(), []);
        assert_eq!(m.now(), is("1-8"));
        t.put("1-2", "busnum=1,devnum=9,idVendor=9999", &[]);
        assert_eq!(m.now(), []);
        assert_eq!(l.list(), [], "somebody else's device in the same port");
        l.lend(&device("1-2", "1-7"), 1).unwrap();
        fs::remove_dir_all(t.0.join("1-2")).unwrap();
        m.now();
        *m.gone.get_mut("1-2").unwrap() -= Duration::from_secs(11);
        m.now();
        assert_eq!(l.list(), []);
    }

    #[test]
    fn asks_once_about_what_is_plugged_in_later() {
        let t = Tmp::new("watch");
        let l = t.loans();
        let mut w = Watch::new(l.clone(), 1);
        let old = device("1-1", "1-2");
        w.look(&[old.clone()]);
        assert_eq!(l.list(), [], "no controller, no loans");
        let _s = l.serve(1).unwrap();
        w.look(&[old.clone()]);
        assert_eq!((l.holder("1-1"), w.asking.is_none()), (Some(1), true), "it was there before");
        let settle = |w: &mut Watch| for t in w.fresh.values_mut() { *t -= SETTLE };
        let (new, third) = (device("1-2", "1-3"), device("1-3", "1-4"));
        let all = [old.clone(), new.clone(), third.clone()];
        w.look(&all);
        assert!(w.asking.is_none(), "not until it has settled");
        settle(&mut w);
        w.look(&all);
        assert_eq!(w.asking.as_ref().unwrap().0, new);
        w.look(&all);
        assert_eq!(w.answer(Answer::No).unwrap(), "1-2 stays out");
        w.look(&all);
        assert_eq!(w.asking.as_ref().unwrap().0, third, "the next in line");
        w.answer(Answer::Always);
        w.look(&all);
        assert_eq!((l.holder("1-2"), l.holder("1-3"), w.asking.is_none()), (None, Some(1), true));
        // Pulled and plugged in again: asked again, or given if always.
        l.end("1-3").unwrap();
        w.look(&[old.clone()]);
        let again = [old.clone(), device("1-2", "1-5"), Device { number: "1-6".into(), ..third.clone() }];
        w.look(&again);
        settle(&mut w);
        w.look(&again);
        assert_eq!((w.asking.as_ref().unwrap().0.port.as_str(), l.holder("1-3")), ("1-2", Some(1)));
        // Pulled while asking, or never answered.
        w.look(&[old.clone()]);
        assert!(w.asking.is_none());
        w.asking = Some((new.clone(), Instant::now() - PATIENCE - SETTLE));
        w.look(&all);
        assert!(w.asking.as_ref().is_none_or(|(_, s)| s.elapsed() < PATIENCE));
        // A second desktop does not start over.
        let _s = l.serve(2).unwrap();
        let mut second = Watch::new(l.clone(), 2);
        second.look(&again);
        assert!(l.list().iter().all(|l| l.domid == 1));
    }
}
