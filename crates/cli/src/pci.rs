//! `rotten-apple pci`: give a guest a PCI device while it runs, and take it
//! back. `rotten-apple passthrough` serves each one and says so in a file; the
//! guest reads in xenstore which it should have, and its side is [`follow`].

use rotten_apple_presenter::metal::RealXenStore;
use rotten_apple_presenter::XenStore as _;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const RUN: &str = "/run/rotten-apple/pci";
/// The slots the guest should have devices in, and those it says it has.
const WANTED: &str = "data/rotten-apple/pci";
const SEEN: &str = "data/rotten-apple/pci-seen";
const SLOTS: std::ops::RangeInclusive<u8> = 2..=6;
/// Shares its IOMMU group with the flash chip that holds the firmware.
const NEVER: [&str; 2] = ["0x0403", "0x0601"]; // sound, ISA bridge

#[derive(clap::Subcommand, Debug)]
pub enum Action {
    /// Which guest has which device.
    List,
    /// Give the function at BDF to a running guest.
    Give { bdf: String, domid: u32 },
    /// Take it back. The guest lets go of it first.
    Take {
        bdf: String,
        /// Even if the guest does not.
        #[arg(long)]
        force: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loan { pub bdf: String, pub domid: u32, pub slot: u8, pid: i32 }

fn parse(bdf: &str, text: &str) -> Option<Loan> {
    let mut w = text.split_whitespace();
    Some(Loan { bdf: bdf.into(), domid: w.next()?.parse().ok()?, slot: w.next()?.parse().ok()?, pid: w.next()?.parse().ok()? })
}

/// What is lent now. A server that died left its file behind.
pub fn loans_in(dir: &Path) -> Vec<Loan> {
    let mut v: Vec<Loan> = std::fs::read_dir(dir).into_iter().flatten().flatten().filter_map(|e| {
        let l = parse(e.file_name().to_str()?, &std::fs::read_to_string(e.path()).ok()?)?;
        Path::new(&format!("/proc/{}", l.pid)).exists().then_some(l)
    }).collect();
    v.sort_by(|a, b| a.bdf.cmp(&b.bdf));
    v
}

pub fn loans() -> Vec<Loan> { loans_in(Path::new(RUN)) }

fn slots(text: &str) -> BTreeSet<u8> { text.split_whitespace().filter_map(|s| s.parse().ok()).filter(|s| SLOTS.contains(s)).collect() }

fn node(domid: u32, what: &str) -> String { format!("/local/domain/{domid}/{what}") }

/// Tell the guest which slots to look in, but for `without`.
fn tell(xs: &mut RealXenStore, domid: u32, without: Option<u8>) -> Result<(), String> {
    let l: Vec<String> = loans().iter().filter(|l| l.domid == domid && Some(l.slot) != without).map(|l| l.slot.to_string()).collect();
    xs.write(&node(domid, WANTED), &l.join(" ")).map_err(|e| e.0)
}

/// The file of one device that is being served; it goes when that ends.
pub struct Served { file: PathBuf, domid: u32 }

impl Served {
    pub fn new(bdf: &str, domid: u32, slot: u8) -> Result<Served, String> {
        let file = Path::new(RUN).join(bdf);
        let write = || { std::fs::create_dir_all(RUN)?; std::fs::write(&file, format!("{domid} {slot} {}\n", std::process::id())) };
        write().map_err(|e: std::io::Error| format!("{}: {e}", file.display()))?;
        let s = Served { file, domid };
        s.tell()?;
        Ok(s)
    }

    fn tell(&self) -> Result<(), String> { RealXenStore::open().map_err(|e| e.0).and_then(|mut xs| tell(&mut xs, self.domid, None)) }
}

impl Drop for Served {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.file);
        let _ = self.tell(); // the guest may be gone
    }
}

pub fn give(bdf: &str, domid: u32) -> Result<(), String> {
    let bdf = bdf.parse::<rotten_apple_devmodel::pthost::Bdf>()?.to_string();
    let class = std::fs::read_to_string(format!("/sys/bus/pci/devices/{bdf}/class")).map_err(|e| format!("{bdf}: {e}"))?;
    if NEVER.iter().any(|c| class.starts_with(c)) && bdf.starts_with("0000:00:") { return Err(format!("{bdf} stays with dom0: it is tied to the firmware's flash chip")); }
    let all = loans();
    if let Some(l) = all.iter().find(|l| l.bdf == bdf) {
        return if l.domid == domid { Ok(()) } else { Err(format!("guest {} has {bdf}", l.domid)) };
    }
    let slot = SLOTS.into_iter().find(|s| !all.iter().any(|l| l.domid == domid && l.slot == *s)).ok_or("the guest has five devices already")?;
    match rotten_apple_cockpit::attach_pci_function(domid, &bdf, slot) {
        Ok(true) => Ok(()),
        Ok(false) => Err(format!("could not give {bdf} to guest {domid}; see passthrough.log. A guest that is to be lent devices needs need_iommu = true in its profile")),
        Err(e) => Err(format!("{bdf}: {e}")),
    }
}

pub fn take(bdf: &str, force: bool) -> Result<(), String> {
    let bdf = bdf.parse::<rotten_apple_devmodel::pthost::Bdf>()?.to_string();
    let l = loans().into_iter().find(|l| l.bdf == bdf).ok_or_else(|| format!("{bdf} is not lent"))?;
    let mut xs = RealXenStore::open().map_err(|e| e.0)?;
    let has = |xs: &RealXenStore| xs.read(&node(l.domid, SEEN)).is_none_or(|t| slots(&t).contains(&l.slot));
    let alive = |xs: &RealXenStore| xs.read(&node(l.domid, "name")).is_some();
    tell(&mut xs, l.domid, Some(l.slot))?;
    // A driver may take a while to let go, and one in use may never.
    let since = Instant::now();
    while has(&xs) && alive(&xs) && since.elapsed() < Duration::from_secs(20) { std::thread::sleep(Duration::from_millis(200)); }
    if has(&xs) && alive(&xs) && !force {
        tell(&mut xs, l.domid, None)?;
        return Err(format!("guest {} does not let go of {bdf}: something there still uses it", l.domid));
    }
    // SAFETY: a signal to the server of this device.
    unsafe { libc::kill(l.pid, libc::SIGTERM) };
    let since = Instant::now();
    while loans().contains(&l) {
        if since.elapsed() > Duration::from_secs(5) { return Err(format!("{bdf}: its server does not end")); }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

pub fn run(a: Action) -> Result<(), String> {
    match a {
        Action::List => { for l in loans() { println!("{}  guest {}, there 00:0{}.0", l.bdf, l.domid, l.slot); } Ok(()) }
        Action::Give { bdf, domid } => give(&bdf, domid),
        Action::Take { bdf, force } => take(&bdf, force),
    }
}

/// In the guest, for ever: have the devices dom0 says, and no others in those
/// slots. dom0 waits for our word before it takes one away.
pub fn follow() {
    let Ok(mut xs) = RealXenStore::open() else { return };
    let mut said = None;
    loop {
        if let Some(text) = xs.read(WANTED) {
            let seen = step(Path::new("/sys/bus/pci"), &slots(&text));
            let seen: Vec<String> = seen.iter().map(u8::to_string).collect();
            let seen = seen.join(" ");
            if said.as_ref() != Some(&seen) && xs.write(SEEN, &seen).is_ok() { said = Some(seen); }
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn step(bus: &Path, wanted: &BTreeSet<u8>) -> BTreeSet<u8> {
    let at = |s: u8| bus.join(format!("devices/0000:00:{s:02x}.0"));
    let has = || SLOTS.into_iter().filter(|s| at(*s).exists()).collect::<BTreeSet<u8>>();
    let now = has();
    for s in now.difference(wanted) { let _ = std::fs::write(at(*s).join("remove"), "1"); }
    if wanted.difference(&now).next().is_some() { let _ = std::fs::write(bus.join("rescan"), "1"); }
    has()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_guest_looks_for_new_devices_and_drops_old_ones() {
        let d = std::env::temp_dir().join(format!("ra-pci-{}", std::process::id()));
        let dev = |s: &str| d.join("devices").join(s);
        for s in ["0000:00:03.0", "0000:00:08.0"] { std::fs::create_dir_all(dev(s)).unwrap(); }
        assert_eq!(step(&d, &slots("3")), slots("3"));
        assert!(!d.join("rescan").exists() && !dev("0000:00:03.0").join("remove").exists());
        step(&d, &slots("4 9 x"));
        assert!(d.join("rescan").exists() && dev("0000:00:03.0").join("remove").exists());
        assert!(!dev("0000:00:08.0").join("remove").exists(), "the USB controller is not one of these");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_dead_server_lends_nothing() {
        let d = std::env::temp_dir().join(format!("ra-pciloans-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("0000:01:00.0"), format!("3 2 {}\n", std::process::id())).unwrap();
        std::fs::write(d.join("0000:01:00.1"), "3 3 2147483646\n").unwrap();
        std::fs::write(d.join("junk"), "").unwrap();
        let l = loans_in(&d);
        assert_eq!((l.len(), l[0].bdf.as_str(), l[0].domid, l[0].slot), (1, "0000:01:00.0", 3, 2));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
