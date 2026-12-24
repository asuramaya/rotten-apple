//! Screen and keyboard drivers for the guest's early boot.
//!
//! The guest boots the host's own initrd, which was made for the laptop and
//! has none of the drivers for what dom0 offers. Without them a disk password
//! prompt can neither be seen nor answered. The host's initrd also boots bare
//! metal, so we do not touch it: the lift bakes this small archive into dom0,
//! and /init appends it to its own copy (the kernel unpacks initrds that are
//! strung together). A systemd unit in it loads the drivers.
//!
//! An initrd without systemd ignores the unit and boots as before.

/// In load order; dependencies are added.
pub const DRIVERS: [&str; 3] = ["xen-kbdfront", "drm_xen_front", "virtio-gpu"];

const DIR: &str = "usr/lib/rotten-apple/early";
const UNIT: &str = "etc/systemd/system/rotten-apple-early.service";
const UNIT_TEXT: &str = "\
[Unit]
Description=Screen and keyboard of the rotten-apple guest
DefaultDependencies=no
ConditionVirtualization=xen
Before=cryptsetup-pre.target sysinit.target

[Service]
Type=oneshot
RemainAfterExit=yes
TimeoutStartSec=20
ExecStart=-/bin/sh /usr/lib/rotten-apple/early/load.sh
";
// One that is loaded already, or that this guest has no device for, is fine.
const LOAD: &str = "for m in /usr/lib/rotten-apple/early/*.ko*; do insmod \"$m\" 2>/dev/null; done\nexit 0\n";

/// Where dom0 keeps the archive for guest kernel `kver`.
pub fn path_in_dom0(kver: &str) -> String {
    format!("usr/share/rotten-apple/guest-early-{kver}.cpio")
}

/// The archive, from module files (name, contents) in load order.
pub fn archive(modules: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut a = Cpio::default();
    let wants = "etc/systemd/system/sysinit.target.wants";
    a.dirs(DIR);
    a.dirs(wants);
    for (i, (name, data)) in modules.iter().enumerate() {
        a.entry(&format!("{DIR}/{i:02}-{name}"), 0o100644, data);
    }
    a.entry(&format!("{DIR}/load.sh"), 0o100644, LOAD.as_bytes());
    a.entry(UNIT, 0o100644, UNIT_TEXT.as_bytes());
    a.entry(&format!("{wants}/rotten-apple-early.service"), 0o120777, b"../rotten-apple-early.service");
    a.finish()
}

pub const POWER_IN_DOM0: &str = "usr/share/rotten-apple/guest-power.cpio";

/// An ACPI table that describes the laptop's batteries. The kernel takes
/// tables from an initrd, if they come before anything compressed: so this
/// goes in front of the guest's own. See guest_power.asl.
pub fn power_archive() -> Vec<u8> {
    let mut a = Cpio::default();
    a.dirs("kernel/firmware/acpi");
    a.entry("kernel/firmware/acpi/ra-power.aml", 0o100644, include_bytes!("guest_power.aml"));
    a.finish()
}

/// The "newc" format the kernel reads.
#[derive(Default)]
struct Cpio { out: Vec<u8>, inode: u32, made: std::collections::BTreeSet<String> }

impl Cpio {
    /// `path` and its parents, once each. They exist in the initrd already,
    /// with these same permissions.
    fn dirs(&mut self, path: &str) {
        for (i, _) in path.match_indices('/').chain([(path.len(), "")]) {
            if self.made.insert(path[..i].to_string()) { self.entry(&path[..i], 0o040755, &[]); }
        }
    }

    fn entry(&mut self, name: &str, mode: u32, data: &[u8]) {
        self.inode += 1;
        let links = if mode >> 12 == 4 { 2 } else { 1 };
        self.out.extend_from_slice(b"070701");
        for n in [self.inode, mode, 0, 0, links, 0, data.len() as u32, 0, 0, 0, 0, name.len() as u32 + 1, 0] {
            self.out.extend_from_slice(format!("{n:08X}").as_bytes());
        }
        self.out.extend_from_slice(name.as_bytes());
        self.out.push(0);
        self.pad();
        self.out.extend_from_slice(data);
        self.pad();
    }

    fn pad(&mut self) { self.out.resize(self.out.len().next_multiple_of(4), 0); }

    fn finish(mut self) -> Vec<u8> {
        self.inode = 0;
        self.entry("TRAILER!!!", 0, &[]);
        self.out.resize(self.out.len().next_multiple_of(512), 0);
        self.out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpio_itself_reads_the_archive() {
        use std::io::Write;
        let a = archive(&[("b.ko.zst".into(), vec![1, 2, 3]), ("a.ko".into(), vec![9; 1001])]);
        let Ok(mut c) = std::process::Command::new("cpio").args(["-tv", "--quiet"])
            .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn() else { return };
        c.stdin.take().unwrap().write_all(&a).unwrap();
        let out = c.wait_with_output().unwrap();
        let list = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(out.status.success(), "{list}");
        for want in ["early/00-b.ko.zst", "early/01-a.ko", "early/load.sh",
                     "sysinit.target.wants/rotten-apple-early.service -> ../rotten-apple-early.service"] {
            assert!(list.contains(want), "{want} in {list}");
        }
        assert_eq!(list.lines().filter(|l| l.ends_with(" usr")).count(), 1, "{list}");
    }
}
