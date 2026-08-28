//! `preflight` — PROVE the way back before spending a boot.
//!
//! The operator's blocker on the Xen boot was never effort; it was risk:
//! "if it doesn't come back cleanly I lose my working environment"
//! (ruling dc45d1ed). Everything else on the board waits behind that, so
//! reducing the cost of being wrong is worth more than another feature.
//!
//! WHAT THE MEASUREMENT FOUND, and it is better than it feels: the Xen
//! boot is ALREADY a one-shot that self-reverts. Ubuntu is first in
//! BootOrder and the bootstrapper keeps it there on purpose
//! (`boot_order_with_entry_second`, Sacred Ubuntu — "an unattended reboot
//! must never land in Xen"). Nothing sets BootNext. Xen is reached only by
//! an explicit F12 selection, so a dom0 that hangs, panics or blacks the
//! screen is answered by holding the power button.
//!
//! THE ONE REAL FAILURE PATH IS THE SHARED ESP. dom0's persistent home is
//! `state.img` on the ESP, and dom0 WRITES there — to the same vfat that
//! holds Ubuntu's `shimx64.efi` and `grubx64.efi`. A crash mid-write, or a
//! full ESP, can damage the filesystem Ubuntu's own boot path lives on.
//! That is the only route from "Xen boot failed" to "cannot boot Ubuntu
//! either", and it is what the backup half of this exists for.
//!
//! Read-only except for the backup, which writes OUTSIDE the ESP.

use std::path::{Path, PathBuf};

/// How bad a single finding is. Composes as a MAXIMUM, like `bootcheck`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// The way back is proven for this check.
    Ok,
    /// Could not tell. NEVER folded into Ok — the whole point of a
    /// preflight is that an inability to verify is not a verification.
    Unknown,
    /// Proven, but degraded — worth knowing before you commit.
    Warn,
    /// The way back is NOT proven. Do not spend the boot.
    Refuse,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub severity: Severity,
    pub line: String,
}

#[derive(Debug, Clone)]
pub struct Verdict {
    pub findings: Vec<Finding>,
}

impl Verdict {
    pub fn severity(&self) -> Severity {
        self.findings.iter().map(|f| f.severity).max().unwrap_or(Severity::Unknown)
    }
    /// One line the operator can act on, derived from the worst finding.
    pub fn headline(&self) -> &'static str {
        match self.severity() {
            Severity::Ok => "CLEAR — the way back is proven. The Xen entry is a one-shot; \
                             a failed boot is answered by the power button.",
            Severity::Warn => "CLEAR WITH WARNINGS — the way back holds, but read the \
                              warnings before you commit.",
            Severity::Unknown => "UNPROVEN — something could not be checked. That is not \
                                  the same as a pass; decide deliberately.",
            Severity::Refuse => "DO NOT BOOT — the way back is not proven.",
        }
    }
}

/// Is the firmware's default boot entry something OTHER than ours?
///
/// This is the property that makes the Xen boot survivable: an unattended
/// reboot must land in Ubuntu. `order` is BootOrder's comma list, `ours`
/// the `Boot####` ids belonging to rotten-apple entries.
///
/// Pure so the rule is testable without NVRAM — the rule is the part worth
/// pinning, and it is one string comparison away from being wrong.
pub fn default_entry_is_not_ours(order: &str, ours: &[String]) -> Option<bool> {
    let first = order.split(',').map(str::trim).find(|s| !s.is_empty())?;
    Some(!ours.iter().any(|o| o.trim() == first))
}

/// `Boot####` ids for entries whose label marks them as ours.
pub fn our_boot_entry_ids(efibootmgr_output: &str, marker: &str) -> Vec<String> {
    efibootmgr_output.lines()
        .filter(|l| l.contains(marker))
        .filter_map(|l| {
            let rest = l.strip_prefix("Boot")?;
            let id: String = rest.chars().take(4).collect();
            (id.len() == 4 && id.chars().all(|c| c.is_ascii_hexdigit())).then_some(id)
        })
        .collect()
}

/// The files Ubuntu's own boot path depends on, relative to the ESP root.
///
/// Deliberately NOT a glob: these are named because losing any one of them
/// is what "cannot boot Ubuntu" actually means, and a glob would silently
/// start covering something else when the layout changes.
///
/// THE `EFI/BOOT/*` ENTRIES ARE NOT A SECOND ROUTE, and it is worth being
/// exact because the earlier wording implied they were. Measured here:
/// `EFI/BOOT/BOOTX64.EFI` is BYTE-IDENTICAL to `EFI/ubuntu/shimx64.efi`,
/// and there is no `grubx64.efi` beside it — so it is the firmware's
/// removable-media REPAIR path for a lost NVRAM entry, and it still ends
/// up loading `EFI/ubuntu/grubx64.efi`. Every rollback terminates at the
/// same file (ruling b36ed9b6).
///
/// So the internal disk offers ONE boot route reachable two ways, not two
/// routes. The genuine second layer is external rescue media — which is
/// why `rescue_media_verdict` exists and why its absence is a warning.
pub const UBUNTU_BOOT_FILES: &[&str] = &[
    "EFI/ubuntu/shimx64.efi",
    "EFI/ubuntu/grubx64.efi",
    "EFI/ubuntu/mmx64.efi",
    "EFI/ubuntu/BOOTX64.CSV",
    "EFI/ubuntu/grub.cfg",
    "EFI/BOOT/BOOTX64.EFI",
    "EFI/BOOT/fbx64.efi",
    "EFI/BOOT/mmx64.efi",
];

/// Bytes free on the ESP, and whether that is enough headroom for dom0 to
/// write its state without filling the filesystem Ubuntu boots from.
///
/// `None` = could not determine, which is `Unknown`, never `Ok`.
pub fn esp_headroom_verdict(free_bytes: Option<u64>, need_bytes: u64) -> Finding {
    match free_bytes {
        None => Finding {
            severity: Severity::Unknown,
            line: "ESP FREE SPACE UNKNOWN: could not stat the ESP filesystem. dom0 writes \
                   state.img to the same partition Ubuntu boots from, so a full ESP is the \
                   one way a failed Xen boot can take Ubuntu with it. Not verified is not \
                   the same as fine.".into(),
        },
        Some(free) if free < need_bytes => Finding {
            severity: Severity::Refuse,
            line: format!(
                "ESP TOO FULL: {} free, at least {} wanted. dom0's state.img lives on the \
                 SAME vfat as Ubuntu's shimx64.efi and grubx64.efi. Filling it mid-write is \
                 the only path I can find from \"Xen boot failed\" to \"cannot boot Ubuntu \
                 either\". Free space before booting.",
                human(free), human(need_bytes)),
        },
        Some(free) => Finding {
            severity: Severity::Ok,
            line: format!("ESP headroom {} free (want {}+) — dom0 has room to write \
                           state.img without crowding Ubuntu's boot files.",
                          human(free), human(need_bytes)),
        },
    }
}

fn human(b: u64) -> String {
    const M: u64 = 1024 * 1024;
    if b >= 1024 * M { format!("{:.1}G", b as f64 / (1024.0 * M as f64)) }
    else { format!("{}M", b / M) }
}

/// The boot-order finding, from the pure rule above.
pub fn boot_order_verdict(order: Option<&str>, ours: &[String]) -> Finding {
    let Some(order) = order else {
        return Finding {
            severity: Severity::Unknown,
            line: "BOOT ORDER UNKNOWN: efibootmgr gave no BootOrder. The property that \
                   makes this boot survivable is that the DEFAULT entry is not ours — an \
                   unattended reboot must land in Ubuntu. Unverified.".into(),
        };
    };
    match default_entry_is_not_ours(order, ours) {
        None => Finding {
            severity: Severity::Unknown,
            line: format!("BOOT ORDER UNREADABLE: {order:?} has no first entry to check."),
        },
        Some(true) => Finding {
            severity: Severity::Ok,
            line: format!(
                "ONE-SHOT CONFIRMED: BootOrder is {order} and the first entry is NOT ours. \
                 Xen is reached only by an explicit firmware boot-menu selection, and \
                 nothing sets BootNext — so a dom0 that hangs, panics or blacks the screen \
                 is answered by holding the power button. The next boot is Ubuntu."),
        },
        Some(false) => Finding {
            severity: Severity::Refuse,
            line: format!(
                "OURS IS THE DEFAULT ENTRY: BootOrder is {order} and it starts with one of \
                 ours. An unattended reboot would land in Xen, and a dom0 that fails to \
                 come up would do so on every subsequent boot. This violates the Sacred \
                 Ubuntu rule the bootstrapper enforces elsewhere. Fix with efibootmgr -o \
                 before booting."),
        },
    }
}

/// Presence/readability of Ubuntu's own boot files.
pub fn ubuntu_files_verdict(esp: &Path) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut missing_critical = Vec::new();
    for rel in UBUNTU_BOOT_FILES {
        let p = esp.join(rel);
        // shim and grub are the two whose absence IS "cannot boot Ubuntu".
        // The rest are recovery aids; note them, do not refuse over them.
        let critical = rel.ends_with("shimx64.efi") || rel.ends_with("grubx64.efi");
        match std::fs::metadata(&p) {
            Ok(m) if m.len() > 0 => {}
            _ if critical => missing_critical.push(*rel),
            _ => out.push(Finding {
                severity: Severity::Warn,
                line: format!("{rel} absent or empty. NOT a lost boot route — the \
                               EFI/BOOT/* files are a repair path for a forgotten NVRAM \
                               entry and still load EFI/ubuntu/grubx64.efi. What is lost \
                               is a way to REACH the one route, not the route."),
            }),
        }
    }
    if missing_critical.is_empty() {
        out.insert(0, Finding {
            severity: Severity::Ok,
            line: "Ubuntu's shim and grub are present and non-empty on the ESP — the \
                   default boot path is intact.".into(),
        });
    } else {
        out.insert(0, Finding {
            severity: Severity::Refuse,
            line: format!(
                "UBUNTU'S BOOT PATH IS ALREADY BROKEN: {} missing or empty. This is not a \
                 Xen risk, it is a present fact — the machine may not survive its NEXT \
                 reboot regardless of what you boot. Fix before anything else.",
                missing_critical.join(", ")),
        });
    }
    out
}

/// Where a backup of Ubuntu's boot files should live.
///
/// OUTSIDE the ESP, always. A backup on the filesystem it protects is not
/// a backup — the failure being guarded against is damage to that vfat.
pub fn backup_dir_for(state_dir: &Path, stamp: &str) -> PathBuf {
    state_dir.join("esp-backup").join(stamp)
}

/// Does this backup destination actually protect anything?
pub fn backup_destination_verdict(dest: &Path, esp: &Path) -> Finding {
    if dest.starts_with(esp) {
        return Finding {
            severity: Severity::Refuse,
            line: format!(
                "BACKUP DESTINATION IS ON THE ESP ({}): the failure this guards against is \
                 damage to that filesystem, so a copy living on it protects nothing.",
                dest.display()),
        };
    }
    Finding {
        severity: Severity::Ok,
        line: format!("Backup destination {} is off the ESP.", dest.display()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(v: &[&str]) -> Vec<String> { v.iter().map(|s| s.to_string()).collect() }

    #[test]
    fn this_machines_real_boot_order_is_a_one_shot() {
        // Verbatim from this laptop, 2026-08-27. Ubuntu is 0003; ours are
        // 0004 (native EFI) and 0006 (recovery).
        let order = "0003,0004,0006,0000,0002,0005,0001";
        assert_eq!(default_entry_is_not_ours(order, &ids(&["0004", "0006"])), Some(true));
    }

    #[test]
    fn ours_first_is_refused_however_many_of_ours_follow() {
        // The Sacred Ubuntu violation. Refusing here is the whole point:
        // an unattended reboot landing in a dom0 that cannot come up would
        // do so on EVERY subsequent boot, which is the actual trap.
        assert_eq!(default_entry_is_not_ours("0004,0003", &ids(&["0004"])), Some(false));
        assert_eq!(default_entry_is_not_ours("0006,0004,0003", &ids(&["0004", "0006"])),
                   Some(false));
    }

    #[test]
    fn an_unreadable_order_is_none_not_a_pass() {
        // "Could not tell" must never render as "the way back is proven".
        assert_eq!(default_entry_is_not_ours("", &ids(&["0004"])), None);
        assert_eq!(default_entry_is_not_ours("  ,  ", &ids(&["0004"])), None);
        assert_eq!(boot_order_verdict(None, &ids(&["0004"])).severity, Severity::Unknown);
    }

    #[test]
    fn whitespace_in_boot_order_does_not_defeat_the_comparison() {
        // firmware and efibootmgr both emit spacing variants; a false
        // "not ours" here would report a one-shot that is not one.
        assert_eq!(default_entry_is_not_ours(" 0004 , 0003 ", &ids(&[" 0004 "])),
                   Some(false));
    }

    #[test]
    fn our_ids_are_pulled_off_real_efibootmgr_lines() {
        let out = "\
BootOrder: 0003,0004,0006
Boot0003* Ubuntu\tHD(1,GPT,...)/\\EFI\\ubuntu\\shimx64.efi
Boot0004* rotten-apple Xen (native EFI)\tHD(1,GPT,...)/\\EFI\\xen\\xen.efi
Boot0006* rotten-apple Xen (recovery, no autostart)\tHD(1,GPT,...)/\\EFI\\xen\\xen.efi
";
        assert_eq!(our_boot_entry_ids(out, "rotten-apple"), ids(&["0004", "0006"]));
        // And the whole rule end to end against that text.
        let ours = our_boot_entry_ids(out, "rotten-apple");
        assert_eq!(boot_order_verdict(Some("0003,0004,0006"), &ours).severity, Severity::Ok);
    }

    #[test]
    fn a_full_esp_is_a_refusal_and_unknown_is_not() {
        const M: u64 = 1024 * 1024;
        assert_eq!(esp_headroom_verdict(Some(20 * M), 100 * M).severity, Severity::Refuse);
        assert_eq!(esp_headroom_verdict(Some(600 * M), 100 * M).severity, Severity::Ok);
        // The distinction that matters: unmeasured is not spacious.
        assert_eq!(esp_headroom_verdict(None, 100 * M).severity, Severity::Unknown);
    }

    #[test]
    fn a_backup_on_the_esp_protects_nothing_and_is_refused() {
        let esp = Path::new("/boot/efi");
        assert_eq!(backup_destination_verdict(
            &esp.join("rotten-apple/backup"), esp).severity, Severity::Refuse);
        assert_eq!(backup_destination_verdict(
            Path::new("/var/lib/rotten-apple/esp-backup/x"), esp).severity, Severity::Ok);
    }

    fn dev(name: &str, labels: &[&str], fstypes: &[&str]) -> RemovableDevice {
        RemovableDevice {
            name: name.into(),
            size_bytes: 233 * 1024 * 1024 * 1024,
            labels: labels.iter().map(|s| s.to_string()).collect(),
            fstypes: fstypes.iter().map(|s| s.to_string()).collect(),
        }
    }

    /// This machine's actual stick, 2026-08-27 — the operator offered it
    /// as "a usb that can be wiped".
    fn the_operators_stick() -> RemovableDevice {
        dev("sdb",
            &["Ubuntu-Server 26.04 amd64", "ESP", "", "writable"],
            &["iso9660", "vfat", "", "ext4"])
    }

    #[test]
    fn the_operators_stick_is_recognised_as_rescue_media() {
        let d = the_operators_stick();
        assert!(d.looks_bootable(), "iso9660 + an ESP-labelled vfat is bootable-shaped");
        assert!(d.has_writable_space(), "the 230G ext4 can hold a backup");
        assert_eq!(rescue_media_verdict(&[d]).severity, Severity::Ok);
    }

    #[test]
    fn wiping_it_would_destroy_the_thing_the_backup_is_for() {
        // THE POINT. "A USB that can be wiped" is offered before looking at
        // what is on it. Reformatting a bootable installer to store an ESP
        // backup trades away the only tool that can USE that backup.
        let why = wipe_would_destroy_rescue_capability(&the_operators_stick())
            .expect("must object to wiping a bootable stick");
        assert!(why.contains("bootable"), "{why}");
        // A genuinely blank stick raises no objection.
        assert_eq!(wipe_would_destroy_rescue_capability(&dev("sdc", &["MYSTICK"], &["vfat"])),
                   None);
    }

    #[test]
    fn a_plain_data_stick_is_a_warning_not_a_pass() {
        // It can hold a backup. It cannot repair an ESP you cannot boot.
        let v = rescue_media_verdict(&[dev("sdc", &["DATA"], &["exfat"])]);
        assert_eq!(v.severity, Severity::Warn);
        assert!(v.line.contains("NOT BOOTABLE"), "{}", v.line);
    }

    #[test]
    fn no_media_warns_and_never_refuses() {
        // Absent rescue media does NOT make the boot unsafe — the one-shot
        // property already covers a dom0 that will not come up. It changes
        // how bad the uncommon failure is. Refusing here would be crying
        // wolf on the check that has to stay credible.
        let v = rescue_media_verdict(&[]);
        assert_eq!(v.severity, Severity::Warn);
        assert!(v.line.contains("ESP"), "must name what it does not cover: {}", v.line);
    }

    #[test]
    fn an_esp_label_is_matched_case_insensitively_and_only_on_vfat() {
        assert!(dev("sdc", &["esp"], &["vfat"]).looks_bootable());
        assert!(dev("sdc", &["ESP"], &["vfat"]).looks_bootable());
        // An ext4 partition merely NAMED "ESP" is not a boot partition.
        assert!(!dev("sdc", &["ESP"], &["ext4"]).looks_bootable());
    }

    #[test]
    fn severity_composes_as_a_maximum_and_unknown_outranks_ok() {
        let v = Verdict { findings: vec![
            Finding { severity: Severity::Ok, line: "a".into() },
            Finding { severity: Severity::Unknown, line: "b".into() },
        ]};
        assert_eq!(v.severity(), Severity::Unknown);
        assert!(v.headline().starts_with("UNPROVEN"));

        let v = Verdict { findings: vec![
            Finding { severity: Severity::Warn, line: "a".into() },
            Finding { severity: Severity::Refuse, line: "b".into() },
        ]};
        assert_eq!(v.severity(), Severity::Refuse);
        assert!(v.headline().starts_with("DO NOT BOOT"));
    }

    #[test]
    fn an_empty_verdict_is_unknown_not_clear() {
        // Checking nothing must never read as passing.
        assert_eq!(Verdict { findings: vec![] }.severity(), Severity::Unknown);
    }
}

// ---------------------------------------------------------------------------
// Rescue media — the SECOND layer of the way back.
//
// BootOrder proves you can get back to Ubuntu when dom0 fails. It proves
// nothing about the case where the ESP ITSELF is damaged, because Ubuntu's
// shim and grub live on that same vfat. For that failure the way back is
// external: removable media you can boot and repair from.
//
// So a preflight that only checks BootOrder checks one layer of a
// two-layer question, and reports the stronger answer.

/// A removable block device as the preflight sees it. Deliberately plain
/// data so the RULE is testable without hardware.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovableDevice {
    /// Kernel name, e.g. `sdb`.
    pub name: String,
    pub size_bytes: u64,
    /// Filesystem labels found on it and its partitions, in order.
    pub labels: Vec<String>,
    /// Filesystem types found, in order.
    pub fstypes: Vec<String>,
}

impl RemovableDevice {
    /// Does this look like something you could BOOT to repair a machine?
    ///
    /// Two independent signals, either sufficient: an ISO9660 filesystem
    /// (an installer image written to the stick) or a vfat partition
    /// labelled ESP (a UEFI boot partition). Neither is proof it boots —
    /// only a boot proves that — so the wording never claims more.
    pub fn looks_bootable(&self) -> bool {
        self.fstypes.iter().any(|f| f == "iso9660")
            || self.labels.iter().zip(&self.fstypes)
                .any(|(l, f)| f == "vfat" && l.eq_ignore_ascii_case("esp"))
    }
    /// A writable filesystem big enough to hold a backup.
    pub fn has_writable_space(&self) -> bool {
        self.fstypes.iter().any(|f| matches!(f.as_str(), "ext2"|"ext3"|"ext4"|"exfat"|"ntfs"))
    }
}

/// The rescue-media finding.
///
/// NEVER a `Refuse`. Absent rescue media does not make the Xen boot unsafe
/// — the one-shot property already covers the common failure. It changes
/// how bad the UNCOMMON one is, and the operator should know which layer
/// they have.
pub fn rescue_media_verdict(devices: &[RemovableDevice]) -> Finding {
    let bootable: Vec<&RemovableDevice> =
        devices.iter().filter(|d| d.looks_bootable()).collect();
    if bootable.is_empty() {
        if devices.is_empty() {
            return Finding {
                severity: Severity::Warn,
                line: "NO REMOVABLE MEDIA PRESENT. The one-shot property covers a dom0 \
                       that fails to come up. It does NOT cover the ESP being damaged — \
                       Ubuntu's shim and grub live on the same vfat dom0 writes to, and \
                       repairing that needs something external to boot. Consider plugging \
                       in an installer stick before you take the boot.".into(),
            };
        }
        return Finding {
            severity: Severity::Warn,
            line: format!(
                "REMOVABLE MEDIA PRESENT BUT NOT BOOTABLE ({}). It can hold a backup, but \
                 it cannot repair an ESP you cannot boot from.",
                devices.iter().map(|d| d.name.clone()).collect::<Vec<_>>().join(", ")),
        };
    }
    let mut names = Vec::new();
    for d in &bootable {
        let space = if d.has_writable_space() { ", with writable space" } else { "" };
        let what = d.labels.iter().find(|l| !l.is_empty())
            .cloned().unwrap_or_else(|| "unlabelled".into());
        names.push(format!("/dev/{} ({}{})", d.name, what, space));
    }
    Finding {
        severity: Severity::Ok,
        line: format!(
            "RESCUE MEDIA PRESENT: {}. This is the SECOND layer of the way back — the one \
             that covers ESP damage, which BootOrder cannot. Leave it plugged in for the \
             boot. (Bootable by the look of it, not by proof; only a boot proves that.)",
            names.join("; ")),
    }
}

/// Would wiping this device destroy something more useful than the blank
/// space it would yield?
///
/// Asked because "a USB that can be wiped" is an offer made before looking
/// at what is on it. A bootable installer with free space is ALREADY the
/// rescue tool; reformatting it to store a backup trades the repair
/// environment for the thing you would repair with it.
pub fn wipe_would_destroy_rescue_capability(d: &RemovableDevice) -> Option<String> {
    d.looks_bootable().then(|| format!(
        "/dev/{} is bootable{}. Wiping it to make room would destroy the only thing that \
         can repair a damaged ESP, in order to store a file that exists to repair a \
         damaged ESP.",
        d.name,
        if d.has_writable_space() { " AND already has writable space" } else { "" }))
}

#[cfg(test)]
mod one_route_two_doors_tests {
    use super::*;

    #[test]
    fn the_fallback_path_is_a_door_not_a_route() {
        // MEASURED on this machine, and it corrects an implication in
        // this module's own earlier wording (ruling b36ed9b6):
        //   cmp EFI/BOOT/BOOTX64.EFI EFI/ubuntu/shimx64.efi -> identical
        //   ls EFI/BOOT/                                    -> no grubx64.efi
        // So the fallback is shim by another name and still loads
        // EFI/ubuntu/grubx64.efi. One route, two doors.
        //
        // Asserted as a property of the LIST rather than of the disk: both
        // spellings of shim are tracked, because losing either loses a
        // door, and grubx64.efi is tracked once because there is only one.
        let shims: Vec<_> = UBUNTU_BOOT_FILES.iter()
            .filter(|f| f.ends_with("shimx64.efi") || f.ends_with("BOOTX64.EFI"))
            .collect();
        assert_eq!(shims.len(), 2, "both doors must be tracked: {shims:?}");
        let grubs: Vec<_> = UBUNTU_BOOT_FILES.iter()
            .filter(|f| f.ends_with("grubx64.efi"))
            .collect();
        assert_eq!(grubs.len(), 1,
                   "there is exactly ONE grub and every route ends at it: {grubs:?}");
    }

    #[test]
    fn losing_a_door_is_a_warning_and_losing_the_route_is_not() {
        // shim and grub are critical; the EFI/BOOT copies are not, because
        // their absence costs a way to REACH the route rather than the
        // route. That asymmetry is the whole point of the split.
        let d = tempfile::tempdir().unwrap();
        for rel in ["EFI/ubuntu/shimx64.efi", "EFI/ubuntu/grubx64.efi"] {
            let p = d.path().join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, b"x").unwrap();
        }
        // EFI/BOOT/* deliberately absent.
        let v = ubuntu_files_verdict(d.path());
        assert!(v.iter().all(|f| f.severity != Severity::Refuse),
                "a missing repair door must not read as a broken boot path: {v:?}");
        assert!(v.iter().any(|f| f.severity == Severity::Warn));
    }
}
