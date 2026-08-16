//! Lift-specific probes — answers questions the bootstrapper needs
//! before it can rewrite the boot path and create the Ubuntu domU.
//!
//! Distinct from [`crate::Detection`] which is the general "where am I"
//! report; this one is "would lifting *this* machine work, and what does
//! the manifest for the resulting Ubuntu domU look like?"
//!
//! Probes:
//!   - root / boot partition device paths (for disk passthrough)
//!   - LUKS underneath / or /boot (kills pygrub if /boot is encrypted)
//!   - filesystem types (pygrub only handles ext{2,3,4} and vfat)
//!   - hibernation configuration (must be off before lift)
//!   - IOMMU groups + which group the GPU is in (passthrough planning)
//!   - GRUB flavor (UEFI vs BIOS, signed vs unsigned)

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone)]
pub struct LiftReadiness {
    /// Device backing `/`, e.g. `/dev/nvme0n1p2` or `/dev/mapper/cryptroot`.
    pub root_source: Option<String>,
    /// Device backing `/boot` if it has its own mount; `None` if /boot is
    /// part of /.
    pub boot_source: Option<String>,
    pub boot_separate: bool,
    pub root_on_luks: bool,
    pub boot_on_luks: bool,
    pub root_fs: Option<String>,
    pub boot_fs: Option<String>,
    /// True if `/sys/power/resume` is set to a real device. Means the
    /// system is configured to resume from hibernation; user must do a
    /// full poweroff (not hibernate) before lift.
    pub hibernation_configured: bool,
    pub resume_device: Option<String>,
    pub iommu_groups: Vec<IommuGroup>,
    /// IOMMU group containing the (or a) display controller.
    pub gpu_group: Option<u32>,
    pub grub_flavor: Vec<String>,
    pub warnings: Vec<String>,
    pub blockers: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct IommuGroup {
    pub id: u32,
    pub devices: Vec<PciDevice>,
}

#[derive(Debug, Clone)]
pub struct PciDevice {
    pub addr: String,
    /// Raw class code from sysfs, e.g. `0x030000` for VGA.
    pub class_hex: String,
    /// Human label for the class, e.g. "VGA / display".
    pub class_label: String,
    /// `vendor:device` in PCI-ID form, e.g. `8086:46a6`. None if sysfs
    /// is unreadable.
    pub vendor_device: Option<String>,
}

impl LiftReadiness {
    pub fn run() -> Self {
        let root_source = mount_source("/");
        let boot_source = mount_source("/boot");
        let boot_separate = boot_source.is_some() && boot_source != root_source;
        let effective_boot = if boot_separate { boot_source.clone() } else { root_source.clone() };

        let root_on_luks = root_source.as_deref().map(is_on_luks).unwrap_or(false);
        let boot_on_luks = effective_boot.as_deref().map(is_on_luks).unwrap_or(false);
        let root_fs = root_source.as_deref().and_then(fstype_of);
        let boot_fs = effective_boot.as_deref().and_then(fstype_of);

        let resume_device = read_resume_device();
        let hibernation_configured = resume_device.is_some();

        let iommu_groups = enumerate_iommu_groups();
        // 0x03xxxx = display controller class (VGA, 3D, other display)
        let gpu_group = iommu_groups.iter()
            .find(|g| g.devices.iter().any(|d| d.class_hex.starts_with("0x03")))
            .map(|g| g.id);

        let grub_flavor = detect_grub_flavor();

        let mut r = LiftReadiness {
            root_source, boot_source, boot_separate,
            root_on_luks, boot_on_luks,
            root_fs, boot_fs,
            hibernation_configured, resume_device,
            iommu_groups, gpu_group,
            grub_flavor,
            warnings: vec![], blockers: vec![],
        };
        r.classify();
        r
    }

    fn classify(&mut self) {
        if self.boot_on_luks {
            self.warnings.push(
                "/boot lives on LUKS; pygrub cannot read it. Lift must \
                 ship explicit kernel+initrd in dom0 instead of bootloader=pygrub.".into());
        }
        if self.root_on_luks {
            self.warnings.push(
                "/ lives on LUKS; the Ubuntu domU will prompt for the \
                 passphrase at boot the same way bare-metal does (in the \
                 domU console). No change to passthrough strategy.".into());
        }
        if let Some(fs) = &self.boot_fs
            && !matches!(fs.as_str(), "ext2" | "ext3" | "ext4" | "vfat")
        {
            self.warnings.push(format!(
                "/boot filesystem is {fs}; pygrub may not handle it. \
                 Prefer explicit kernel+initrd if uncertain."));
        }
        if self.hibernation_configured {
            self.warnings.push(
                "hibernation is configured (/sys/power/resume is set). \
                 Before lifting, do a full poweroff — NOT hibernate. A \
                 pending hibernation image would corrupt the FS when the \
                 lifted Ubuntu boots as a domU.".into());
        }
        if let Some(gpu_grp) = self.gpu_group {
            let group = self.iommu_groups.iter().find(|g| g.id == gpu_grp);
            if let Some(group) = group {
                for dev in &group.devices {
                    // 0x01 = mass storage controller
                    if dev.class_hex.starts_with("0x01") {
                        self.blockers.push(format!(
                            "GPU IOMMU group {gpu_grp} contains storage controller \
                             {} ({}). Passing the GPU to Ubuntu would also pass the \
                             disk; dom0 would lose its root.",
                            dev.addr, dev.class_label));
                    }
                    // 0x0c03 = USB controller
                    if dev.class_hex.starts_with("0x0c03") {
                        self.warnings.push(format!(
                            "GPU IOMMU group {gpu_grp} contains USB controller {} — \
                             all USB on that controller follows the GPU into Ubuntu \
                             (likely fine; dom0 is headless).", dev.addr));
                    }
                    // 0x02 = network controller
                    if dev.class_hex.starts_with("0x02") {
                        self.warnings.push(format!(
                            "GPU IOMMU group {gpu_grp} contains network device {} — \
                             dom0 loses that NIC. Ensure another NIC is available \
                             to dom0 or you'll lose remote access.", dev.addr));
                    }
                }
            }
        } else if !self.iommu_groups.is_empty() {
            self.warnings.push(
                "no display controller found in any IOMMU group. The \
                 Ubuntu domU will get virtual framebuffer only; no native \
                 graphics.".into());
        } else {
            self.warnings.push(
                "no IOMMU groups visible. Either IOMMU is disabled in \
                 firmware/cmdline, or this kernel doesn't expose them. \
                 GPU passthrough will not work until this is fixed.".into());
        }
        // Guest-kernel drift. Runs before anyone reboots, because dom0
        // cannot check it from the inside — the guest root is LUKS'd and
        // /init never sees /lib/modules.
        match probe_guest_kernel_staging() {
            s if s.is_blocker() => {
                if let Some(a) = s.advisory() { self.blockers.push(a); }
            }
            s => if let Some(a) = s.advisory() { self.warnings.push(a); },
        }
        if self.grub_flavor.is_empty() {
            // Only genuinely-nothing reaches here now. Name the firmware
            // mode so the reader knows which family SHOULD be present
            // rather than being sent to look for both.
            let want = if std::path::Path::new("/sys/firmware/efi").exists() {
                "this machine booted via UEFI, so expect a grub-efi-amd64* package"
            } else {
                "this machine booted via legacy BIOS, so expect a grub-pc* package"
            };
            self.warnings.push(format!(
                "no GRUB bootloader package detected — {want}. Lift installs \
                 grub-xen regardless, but a machine with no detectable \
                 bootloader may boot through something else entirely \
                 (systemd-boot, rEFInd, a vendor shim), and lift has not been \
                 exercised against those."));
        }
    }
}

// ---------------------------------------------------------------------------
// Probes

fn mount_source(mount: &str) -> Option<String> {
    let out = run_capture("findmnt", &["-no", "SOURCE", mount])?;
    let s = out.trim();
    if s.is_empty() { None } else { Some(s.to_string()) }
}

fn fstype_of(dev: &str) -> Option<String> {
    let out = run_capture("lsblk", &["-no", "FSTYPE", dev])?;
    let s = out.lines().next().unwrap_or("").trim();
    if s.is_empty() { None } else { Some(s.to_string()) }
}

/// `lsblk -s` walks the tree UPWARD from `dev` to its parents. If any
/// ancestor reports `crypto_LUKS`, this mount sits on encrypted storage.
fn is_on_luks(dev: &str) -> bool {
    let Some(out) = run_capture("lsblk", &["-sno", "FSTYPE", dev]) else { return false };
    out.lines().any(|l| l.trim() == "crypto_LUKS")
}

/// `/sys/power/resume` holds the dev_t of the configured resume device
/// (e.g. `"259:2"`). The kernel writes `"0:0"` (or empty) when none is
/// configured.
fn read_resume_device() -> Option<String> {
    let s = fs::read_to_string("/sys/power/resume").ok()?;
    let s = s.trim();
    if s.is_empty() || s == "0:0" { None } else { Some(s.to_string()) }
}

fn enumerate_iommu_groups() -> Vec<IommuGroup> {
    let dir = Path::new("/sys/kernel/iommu_groups");
    let Ok(entries) = fs::read_dir(dir) else { return vec![] };
    let mut groups: BTreeMap<u32, Vec<PciDevice>> = BTreeMap::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Ok(id) = name.to_string_lossy().parse::<u32>() else { continue };
        let dev_dir = entry.path().join("devices");
        let Ok(devs) = fs::read_dir(&dev_dir) else { continue };
        let mut list = vec![];
        for d in devs.flatten() {
            let addr = d.file_name().to_string_lossy().into_owned();
            let class_hex = read_first_line(
                &format!("/sys/bus/pci/devices/{addr}/class"))
                .unwrap_or_else(|| "0x000000".into());
            let class_label = pci_class_label(&class_hex);
            let vendor_device = read_pci_ids(&addr);
            list.push(PciDevice { addr, class_hex, class_label, vendor_device });
        }
        list.sort_by(|a, b| a.addr.cmp(&b.addr));
        groups.insert(id, list);
    }
    groups.into_iter().map(|(id, devices)| IommuGroup { id, devices }).collect()
}

fn read_first_line(path: &str) -> Option<String> {
    let s = fs::read_to_string(path).ok()?;
    Some(s.lines().next().unwrap_or("").trim().to_string())
}

fn read_pci_ids(addr: &str) -> Option<String> {
    let v = read_first_line(&format!("/sys/bus/pci/devices/{addr}/vendor"))?;
    let d = read_first_line(&format!("/sys/bus/pci/devices/{addr}/device"))?;
    Some(format!("{}:{}",
        v.trim_start_matches("0x"),
        d.trim_start_matches("0x")))
}

/// PCI class is `0xCCSSPP` — class / subclass / programming interface.
/// We translate the well-known ones; everything else falls back to a
/// coarse top-byte label.
fn pci_class_label(class_hex: &str) -> String {
    let cs = class_hex.trim_start_matches("0x");
    let top: String = cs.chars().take(2).collect();
    let mid: String = cs.chars().take(4).collect();
    let label = match (top.as_str(), mid.as_str()) {
        (_, "0100") => "SCSI controller",
        (_, "0101") => "IDE controller",
        (_, "0104") => "RAID controller",
        (_, "0106") => "SATA controller",
        (_, "0108") => "NVMe controller",
        (_, "0200") => "Ethernet controller",
        (_, "0280") => "Wi-Fi / wireless",
        (_, "0300") => "VGA / display",
        (_, "0302") => "3D / GPU",
        (_, "0403") => "Audio device",
        (_, "0604") => "PCI bridge",
        (_, "0c03") => "USB controller",
        (_, "0c05") => "SMBus",
        (_, "0c80") => "Serial bus",
        ("01", _)   => "storage controller",
        ("02", _)   => "network controller",
        ("03", _)   => "display controller",
        ("0c", _)   => "serial-bus controller",
        _           => "device",
    };
    label.to_string()
}

/// What the guest kernel staging will actually do at the next ThinDom0
/// boot, decided from `/boot` and `/lib/modules` before anyone reboots.
///
/// `/init` stages the guest's kernel by dom0's OWN `uname -r`, on the
/// reasoning that the lift bundled dom0 from a kernel the host was running,
/// so its modules must be on the guest root. That reasoning decays: apt
/// autoremoves old kernel IMAGES on its own schedule, and after a couple of
/// updates the version dom0 asks for is simply gone from `/boot`. `/init`
/// then falls back to the bare `vmlinuz` symlink — which works, silently,
/// right up until the symlink points at a kernel whose modules were purged,
/// at which point the guest dies in early boot with root/module errors and
/// nothing on screen explains why.
///
/// dom0 cannot check this itself: the guest root is LUKS-encrypted and
/// `/init` never unlocks it, so it cannot see `/lib/modules` at all. Bare
/// metal can, which is why this check lives here — on the one side that
/// has both halves in view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuestKernelStaging {
    /// The exact version dom0 will ask for is present. Nothing to say.
    ExactMatch { version: String },
    /// dom0's version is gone; the symlink fallback will be used and its
    /// target has modules, so the guest boots.
    FallbackUsable { wanted: String, fallback: String },
    /// The fallback target has NO module tree. The guest will not boot.
    FallbackBroken { wanted: String, fallback: String },
    /// Could not determine — never a blocker, since guessing wrong here
    /// would block a boot that was going to be fine.
    Unknown,
}

/// Decide the staging outcome. Pure over already-gathered facts so every
/// branch is testable without a `/boot`.
///
/// `dom0_version` is what dom0 will ask for (None when unreadable — it is
/// a root-owned file). `boot_versions` are the `vmlinuz-*` present.
/// `symlink_target` is what bare `vmlinuz` resolves to. `module_trees` are
/// the directories under `/lib/modules`.
pub fn classify_guest_kernel_staging(
    dom0_version: Option<&str>,
    boot_versions: &[String],
    symlink_target: Option<&str>,
    module_trees: &[String],
) -> GuestKernelStaging {
    let Some(want) = dom0_version else { return GuestKernelStaging::Unknown };
    if boot_versions.iter().any(|v| v == want) {
        return GuestKernelStaging::ExactMatch { version: want.to_string() };
    }
    let Some(fb) = symlink_target else { return GuestKernelStaging::Unknown };
    if module_trees.iter().any(|m| m == fb) {
        GuestKernelStaging::FallbackUsable {
            wanted: want.to_string(), fallback: fb.to_string() }
    } else {
        GuestKernelStaging::FallbackBroken {
            wanted: want.to_string(), fallback: fb.to_string() }
    }
}

impl GuestKernelStaging {
    /// The line a human reads before deciding to reboot. `None` when there
    /// is nothing worth saying.
    pub fn advisory(&self) -> Option<String> {
        match self {
            Self::ExactMatch { .. } | Self::Unknown => None,
            Self::FallbackUsable { wanted, fallback } => Some(format!(
                "guest kernel drift: dom0 was built against {wanted}, which apt has \
                 since removed from /boot. /init will fall back to the bare vmlinuz \
                 symlink ({fallback}), whose modules ARE present, so the guest will \
                 boot — on the fallback path rather than the intended one. A lift \
                 resyncs dom0 to the current kernel.")),
            Self::FallbackBroken { wanted, fallback } => Some(format!(
                "GUEST WILL NOT BOOT: dom0 was built against {wanted} (gone from \
                 /boot), and the fallback {fallback} has NO /lib/modules tree. The \
                 guest would die in early boot with root/module errors. Run a lift \
                 before booting ThinDom0."))
        }
    }
    /// A broken fallback is a blocker, not a warning — it is a guest that
    /// cannot boot, known in advance.
    pub fn is_blocker(&self) -> bool { matches!(self, Self::FallbackBroken { .. }) }
}

/// Gather the four facts and classify. Every probe degrades to `None`
/// rather than erroring: an unreadable fact must never block a boot.
fn probe_guest_kernel_staging() -> GuestKernelStaging {
    let versions_in = |dir: &str, prefix: &str| -> Vec<String> {
        std::fs::read_dir(dir).map(|rd| rd.flatten()
            .filter_map(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.strip_prefix(prefix).map(|s| s.to_string())
            })
            .collect()).unwrap_or_default()
    };
    let boot_versions = versions_in("/boot", "vmlinuz-");
    let module_trees: Vec<String> = std::fs::read_dir("/lib/modules")
        .map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned())
             .collect()).unwrap_or_default();
    let symlink_target = std::fs::canonicalize("/boot/vmlinuz").ok()
        .and_then(|p| p.file_name().map(|f| f.to_string_lossy().into_owned()))
        .and_then(|n| n.strip_prefix("vmlinuz-").map(|s| s.to_string()));

    // dom0's own staged kernel carries its version as a bzImage string.
    // Root-owned, so this is often None when run as the user — hence
    // Unknown rather than an error.
    let dom0_version = read_bzimage_version(std::path::Path::new("/boot/rotten-apple/vmlinuz"));

    classify_guest_kernel_staging(
        dom0_version.as_deref(), &boot_versions,
        symlink_target.as_deref(), &module_trees)
}

/// Pull `x.y.z-N-flavour` out of a bzImage's version string. The version
/// lives near the setup header, so a bounded read is enough and we never
/// pull a 17 MB kernel into memory.
pub fn parse_bzimage_version(head: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(head);
    let start = text.find(char::is_numeric)?;
    let cand: String = text[start..].chars()
        .take_while(|c| c.is_alphanumeric() || *c == '.' || *c == '-')
        .collect();
    // Must look like a kernel release: digits, dots, then a -N-name tail.
    (cand.contains('.') && cand.contains('-') && cand.len() >= 5).then_some(cand)
}

fn read_bzimage_version(p: &std::path::Path) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(p).ok()?;
    // setup_header's kernel_version field holds an offset (from 0x200)
    // to the NUL-terminated version string.
    let mut off = [0u8; 2];
    f.seek(SeekFrom::Start(0x20e)).ok()?;
    f.read_exact(&mut off).ok()?;
    let at = 0x200 + u16::from_le_bytes(off) as u64;
    let mut buf = [0u8; 128];
    f.seek(SeekFrom::Start(at)).ok()?;
    let n = f.read(&mut buf).ok()?;
    parse_bzimage_version(&buf[..n])
}

/// Bootloader FAMILIES, matched by prefix rather than by exact name.
///
/// An exact-name allowlist was silently wrong on the very machine this
/// project is developed on. It listed `grub-efi-amd64` and
/// `grub-efi-amd64-signed` but NOT `grub-efi-amd64-unsigned`, which is
/// what a non-Secure-Boot install actually gets — so the report said "no
/// GRUB package detected" on a machine that plainly boots GRUB, and then
/// advised the operator to go find out which grub-* they boot through.
/// Advice generated by the very code that failed to look properly.
///
/// Families, not names: Debian/Ubuntu spell these `grub-pc`,
/// `grub-efi-amd64` and `grub-efi-arm64`, each with `-bin`, `-signed` and
/// `-unsigned` variants, and that set grows over time. Prefix-matching on
/// a `-` boundary catches every variant, including ones that do not exist
/// yet — which is the point, since the next stranger's machine is the one
/// we cannot enumerate in advance.
const GRUB_FAMILIES: [&str; 3] = ["grub-pc", "grub-efi-amd64", "grub-efi-arm64"];

/// Does `pkg` belong to `family` — exactly, or as a `-`-suffixed variant?
/// The boundary check is what stops `grub-pc` from claiming a
/// hypothetical `grub-pcsomething`.
fn in_grub_family(pkg: &str, family: &str) -> bool {
    pkg == family
        || (pkg.len() > family.len()
            && pkg.starts_with(family)
            && pkg.as_bytes()[family.len()] == b'-')
}

/// Installed bootloader packages, parsed from `dpkg -l` text. Split from
/// the command invocation so it is testable against real dpkg output.
///
/// `grub-xen-*` is deliberately EXCLUDED: rotten-apple installs those
/// itself, so counting them would let our own footprint answer the
/// question "what does this machine boot through today?"
pub fn parse_grub_flavor(dpkg_output: &str) -> Vec<String> {
    let mut found = vec![];
    for line in dpkg_output.lines() {
        if !line.starts_with("ii") { continue }
        let pkg = line.split_whitespace().nth(1).unwrap_or("");
        // dpkg prints `name:arch` for multi-arch packages.
        let name = pkg.split(':').next().unwrap_or(pkg);
        if name.starts_with("grub-xen") { continue }
        if GRUB_FAMILIES.iter().any(|f| in_grub_family(name, f)) {
            found.push(name.to_string());
        }
    }
    found.sort();
    found.dedup();
    found
}

fn detect_grub_flavor() -> Vec<String> {
    let Some(out) = run_capture("dpkg", &["-l"]) else { return vec![] };
    parse_grub_flavor(&out)
}

fn run_capture(cmd: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(cmd).args(args).output().ok()?;
    if !out.status.success() { return None }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

// ---------------------------------------------------------------------------
// Tests

#[cfg(test)]
mod guest_kernel_staging_tests {
    use super::*;

    fn v(s: &[&str]) -> Vec<String> { s.iter().map(|x| x.to_string()).collect() }

    #[test]
    fn this_machines_real_state_is_a_usable_fallback() {
        // Verbatim, 2026-08-16: dom0 staged 7.0.0-27 on Jul 20; apt has
        // since removed that IMAGE from /boot (the module tree survives),
        // and the bare symlink points at -29 whose modules are present.
        let s = classify_guest_kernel_staging(
            Some("7.0.0-27-generic"),
            &v(&["6.17.0-29-generic", "7.0.0-28-generic", "7.0.0-29-generic"]),
            Some("7.0.0-29-generic"),
            &v(&["6.17.0-22-generic", "6.17.0-29-generic", "7.0.0-15-generic",
                 "7.0.0-22-generic", "7.0.0-27-generic", "7.0.0-28-generic",
                 "7.0.0-29-generic"]));
        assert!(matches!(s, GuestKernelStaging::FallbackUsable { .. }), "{s:?}");
        assert!(!s.is_blocker(), "a usable fallback must not block a boot that will work");
        let a = s.advisory().unwrap();
        assert!(a.contains("7.0.0-27") && a.contains("7.0.0-29"), "{a}");
        assert!(a.contains("will boot"), "must say plainly that it works: {a}");
    }

    #[test]
    fn a_fallback_with_no_modules_is_a_blocker_known_in_advance() {
        // The failure this whole check exists to catch BEFORE a reboot:
        // the guest dies in early boot and the screen explains nothing.
        let s = classify_guest_kernel_staging(
            Some("7.0.0-27-generic"),
            &v(&["7.0.0-29-generic"]),
            Some("7.0.0-29-generic"),
            &v(&["7.0.0-27-generic"]));   // modules for -29 purged
        assert!(s.is_blocker());
        let a = s.advisory().unwrap();
        assert!(a.contains("WILL NOT BOOT"), "{a}");
        assert!(a.contains("Run a lift"), "must name the fix: {a}");
    }

    #[test]
    fn an_exact_match_says_nothing_at_all() {
        let s = classify_guest_kernel_staging(
            Some("7.0.0-29-generic"), &v(&["7.0.0-29-generic"]),
            Some("7.0.0-29-generic"), &v(&["7.0.0-29-generic"]));
        assert_eq!(s, GuestKernelStaging::ExactMatch { version: "7.0.0-29-generic".into() });
        assert!(s.advisory().is_none(), "a healthy machine must stay quiet");
    }

    #[test]
    fn unreadable_facts_never_block() {
        // dom0's vmlinuz is root-owned; lift-readiness usually runs as the
        // user. Guessing wrong here would block a boot that was fine.
        for s in [classify_guest_kernel_staging(None, &[], None, &[]),
                  classify_guest_kernel_staging(Some("x"), &[], None, &[])] {
            assert_eq!(s, GuestKernelStaging::Unknown);
            assert!(!s.is_blocker());
            assert!(s.advisory().is_none());
        }
    }
}

#[cfg(test)]
mod grub_family_tests {
    use super::*;

    /// Verbatim from THIS machine's `dpkg -l`, 2026-08-16 — the case the
    /// old exact-name allowlist missed.
    const REAL_DPKG: &str = "\
ii  grub-efi-amd64-unsigned              2.14-2ubuntu1     amd64  GRand Unified Bootloader, version 2 (EFI-AMD64 version)
ii  grub-xen-bin                         2.14-2ubuntu2     amd64  GRand Unified Bootloader, version 2 (Xen binaries)
ii  grub-xen-host                        2.14-2ubuntu2     amd64  GRand Unified Bootloader, version 2 (Xen host version)
ii  linux-image-generic                  7.0.0.29.29       amd64  Generic Linux kernel image
";

    #[test]
    fn the_unsigned_efi_variant_is_found_this_is_the_bug_that_was_here() {
        let f = parse_grub_flavor(REAL_DPKG);
        assert_eq!(f, vec!["grub-efi-amd64-unsigned"],
                   "a non-Secure-Boot install must not read as 'no GRUB detected'");
    }

    #[test]
    fn our_own_grub_xen_never_counts_as_the_machines_bootloader() {
        // Otherwise rotten-apple's own footprint answers the question
        // "what does this machine boot through today?"
        assert!(!parse_grub_flavor(REAL_DPKG).iter().any(|p| p.contains("xen")));
    }

    #[test]
    fn every_real_variant_in_the_wild_matches_its_family() {
        for pkg in ["grub-pc", "grub-pc-bin", "grub-efi-amd64",
                    "grub-efi-amd64-bin", "grub-efi-amd64-signed",
                    "grub-efi-amd64-unsigned", "grub-efi-arm64",
                    "grub-efi-arm64-signed"] {
            let line = format!("ii  {pkg}  2.14  amd64  desc\n");
            assert_eq!(parse_grub_flavor(&line), vec![pkg.to_string()], "{pkg}");
        }
    }

    #[test]
    fn the_family_boundary_stops_a_prefix_from_over_claiming() {
        assert!(in_grub_family("grub-pc", "grub-pc"));
        assert!(in_grub_family("grub-pc-bin", "grub-pc"));
        assert!(!in_grub_family("grub-pcsomething", "grub-pc"),
                "a '-' boundary is required, not a bare prefix");
        assert!(!in_grub_family("grub-common", "grub-pc"));
    }

    #[test]
    fn multi_arch_names_are_stripped_of_their_arch_suffix() {
        assert_eq!(parse_grub_flavor("ii  grub-efi-amd64:amd64  2.14  amd64  d\n"),
                   vec!["grub-efi-amd64"]);
    }

    #[test]
    fn non_installed_packages_are_ignored() {
        // `rc` = removed-but-config-remains. Counting it would report a
        // bootloader this machine cannot actually boot through.
        assert!(parse_grub_flavor("rc  grub-pc  2.14  amd64  d\n").is_empty());
    }

    #[test]
    fn this_machines_real_bootloader_is_detected_live() {
        // The regression that started this: the report said "(none
        // detected)" on a machine that plainly boots GRUB.
        let f = detect_grub_flavor();
        if std::path::Path::new("/usr/bin/dpkg").exists() {
            println!("\n  live grub flavor: {f:?}\n");
            assert!(!f.is_empty(), "dpkg is present but no bootloader family matched");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lift_readiness_runs_without_panic() {
        let _ = LiftReadiness::run();
    }

    #[test]
    fn classify_blocks_when_storage_in_gpu_group() {
        let mut r = baseline();
        r.iommu_groups = vec![IommuGroup {
            id: 1,
            devices: vec![
                PciDevice { addr: "0000:00:02.0".into(), class_hex: "0x030000".into(),
                            class_label: "VGA / display".into(), vendor_device: None },
                PciDevice { addr: "0000:00:1f.2".into(), class_hex: "0x010601".into(),
                            class_label: "SATA controller".into(), vendor_device: None },
            ],
        }];
        r.gpu_group = Some(1);
        r.classify();
        assert!(r.blockers.iter().any(|b| b.contains("storage controller")),
                "blockers: {:?}", r.blockers);
    }

    #[test]
    fn classify_warns_on_luks_boot() {
        let mut r = baseline();
        r.boot_on_luks = true;
        r.classify();
        assert!(r.warnings.iter().any(|w| w.contains("pygrub cannot read")));
    }

    #[test]
    fn classify_warns_on_hibernation() {
        let mut r = baseline();
        r.hibernation_configured = true;
        r.classify();
        assert!(r.warnings.iter().any(|w| w.contains("hibernation")));
    }

    #[test]
    fn classify_warns_on_usb_in_gpu_group() {
        let mut r = baseline();
        r.iommu_groups = vec![IommuGroup {
            id: 2,
            devices: vec![
                PciDevice { addr: "0000:00:02.0".into(), class_hex: "0x030000".into(),
                            class_label: "VGA / display".into(), vendor_device: None },
                PciDevice { addr: "0000:00:14.0".into(), class_hex: "0x0c0330".into(),
                            class_label: "USB controller".into(), vendor_device: None },
            ],
        }];
        r.gpu_group = Some(2);
        r.classify();
        assert!(r.warnings.iter().any(|w| w.contains("USB controller")),
                "warnings: {:?}", r.warnings);
        assert!(r.blockers.is_empty(), "USB in GPU group should be a warning, not blocker");
    }

    #[test]
    fn classify_warns_on_no_iommu_at_all() {
        let mut r = baseline();
        r.iommu_groups = vec![];
        r.gpu_group = None;
        r.classify();
        assert!(r.warnings.iter().any(|w| w.contains("no IOMMU groups")));
    }

    #[test]
    fn pci_class_label_recognises_common_classes() {
        assert_eq!(pci_class_label("0x030000"), "VGA / display");
        assert_eq!(pci_class_label("0x0c0330"), "USB controller");
        assert_eq!(pci_class_label("0x010802"), "NVMe controller");
        assert_eq!(pci_class_label("0x010601"), "SATA controller");
        assert_eq!(pci_class_label("0x020000"), "Ethernet controller");
    }

    #[test]
    fn pci_class_label_falls_back_for_unknown() {
        assert_eq!(pci_class_label("0xff0000"), "device");
        assert_eq!(pci_class_label("0x019900"), "storage controller");
    }

    fn baseline() -> LiftReadiness {
        LiftReadiness {
            root_source: Some("/dev/nvme0n1p2".into()),
            boot_source: None,
            boot_separate: false,
            root_on_luks: false,
            boot_on_luks: false,
            root_fs: Some("ext4".into()),
            boot_fs: Some("ext4".into()),
            hibernation_configured: false,
            resume_device: None,
            iommu_groups: vec![],
            gpu_group: None,
            grub_flavor: vec!["grub-efi-amd64".into()],
            warnings: vec![], blockers: vec![],
        }
    }
}
