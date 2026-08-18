//! Host inspection.
//!
//! Reads the things the bootstrapper and orchestrator need to know:
//! distro, firmware, Secure Boot, CPU/RAM, IOMMU state, GPU drivers,
//! Xen package presence, GRUB default, /boot free space, initramfs.
//!
//! Returns a [`Detection`] with both raw fields and a `warnings` /
//! `blockers` list. The bootstrapper refuses to lift if `blockers` is
//! non-empty; otherwise it shows warnings and asks for confirmation.

use std::fs;
use std::path::Path;
use std::process::Command;

pub mod core_class;
pub mod gpu;
pub mod host_specs;
pub mod lift_readiness;
pub mod planner;
pub mod power;
pub mod telemetry;
pub mod topology;
pub use gpu::{GpuDevice, GpuRole, GpuVendor, LockReason, enumerate_gpus, is_resettable};
pub use host_specs::{HostSpecs, MemoryModule, GpuSpec};
pub use lift_readiness::{IommuGroup, LiftReadiness, PciDevice};
pub use planner::{Dom0Plan, DomUPlan, LiftPlan, plan};
pub use power::PowerState;
pub use topology::CpuTopology;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecureBoot {
    Enabled,
    Disabled,
    Unknown,
}

/// A three-state probe result, because **`bool` is where this bug lives.**
///
/// This file already contained the proof, in `read_secure_boot`: same author,
/// same helper, same failure mode — and it was correct, purely because its
/// return type had a third state. A failed `mokutil` yields
/// `SecureBoot::Unknown`, never `Disabled`, so a Secure-Boot-ON machine can
/// never read as OFF and get built an image that cannot boot.
///
/// Its `bool`-returning neighbours in the same file were not correct, and not
/// through carelessness: `-> bool` gives the author nowhere to put "I could
/// not tell", so the `else` arm has to lie. Two of them did — a failed
/// `lsmod` said "no NVIDIA driver", a failed `dpkg -l` said "Xen is not
/// installed" (ruling `60bc15db`'s shape).
///
/// So the fix is the type, not the discipline. Reach for this whenever a
/// probe can fail to answer, and never let `No` mean both "no" and "no idea".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tri {
    Yes,
    No,
    /// We could not find out. NEVER treat this as `No`.
    Unknown,
}

impl Tri {
    /// True only when we affirmatively established the fact. `Unknown` is
    /// deliberately not truthy — a caller that wants to act on uncertainty
    /// has to say so out loud with `is_unknown`.
    pub fn is_yes(self) -> bool {
        self == Tri::Yes
    }

    pub fn is_unknown(self) -> bool {
        self == Tri::Unknown
    }
}

impl std::fmt::Display for Tri {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Tri::Yes => "yes",
            Tri::No => "no",
            Tri::Unknown => "unknown",
        })
    }
}

impl std::fmt::Display for SecureBoot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            SecureBoot::Enabled  => "enabled",
            SecureBoot::Disabled => "disabled",
            SecureBoot::Unknown  => "unknown",
        })
    }
}

#[derive(Debug, Clone)]
pub struct Detection {
    pub distro_id: String,
    pub distro_version: String,
    pub kernel: String,
    pub arch: String,
    pub is_uefi: bool,
    pub secure_boot: SecureBoot,
    pub cpu_count: u32,
    pub mem_total_kb: u64,
    pub has_intel_iommu: bool,
    pub has_amd_iommu: bool,
    pub iommu_in_cmdline: bool,
    /// Is an NVIDIA display device physically present (PCI vendor 0x10de on
    /// a class-0x03 device)? The HARDWARE fact, and the one the preflight
    /// warning should key on — see `pci_has_nvidia_display`. This machine is
    /// hybrid Intel + NVIDIA, which is why the distinction is not academic.
    pub nvidia_present: Tri,
    /// Is NVIDIA's proprietary module loaded right now? The DRIVER fact.
    /// Refines the warning; does not gate it.
    pub nvidia_proprietary: Tri,
    pub xen_already_installed: Tri,
    /// Does the xen.efi we would install carry a signature table? Paired with
    /// `secure_boot` this is a pre-build BLOCKER: Secure Boot on plus an
    /// unsigned hypervisor means the boot entry gets refused by firmware.
    pub xen_efi_signed: Tri,
    pub running_under_xen: bool,
    pub grub_default_raw: Option<String>,
    pub boot_free_mb: u64,
    pub root_free_mb: u64,
    pub initramfs_path: Option<String>,
    pub initramfs_size_mb: u64,
    pub warnings: Vec<String>,
    pub blockers: Vec<String>,
}

impl Detection {
    /// Run all probes and produce a populated `Detection`. Pure-IO; safe
    /// to call from anywhere as a non-root user (some fields will simply
    /// be unknown/zero without privileges).
    pub fn run() -> Detection {
        let (distro_id, distro_version) = read_os_release();
        let (kernel, arch) = read_uname();
        let is_uefi = Path::new("/sys/firmware/efi").exists();
        let secure_boot = read_secure_boot();
        let cpu_count = num_cpus();
        let mem_total_kb = read_meminfo_total();
        let cmdline = fs::read_to_string("/proc/cmdline").unwrap_or_default();
        let has_intel_iommu = read_cpuinfo_contains("GenuineIntel");
        let has_amd_iommu = read_cpuinfo_contains("AuthenticAMD");
        let iommu_in_cmdline = cmdline.contains("intel_iommu=on")
            || cmdline.contains("amd_iommu=on")
            || cmdline.contains("iommu=pt");
        let nvidia_present = pci_has_nvidia_display();
        let nvidia_proprietary = lsmod_has_nvidia();
        let xen_already_installed = dpkg_has_xen_hypervisor();
        let xen_efi_signed = xen_efi_signed();
        let running_under_xen = Path::new("/proc/xen").is_dir() || cmdline.contains("xen");
        let grub_default_raw = read_grub_default();
        let boot_free_mb = df_free_mb("/boot");
        let root_free_mb = df_free_mb("/");
        let (initramfs_path, initramfs_size_mb) = find_initramfs(&kernel);

        let mut d = Detection {
            distro_id, distro_version, kernel, arch,
            is_uefi, secure_boot, cpu_count, mem_total_kb,
            has_intel_iommu, has_amd_iommu, iommu_in_cmdline,
            nvidia_present, nvidia_proprietary, xen_already_installed, xen_efi_signed,
            running_under_xen,
            grub_default_raw, boot_free_mb, root_free_mb,
            initramfs_path, initramfs_size_mb,
            warnings: vec![], blockers: vec![],
        };
        d.classify();
        d
    }

    /// Populate `warnings` and `blockers` from the raw fields. Pure
    /// function over `&mut self` — easy to test independently.
    fn classify(&mut self) {
        if self.arch != "x86_64" {
            self.blockers.push(format!(
                "unsupported architecture: {} (need x86_64)", self.arch));
        }
        if !matches!(self.distro_id.as_str(), "ubuntu" | "debian") {
            self.warnings.push(format!(
                "untested distro: {} {}", self.distro_id, self.distro_version));
        }
        // A BLOCKER, not a warning, and the wording matters. This said
        // "lift only tested on UEFI", which promises "might work, nobody has
        // tried". The truth is structural: dom0's permanent home is the ESP
        // (`thin_dom0_esp_state::mount_esp_state` is documented as exactly
        // that), and a legacy-BIOS install has no ESP at all. So the lift
        // cannot complete, and saying "untested" invites someone to spend a
        // multi-minute image build and a package download to discover it.
        //
        // BIOS SUPPORT IS NOW SETTLED AS OUT OF SCOPE, so this is no longer
        // an interim placeholder awaiting a design. Operator, 2026-08-17,
        // verbatim: "forget about bios we can call for requiring uefi boot."
        // Thread 2a80c1d9 (which had it IN charter and named the state-volume
        // relocation it would require) is closed WONT-DO. UEFI is a DECLARED
        // REQUIREMENT of rotten-apple, and this blocker is the place it is
        // enforced — keep it a refusal, and do not soften it back toward
        // "untested" on the theory that someone might want to try.
        //
        // The ruling also removes a collision worth remembering: relocating
        // dom0's state volume off the ESP would have fought task #9, which
        // seals that same volume as LUKS2 to the physical TPM. Dropping BIOS
        // lets the ESP home stand and leaves #9 a single-variable change.
        if !self.is_uefi {
            self.blockers.push(
                "legacy BIOS boot detected, and this lift requires UEFI: dom0's \
                 permanent home is a file on the EFI System Partition, which a \
                 BIOS install does not have. This is a structural requirement, \
                 not an untested path.".into());
        }
        // THE OLD TEXT WAS FACTUALLY FALSE IN BOTH HALVES, and it was the
        // sentence an operator would trust. It read: "Secure Boot is enabled;
        // Xen on Ubuntu is signed but MOK enrollment may be required on first
        // boot."
        //
        //   * "Xen on Ubuntu is signed" — measured false. `sbverify --list`
        //     on Ubuntu's own /boot/xen-4.20-amd64.efi reports "No signature
        //     table present". Same tool, same ESP: shimx64.efi reports
        //     "signature 1" (Microsoft UEFI CA) and grubx64.efi reports
        //     "signature 1" (Canonical). Ubuntu signs its shim chain and does
        //     NOT sign xen.efi.
        //   * "MOK enrollment may be required" — cannot help BY ITSELF. An
        //     unsigned binary has no signature for any key to validate, so
        //     enrolling keys forever changes nothing while the binary stays
        //     unsigned. The remedy named did not address the failure it
        //     half-anticipated. (This bullet ALSO once said enrollment "makes
        //     FIRMWARE trust" such binaries. It does not — MOK is shim's
        //     store; see 2e61b6e3 and the remedy comment further down.)
        //
        // Deliberately a WARNING and not a blocker, and the reason is
        // evidence rather than caution: this machine has a recorded
        // successful ThinDom0 boot with an unsigned xen.efi, so whether a
        // given firmware+GRUB combination actually refuses it is NOT
        // established. Blocking would refuse a configuration that may work.
        // The warning states what is measured and lets the operator judge.
        //
        // THE REMEDY ORDER IS DELIBERATE AND WAS INITIALLY WRONG. Local
        // signing was first, on the reasoning that this operator "already has
        // MOK keys enrolled, so the machinery is there". Measured: there is
        // exactly ONE enrolled MOK certificate and it is
        // "CN=Canonical Ltd. Master Certificate Authority", self-signed
        // (Issuer == Subject) — whose private key the operator obviously does
        // not hold, so it can sign nothing. /var/lib/shim-signed/mok is
        // EMPTY; /root/mok, /etc/ssl/mok and /var/lib/dkms do not exist.
        // There is no local key pair on this machine at all.
        //
        // What made it look otherwise is worth keeping, because it is a clean
        // conflation: nvidia's proprietary modules DO load under Secure Boot
        // here with no local key, because `modinfo nvidia` reports
        // "signer: Canonical Ltd. Kernel Module Signing" across four
        // linux-modules-nvidia-* packages. So the evidence read as "this
        // operator signs things locally" was actually "Canonical signs things
        // for this operator". ENROLLED-KEY PRESENCE IS NOT SIGNING
        // CAPABILITY.
        // THE BLOCKER, and it took an operator answer to justify it.
        //
        // Ptah proposed exactly this shape and Ra declined it, because this
        // machine had a RECORDED successful ThinDom0 boot with this same
        // unsigned xen.efi (task #15, boot #8) and blocking a configuration
        // that demonstrably works would be worse than the false warning it
        // replaced. That objection was correct on the evidence available and
        // WRONG on the missing variable: the operator has since answered
        // (obligation 4c29d0c0) — "last boot to xen was secure boot off, now
        // its on."
        //
        // So boot #8 never contradicted anything. It happened under Secure
        // Boot OFF, which is precisely the configuration where an unsigned
        // xen.efi loads fine, and the setting has since flipped. The next
        // ThinDom0 boot will very likely be refused by firmware.
        //
        // BOTH HALVES ARE REQUIRED and both are measurable before any build:
        // Secure Boot enabled AND the hypervisor we would install carrying no
        // signature table. Secure Boot alone must NOT block — a SIGNED
        // xen.efi whose key firmware or shim trusts is fine.
        // `xen_efi_signed == Unknown` must not block either: that is our own
        // inability to check (no sbverify, no /boot/xen-*.efi), and refusing
        // on it would refuse hosts that are fine. The warning below still
        // fires in that case.
        //
        // THE REMEDY TEXT BELOW WAS WRONG ONCE AND THE ERROR IS INSTRUCTIVE.
        // It listed THREE remedies, the third being "sign it" standalone, and
        // it explained MOK by saying enrollment "makes FIRMWARE trust binaries
        // signed by it". Both came from the same missing fact, found by Ptah
        // (decision 2e61b6e3): MOK IS SHIM'S TRUST STORE, NOT THE FIRMWARE'S.
        // Firmware consults `db` alone. Two consequences, and each kills one
        // of the old standalone remedies:
        //   * signing + MOK, loaded DIRECTLY by firmware  -> refused (no db entry)
        //   * chaining an UNSIGNED xen.efi through shim    -> refused (shim
        //     validates its own second stage; this shim carries MokList,
        //     MokListX, MokListTrusted and eight embedded Canonical certs,
        //     which is that trust store)
        // So "chain through shim" and "MOK-sign it" are two halves of ONE
        // remedy and were never independent. The conclusion held; the stated
        // reason was false, which is the failure mode where a reader who
        // trusts the reason picks a remedy that cannot work.
        if matches!(self.secure_boot, SecureBoot::Enabled) && self.xen_efi_signed == Tri::No {
            self.blockers.push(
                "SECURE BOOT IS ON AND THE HYPERVISOR IS UNSIGNED: `sbverify \
                 --list` reports no signature table on /boot/xen-*.efi, so \
                 the ThinDom0 boot entry will be refused. Lifting would build \
                 the whole image and write the ESP, and the entry still would \
                 not boot. Ubuntu signs its shim chain but does NOT sign \
                 xen.efi. THERE ARE EXACTLY TWO REMEDIES, and signing is not \
                 one of them by itself: (1) turn Secure Boot off for that \
                 boot; or (2) sign xen.efi with our own key AND enroll that \
                 key with `mokutil --import` AND load it through Ubuntu's \
                 signed shim — all three together, because MOK IS SHIM'S \
                 TRUST STORE AND NOT THE FIRMWARE'S. Firmware verifies only \
                 against `db` and knows nothing about MOK, so a MOK-signed \
                 xen.efi that firmware loads DIRECTLY is still refused; and \
                 shim validates whatever it loads as its second stage, so \
                 chaining an UNSIGNED xen.efi through shim is refused too. \
                 Remedy 2 costs a reboot with an interactive password at \
                 MokManager, and a re-sign after EVERY Xen package update, \
                 because apt replaces the binary unsigned and the lift copies \
                 it verbatim.".into());
        }
        // Only when the blocker did NOT already say all this. A blocker
        // followed by a near-duplicate warning ending "you can ignore this"
        // is worse than either alone — and that clause is precisely the
        // reasoning the operator's 4c29d0c0 answer invalidated, since the
        // prior successful boot turns out to have been under Secure Boot OFF.
        if matches!(self.secure_boot, SecureBoot::Enabled) && self.xen_efi_signed != Tri::No {
            let signed = match self.xen_efi_signed {
                Tri::Yes => "the xen.efi here DOES carry a signature table, so this \
                             is likely fine",
                _ => "and the xen.efi signature could NOT be checked (no sbverify, or \
                      no /boot/xen-*.efi yet) — check it by hand with \
                      `sbverify --list /boot/xen-*.efi` before spending a boot, \
                      because Ubuntu does not sign xen.efi and an unsigned one \
                      will be refused",
            };
            self.warnings.push(format!(
                "Secure Boot is ENABLED, {signed}. Note that MOK enrollment alone \
                 does not rescue an unsigned binary, and not for the reason it \
                 looks like: MOK is SHIM'S trust store, not the firmware's. \
                 Firmware verifies against `db` only, so signing plus MOK \
                 enrollment only helps when shim is the thing that loads \
                 xen.efi. Keep the bare-metal entry visible."));
        }
        if self.mem_total_kb > 0 && self.mem_total_kb < 16 * 1024 * 1024 {
            self.warnings.push(format!(
                "low RAM ({} MB); guests will be tight", self.mem_total_kb / 1024));
        }
        // Keyed on the CARD, not the module. The old check fired only when
        // `lsmod` showed nvidia loaded, which silently skipped the warning on
        // a machine that has the card with the module not yet loaded — and
        // that is exactly the machine that meets the problem later, in dom0,
        // having never been warned.
        if self.nvidia_present.is_yes() {
            let driver = match self.nvidia_proprietary {
                Tri::Yes => "the proprietary module is loaded now",
                Tri::No => "the proprietary module is not loaded right now, but \
                            dom0 may load it later",
                Tri::Unknown => "could not determine whether the proprietary \
                                 module is loaded",
            };
            self.warnings.push(format!(
                "NVIDIA display device present ({driver}); dom0 + nvidia.ko can \
                 have display issues — keep the bare-metal GRUB entry visible \
                 during first lift"));
        }
        if self.nvidia_present.is_unknown() {
            self.warnings.push(
                "could not enumerate PCI to check for an NVIDIA card; if this \
                 machine has one, dom0 + nvidia.ko can break the display".into());
        }
        if self.xen_already_installed.is_yes() && !self.running_under_xen {
            self.warnings.push(
                "Xen hypervisor packages already installed but not booted via \
                 Xen; lift will reuse them".into());
        }
        if self.xen_already_installed.is_unknown() {
            self.warnings.push(
                "could not run dpkg to check for Xen packages; the lift may try \
                 to install what is already there".into());
        }
        if self.running_under_xen {
            self.blockers.push(
                "system is already running under Xen; nothing to lift".into());
        }
        // /boot space — Xen install + initramfs regen needs ~80 MB worst case.
        if self.boot_free_mb < 128 {
            if self.boot_free_mb < 50 {
                self.blockers.push(format!(
                    "/boot has only {} MB free; need ≥128 MB. Free space first \
                     (e.g. apt autoremove old kernels).", self.boot_free_mb));
            } else {
                self.warnings.push(format!(
                    "/boot is tight ({} MB free); recommend ≥128 MB.",
                    self.boot_free_mb));
            }
        }
        if self.root_free_mb < 500 {
            self.warnings.push(format!(
                "/ has only {} MB free; apt may struggle. Recommend ≥1 GB.",
                self.root_free_mb));
        }
        if self.initramfs_path.is_none() {
            self.warnings.push(format!(
                "no initramfs found for kernel {}; backup step will be skipped \
                 (recovery from a broken initramfs would require USB live-media)",
                self.kernel));
        }
    }
}

// ---------------------------------------------------------------------------
// Probes (each one isolated; absence of a tool/file is non-fatal)

fn read_os_release() -> (String, String) {
    let text = fs::read_to_string("/etc/os-release").unwrap_or_default();
    let mut id = "unknown".to_string();
    let mut ver = "unknown".to_string();
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("ID=") {
            id = v.trim_matches('"').to_string();
        } else if let Some(v) = line.strip_prefix("VERSION_ID=") {
            ver = v.trim_matches('"').to_string();
        }
    }
    (id, ver)
}

fn read_uname() -> (String, String) {
    let kernel = run_capture("uname", &["-r"]).unwrap_or_default();
    let arch   = run_capture("uname", &["-m"]).unwrap_or_default();
    (kernel.trim().to_string(), arch.trim().to_string())
}

fn read_secure_boot() -> SecureBoot {
    let Some(out) = run_both_streams("mokutil", &["--sb-state"]) else {
        return SecureBoot::Unknown;
    };
    if out.contains("SecureBoot enabled")  { SecureBoot::Enabled }
    else if out.contains("SecureBoot disabled") { SecureBoot::Disabled }
    else { SecureBoot::Unknown }
}

fn num_cpus() -> u32 {
    std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1)
}

fn read_meminfo_total() -> u64 {
    let text = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            return rest.split_whitespace().next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
        }
    }
    0
}

fn read_cpuinfo_contains(needle: &str) -> bool {
    fs::read_to_string("/proc/cpuinfo")
        .map(|t| t.contains(needle))
        .unwrap_or(false)
}

/// Is there an NVIDIA card in this machine — a HARDWARE question, answered
/// from hardware.
///
/// `lsmod_has_nvidia` below answers a DRIVER question, and the two are not
/// the same. A machine with an NVIDIA card running `nouveau`, or where the
/// proprietary module has simply not loaded yet — post-install before
/// reboot, a blacklist, a DKMS build that failed against a new kernel — has
/// the card and no `nvidia` module. Asking `lsmod` about the hardware
/// therefore answers "no card" about a machine that has one.
///
/// WHICH DIRECTION THE MISTAKE RUNS is what makes it matter. The preflight
/// warning exists to say that dom0 plus `nvidia.ko` can break the display.
/// If the module is not loaded at lift time no warning is emitted — and
/// then dom0 loads it afterwards and the operator meets the problem having
/// never been told. The durable risk is the CARD being present, not the
/// module being loaded today.
///
/// PCI vendor `0x10de` on a class-0x03 (display) device is the truth, and it
/// needs no subprocess: deriving beats probing, the same reason
/// `boot_mode::detect_display_manager` asks systemd instead of guessing.
fn pci_has_nvidia_display() -> Tri {
    let Ok(entries) = fs::read_dir("/sys/bus/pci/devices") else {
        // Could not enumerate PCI at all. That is not "no card".
        return Tri::Unknown;
    };
    let mut read_any_class = false;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(class) = fs::read_to_string(path.join("class")) else { continue };
        read_any_class = true;
        // class reads like "0x030000"; 0x03 is the display base class.
        if !class.trim().starts_with("0x03") {
            continue;
        }
        if let Ok(vendor) = fs::read_to_string(path.join("vendor")) {
            if vendor.trim().eq_ignore_ascii_case("0x10de") {
                return Tri::Yes;
            }
        }
    }
    // An unreadable PCI tree is not evidence of absence.
    if read_any_class { Tri::No } else { Tri::Unknown }
}

/// Is NVIDIA's PROPRIETARY module loaded right now — a driver question, and
/// honestly three-state. `Unknown` when `lsmod` could not be run: this used
/// to return `false` there, which renders as "open / not loaded" and is a
/// claim we had not earned.
fn lsmod_has_nvidia() -> Tri {
    let Some(out) = run_capture("lsmod", &[]) else { return Tri::Unknown };
    let loaded = out.lines().any(|line| {
        let mod_name = line.split_whitespace().next().unwrap_or("");
        mod_name == "nvidia" || mod_name.starts_with("nvidia_")
    });
    if loaded { Tri::Yes } else { Tri::No }
}

/// Does the xen.efi we would install carry a signature table?
///
/// Answered by `sbverify --list`, which prints "No signature table present"
/// for an unsigned PE and "signature N" for a signed one. `Unknown` when
/// sbverify is absent or no /boot/xen-*.efi exists — and `Unknown` must NOT
/// block, because refusing on our own inability to check would refuse hosts
/// that are fine.
///
/// This exists because Ubuntu does NOT sign xen.efi. Measured on this host:
/// both /boot/xen-4.20-amd64.efi and the ESP copy report "No signature table
/// present", while shimx64.efi (Microsoft UEFI CA) and grubx64.efi (Canonical)
/// on the same ESP each report "signature 1".
fn xen_efi_signed() -> Tri {
    let Ok(entries) = fs::read_dir("/boot") else { return Tri::Unknown };
    let candidate = entries.flatten().map(|e| e.path()).find(|p| {
        p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("xen-") && n.ends_with(".efi"))
    });
    let Some(path) = candidate else { return Tri::Unknown };
    let Some(out) = run_both_streams("sbverify", &["--list", &path.to_string_lossy()]) else {
        return Tri::Unknown;
    };
    if out.contains("No signature table present") {
        Tri::No
    } else if out.contains("signature") {
        Tri::Yes
    } else {
        Tri::Unknown
    }
}

/// Are Xen hypervisor packages installed? `Unknown` when `dpkg -l` could not
/// be run — previously `false`, i.e. "Xen is not installed", which would
/// send the lift into an install attempt on no evidence at all.
fn dpkg_has_xen_hypervisor() -> Tri {
    let Some(out) = run_capture("dpkg", &["-l"]) else { return Tri::Unknown };
    // Match xen-system-* or xen-hypervisor-* (NOT grub-xen-* or libxen*).
    let found = out.lines().any(|line| {
        if !line.starts_with("ii") { return false; }
        let pkg = line.split_whitespace().nth(1).unwrap_or("");
        pkg.starts_with("xen-system-") || pkg.starts_with("xen-hypervisor-")
    });
    if found { Tri::Yes } else { Tri::No }
}

fn read_grub_default() -> Option<String> {
    let text = fs::read_to_string("/etc/default/grub").ok()?;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("GRUB_DEFAULT=") {
            return Some(v.to_string());
        }
    }
    None
}

fn df_free_mb(path: &str) -> u64 {
    // `df --output=avail -BM <path>` → "  Avail\n   250M\n"
    let Some(out) = run_capture("df", &["--output=avail", "-BM", path]) else {
        return 0;
    };
    out.lines().nth(1)
        .map(|l| l.trim().trim_end_matches('M').parse().unwrap_or(0))
        .unwrap_or(0)
}

fn find_initramfs(kernel: &str) -> (Option<String>, u64) {
    let candidate = format!("/boot/initrd.img-{kernel}");
    let p = Path::new(&candidate);
    if p.is_file() {
        let size_mb = fs::metadata(p).map(|m| m.len() / (1024 * 1024)).unwrap_or(0);
        (Some(candidate), size_mb)
    } else {
        (None, 0)
    }
}

// --- subprocess helpers ---

fn run_capture(cmd: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(cmd).args(args).output().ok()?;
    if !out.status.success() { return None; }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Some tools print to stderr (mokutil); merge both streams.
fn run_both_streams(cmd: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(cmd).args(args).output().ok()?;
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    Some(s)
}

// ---------------------------------------------------------------------------
// Tests

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detection_runs_on_host_without_panicking() {
        // Smoke test: must not panic on the host this runs on.
        let d = Detection::run();
        assert!(!d.kernel.is_empty(), "kernel string should be populated");
        assert!(!d.arch.is_empty(), "arch should be populated");
        assert!(d.cpu_count >= 1, "at least one CPU");
    }

    #[test]
    fn classify_reports_blocker_for_non_x86() {
        let mut d = make_baseline();
        d.arch = "aarch64".into();
        d.classify();
        assert!(d.blockers.iter().any(|b| b.contains("unsupported architecture")),
                "blockers: {:?}", d.blockers);
    }

    #[test]
    fn classify_blocks_when_running_under_xen() {
        let mut d = make_baseline();
        d.running_under_xen = true;
        d.classify();
        assert!(d.blockers.iter().any(|b| b.contains("already running under Xen")));
    }

    #[test]
    fn classify_blocks_on_tiny_boot_partition() {
        let mut d = make_baseline();
        d.boot_free_mb = 30;
        d.classify();
        assert!(d.blockers.iter().any(|b| b.contains("/boot has only")));
    }

    #[test]
    fn classify_warns_on_tight_boot_partition() {
        let mut d = make_baseline();
        d.boot_free_mb = 80; // between 50 and 128
        d.classify();
        assert!(d.warnings.iter().any(|w| w.contains("/boot is tight")));
        assert!(d.blockers.is_empty());
    }

    fn make_baseline() -> Detection {
        Detection {
            distro_id: "ubuntu".into(),
            distro_version: "25.10".into(),
            kernel: "6.17.0-22-generic".into(),
            arch: "x86_64".into(),
            is_uefi: true,
            secure_boot: SecureBoot::Disabled,
            cpu_count: 8,
            mem_total_kb: 64 * 1024 * 1024,
            has_intel_iommu: true,
            has_amd_iommu: false,
            iommu_in_cmdline: true,
            nvidia_present: Tri::No,
            nvidia_proprietary: Tri::No,
            xen_already_installed: Tri::No,
            xen_efi_signed: Tri::Unknown,
            running_under_xen: false,
            grub_default_raw: Some("0".into()),
            boot_free_mb: 1500,
            root_free_mb: 1_000_000,
            initramfs_path: Some("/boot/initrd.img-6.17.0-22-generic".into()),
            initramfs_size_mb: 41,
            warnings: vec![],
            blockers: vec![],
        }
    }
}
