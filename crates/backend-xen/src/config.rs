//! `libxl_domain_config` builder.
//!
//! Translates a hypervisor-agnostic [`Profile`] (plus a chosen
//! [`XenDomainMode`]) into a populated `libxl_domain_config` ready to
//! hand to `libxl_domain_create_new`.
//!
//! Two-layer split, so the field-by-field translation can be unit-tested
//! without real Xen:
//!
//!   1. [`DomainConfigPlan`] — a pure-Rust value capturing every decision
//!      we make from the profile + mode (name, mem, vcpus, disks, nics,
//!      bootloader). No FFI. Heavily tested.
//!   2. [`OwnedDomainConfig`] — the unsafe materialization of a plan into
//!      a real `libxl_domain_config`. Calls `libxl_*_init` for each
//!      sub-struct, `libc::strdup`s every C-string field (libxl frees on
//!      dispose), `libc::calloc`s device arrays. Drop calls
//!      `libxl_domain_config_dispose`, which iterates and frees
//!      everything we allocated. This layer cannot be tested without a
//!      live `libxl_ctx`.
//!
//! Disk strategy is whole-disk via the libxl `phy:` backend (xen-blkback
//! in dom0, xen-blkfront in the guest); the storage controller stays
//! with dom0 so multiple guests can share the same physical disk.
//! Bootloader for PVH/PV is `pygrub` (libxl reads kernel from the guest's
//! own /boot at start time, so apt kernel updates inside the guest stay
//! live).

use crate::compat;
use crate::ctx::map_rc;
use crate::mode::XenDomainMode;
use crate::sys;
use rotten_apple_backend::{BackendError, PciAddr, Result};
use rotten_apple_manifest::Profile;
use std::ffi::CString;
use std::mem::MaybeUninit;
use std::os::raw::c_char;
use std::ptr;

// ---------------------------------------------------------------------------
// Plan — pure Rust, fully testable

#[derive(Debug, Clone)]
pub struct DomainConfigPlan {
    pub name: String,
    pub mode: XenDomainMode,
    pub max_vcpus: u32,
    pub target_memkb: u64,
    pub max_memkb: u64,
    /// `Some("pygrub")` for PV / PVH (Linux); `None` for HVM (firmware boot)
    /// and for direct kernel boot (`kernel` set below).
    pub bootloader: Option<String>,
    /// Direct-boot payload (PV/PVH only): dom0-side paths libxl reads at
    /// domain build time, plus the guest kernel cmdline. Mutually
    /// exclusive with `bootloader` — ThinDom0 uses this because its
    /// busybox rootfs cannot run pygrub (no python).
    pub kernel: Option<String>,
    pub ramdisk: Option<String>,
    pub cmdline: Option<String>,
    pub disks: Vec<DiskPlan>,
    pub nics: Vec<NicPlan>,
    /// Optional display device model. Explicitly populated because ThinDom0
    /// needs a deterministic visible boot surface for "where did the LUKS
    /// prompt go?" debugging; relying on libxl defaults produced guests with
    /// no useful display wiring at all.
    pub display: DisplayPlan,
    /// PCI devices to passthrough at domain create time. Populated from
    /// the profile's `[gpu] mode = "passthrough" device = "<bdf>"` field.
    /// For each entry, `OwnedDomainConfig::new` allocates a
    /// `libxl_device_pci`, calls `libxl_device_pci_init`, sets
    /// domain/bus/dev/func, and parks it in `dc.pcidevs` so libxl
    /// attaches the device when `libxl_domain_create_new` runs.
    /// Pre-condition: dom0 must already have the device assignable
    /// (xen-pciback module loaded with `xen-pciback.hide=(bdf)` on the
    /// dom0 cmdline) — otherwise libxl errors with "device not
    /// assignable". Seeing that error in the wild means the bootstrapper
    /// missed wiring the cmdline.
    pub pci_devices: Vec<PciAddr>,
    /// It has, or may be lent while it runs, a device that writes to memory.
    pub iommu: bool,
    /// HVM firmware. `None` for PV/PVH, which have none.
    pub firmware: Option<HvmFirmware>,
}

/// Which firmware an HVM guest is built with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HvmFirmware {
    /// UEFI via OVMF. Required by any guest whose disk is partitioned GPT
    /// with an ESP — which is every Windows install since 2020.
    Ovmf,
    /// Legacy BIOS via SeaBIOS. The declared exception.
    Seabios,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskFormat {
    /// Raw block device or raw file. Source is treated byte-for-byte.
    Raw,
    /// qcow2 file — needs the qemu disk backend to interpret the
    /// copy-on-write metadata. Cloud images (Ubuntu, Debian) ship as
    /// qcow2; instance overlays we create are qcow2.
    Qcow2,
    /// vhd / vhdx — Hyper-V era disk format. Same backend as qcow2.
    Vhd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskBackend {
    /// `phy:` — raw block device handed to xen-blkback in dom0.
    /// Lowest overhead, but only works on real block devices, not files.
    Phy,
    /// `qdisk:` — qemu emulates the disk for the guest. Required for
    /// qcow2 / vhd / raw-file. ~80 MB extra dom0 RAM per HVM guest
    /// (the qemu-dm process), so we only choose it when we must.
    Qdisk,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskPlan {
    /// Bare host path — `/dev/nvme0n1`, no `phy:` prefix.
    pub source: String,
    /// Guest-side device name — `xvda`, `xvdb`, …
    pub vdev: String,
    pub readwrite: bool,
    pub format: DiskFormat,
    pub backend: DiskBackend,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NicPlan {
    pub bridge: String,
    /// `VIF` for paravirt guests, `VIF_IOEMU` for HVM (so Windows sees an
    /// emulated NIC at boot).
    pub nictype_is_ioemu: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayPlan {
    None,
    /// PV / PVH visible-debug path: qemu-backed VNC framebuffer + vkbd.
    PvVnc,
    /// HVM visible-debug path: emulated stdvga + VNC + vkbd.
    HvmVnc,
    /// PV / PVH qemu-free path: native Xen paravirtual display (vdispl)
    /// frontend/backend protocol plus PV input (vkb, `LIBXL_VKB_BACKEND_LINUX`
    /// — not qemu). The guest's unmodified `CONFIG_DRM_XEN_FRONTEND` driver
    /// produces a real DRM device; the backend half is a dom0 daemon that
    /// does not exist yet, so nothing answers the frontend today. This is
    /// the ThinDom0 path — dom0 ships no qemu, so `PvVnc` can't run here.
    PvDisplif,
}

impl DomainConfigPlan {
    pub fn from_profile(profile: &Profile, mode: XenDomainMode) -> Result<Self> {
        // ---- root disk ----
        // A PASSTHROUGH ROOT EMITS NO DISK. The guest's root lives behind
        // a PCI function handed over whole (its own NVMe controller), so
        // dom0 has no block device to attach and must not invent one.
        // Every guest before Windows had a dom0-visible root, which is why
        // this was an unconditional requirement rather than a case.
        //
        // Note this must be decided BEFORE pick_format_backend: that
        // function's catch-all arm would quietly map "passthrough" to
        // qcow2+qdisk and hand libxl a nonexistent file.
        let mut disks: Vec<DiskPlan> = Vec::new();
        if !profile.root_is_passthrough() {
            let root_src = profile.storage.root.source.as_deref()
                .or(profile.storage.root.path.as_deref())
                .ok_or_else(|| BackendError::insufficient_resources(
                    "storage.root.source or storage.root.path is required for the Xen \
                     backend (or set kind = \"pci-passthrough\" if this guest's root arrives \
                     inside a PCI function it is given whole)"))?;
            let (root_format, root_backend) = pick_format_backend(&profile.storage.root.kind);
            disks.push(DiskPlan {
                source: strip_phy_prefix(root_src).to_string(),
                vdev: "xvda".into(),
                readwrite: !is_readonly_mode(&profile.storage.root.mode),
                format: root_format,
                backend: root_backend,
            });
        }

        // ---- extra disks ----
        for (i, extra) in profile.storage.extra_disks.iter().enumerate() {
            let src = extra.source.as_deref()
                .or(extra.path.as_deref())
                .ok_or_else(|| BackendError::insufficient_resources(
                    "extra_disks[].source or extra_disks[].path is required"))?;
            let _ = i;
            let (fmt, be) = pick_format_backend(&extra.kind);
            let src_dev = strip_phy_prefix(src);
            // The auto-unlock key disk keeps a FIXED vdev: the guest's
            // rd.luks.key names it by LABEL, but `xvdz` is the contract
            // with `guest-unlock release --vdev xvdz`, and a positional
            // letter would shift with the boot/ESP disks.
            let vdev = if src_dev == RAKEY_LOOP_DEV {
                RAKEY_VDEV.to_string()
            } else {
                // Letter follows the disks already planned, not the loop
                // index: with a passthrough root there is no xvda, so the
                // first extra disk is xvda rather than a gap at xvdb.
                format!("xvd{}", (b'a' + (disks.len() as u8)) as char)
            };
            disks.push(DiskPlan {
                source: src_dev.to_string(),
                vdev,
                readwrite: !is_readonly_mode(&extra.mode),
                format: fmt,
                backend: be,
            });
        }

        // ---- nics ----
        let nictype_is_ioemu = matches!(mode, XenDomainMode::Hvm);
        let nics: Vec<NicPlan> = profile.network.interfaces.iter()
            .map(|_| NicPlan { bridge: default_bridge_name(), nictype_is_ioemu })
            .collect();
        let display = pick_display_plan(profile, mode);

        // ---- pci passthrough ----
        // The manifest's [gpu] section is the only producer of PCI
        // passthrough today. mode=="passthrough" means "give the guest
        // this physical PCI device" (typically the iGPU for a daily-
        // desktop guest). The device BDF is parsed strictly: a malformed
        // string is a hard error rather than silently falling back to
        // PV framebuffer (which would leave the user staring at a black
        // screen and no LUKS prompt — the actual failure mode reported
        // on 2026-05-07).
        //
        // FUTURE: extra `[[pci_passthrough]]` entries from the manifest
        // (dGPU, NICs, USB controllers) once the schema lands.
        // `claimed_pci_functions` folds [gpu] and [[pci_passthrough]] into
        // one canonical, deduped list and names the offender on a malformed
        // or twice-claimed BDF. Handing libxl the same function twice is a
        // create-time failure with an unhelpful message; catching it here
        // points at the line in the manifest instead.
        let claimed = profile.claimed_pci_functions()
            .map_err(BackendError::insufficient_resources)?;
        let mut pci_devices: Vec<PciAddr> = Vec::new();
        for bdf in &claimed {
            let addr: PciAddr = bdf.parse().map_err(|e: String|
                BackendError::insufficient_resources(format!(
                    "pci passthrough {bdf:?}: {e}")))?;
            pci_devices.push(addr);
        }

        // A passthrough root with nothing passed through is a guest with no
        // boot source. libxl would create it happily and the guest firmware
        // would report "no bootable device" — a symptom that names nothing
        // about the manifest. Refuse where the cause is legible.
        if profile.root_is_passthrough() && pci_devices.is_empty() {
            return Err(BackendError::insufficient_resources(
                "storage.root.kind = \"pci-passthrough\" says the root disk arrives inside a \
                 PCI function, but no [[pci_passthrough]] entry claims one — this guest \
                 would be created with no disk at all"));
        }

        // ---- boot: direct kernel vs bootloader ----
        // `[boot] mode = "direct"` hands libxl an explicit kernel/initrd
        // from dom0's filesystem instead of running pygrub. This is the
        // ThinDom0 path: the slim busybox rootfs has no python, so a
        // bootloader-only PVH config dies inside libxl_domain_create_new
        // with ERROR_INVAL (observed on the laptop, 2026-07-11).
        let (bootloader, kernel, ramdisk, cmdline) = if profile.boot.mode == "direct" {
            if matches!(mode, XenDomainMode::Hvm) {
                return Err(BackendError::insufficient_resources(
                    "[boot] mode = \"direct\" is a PV/PVH path; HVM guests \
                     boot via firmware — remove the [boot] section"));
            }
            let k = profile.boot.kernel.as_deref().ok_or_else(||
                BackendError::insufficient_resources(
                    "[boot] mode = \"direct\" requires `kernel = \"<dom0 path>\"`"))?;
            (None, Some(k.to_string()),
             profile.boot.initrd.clone(), guest_cmdline(profile))
        } else {
            let bl = match mode {
                XenDomainMode::Hvm => None,
                XenDomainMode::Pv | XenDomainMode::Pvh => Some("pygrub".into()),
            };
            (bl, None, None, None)
        };

        // HVM firmware. NOTHING SET THIS BEFORE, so every HVM guest took
        // libxl's default of SeaBIOS — and a UEFI install cannot boot
        // legacy BIOS: firmware never looks at the ESP and the guest halts
        // at "no bootable device", naming nothing about firmware. PV/PVH
        // have no firmware, so None there rather than a value nobody reads.
        let firmware = match mode {
            XenDomainMode::Hvm => Some(match profile.boot.firmware.as_str() {
                "bios" => HvmFirmware::Seabios,
                "uefi" => HvmFirmware::Ovmf,
                other => return Err(BackendError::insufficient_resources(format!(
                    "[boot] firmware = {other:?} is not recognised; expected \"uefi\" \
                     or \"bios\""))),
            }),
            XenDomainMode::Pv | XenDomainMode::Pvh => None,
        };

        let target_memkb = profile.resources.memory_active_bytes / 1024;

        Ok(DomainConfigPlan {
            name: profile.name().to_string(),
            mode,
            max_vcpus: profile.resources.vcpus_active,
            target_memkb,
            // Pure default: max == target (balloon DOWN only). The real
            // create path opens growth headroom above this with
            // `open_host_headroom` — kept out of from_profile so the plan
            // stays pure while the ceilings derive from the host.
            max_memkb: target_memkb,
            bootloader,
            kernel,
            ramdisk,
            cmdline,
            disks,
            nics,
            display,
            iommu: !pci_devices.is_empty() || profile.capabilities_required.need_iommu,
            pci_devices,
            firmware,
        })
    }

    /// Open the growth ceilings (operator ask, 2026-07-20: "more ram when
    /// it peaks, less when idle — a negotiation with the hypervisor").
    /// Both ceilings are REGISTERED WITH XEN AT CREATE and cannot grow
    /// afterwards — everything below them can move at runtime (balloon
    /// for memory, guest-side online/offline for vCPUs).
    ///
    /// Explicit manifest maxima win. Absent ones DERIVE from the host:
    /// - memory: min(2 × active, host_total − reserve), never below
    ///   active. 2× bounds the guest kernel's memmap tax — struct page
    ///   is allocated for the whole SPAN (~1.5%) and paid in guest RAM
    ///   even while ballooned down; an unbounded ceiling would quietly
    ///   eat a gigabyte of an idle guest.
    /// - vcpus: every host logical CPU. Idle vCPUs cost ~nothing under
    ///   credit2 and the guest can always offline its own from /sys —
    ///   whereas toolstack vCPU hotplug on PVH (no qemu, no ACPI path)
    ///   is not a bet a boot should depend on, so they all start online.
    pub fn open_host_headroom(
        &mut self,
        profile: &Profile,
        host_total_mb: u64,
        host_logical_cpus: u32,
    ) {
        /// dom0's boot allocation (4096 until task #10 lowers it) plus
        /// Xen + slack, carved out before a guest ceiling is derived.
        const HOST_RESERVE_MB: u64 = 5120;

        self.max_memkb = match profile.resources.memory_max_bytes {
            // A device writes to memory without asking, so all of it has to
            // be there: libxl refuses passthrough with populate-on-demand,
            // which is what a ceiling above the target means.
            _ if self.iommu => self.target_memkb,
            Some(b) => (b / 1024).max(self.target_memkb),
            None => {
                let host_cap_kb =
                    host_total_mb.saturating_sub(HOST_RESERVE_MB) * 1024;
                (self.target_memkb * 2)
                    .min(host_cap_kb)
                    .max(self.target_memkb)
            }
        };
        self.max_vcpus = match profile.resources.vcpus_max {
            Some(n) => n.max(self.max_vcpus),
            None => host_logical_cpus.max(self.max_vcpus),
        };
    }
}

/// Loop device /init binds the RAKEY (TPM auto-unlock key) image to; MUST
/// equal `thin_dom0_esp_state::RAKEY_LOOP_DEV` (backend-xen does not depend
/// on the bootstrapper, so a bootstrapper test pins the pair).
pub const RAKEY_LOOP_DEV: &str = "/dev/loop5";
/// Fixed vdev of the RAKEY disk in the guest.
pub const RAKEY_VDEV: &str = "xvdz";

fn strip_phy_prefix(s: &str) -> &str {
    s.strip_prefix("phy:").unwrap_or(s)
}

/// Resolve a manifest disk source into a device node that exists in THIS
/// dom0's /dev.
///
/// The manifest names disks by stable identity (`/dev/disk/by-id/nvme-
/// <model>_<serial>`), but those symlinks are udev's work and the busybox
/// ThinDom0 has no udev — libxl stats the path, finds nothing, and kills
/// the whole domain create with a bare ERROR_INVAL (the 2026-07-12 boot).
/// The kernel itself publishes the same identity in /sys/class/nvme/*/
/// serial, so resolve by-id names there instead: serial match → namespace
/// block device (/dev/nvmeXn1), plus `-partN` → `pN`. This also guards
/// against nvme0/nvme1 enumeration flips between boots — with two NVMes
/// where the OTHER disk is the user's Windows install, resolving by
/// serial is a correctness matter, not a convenience.
pub fn resolve_disk_source(source: &str) -> Result<String> {
    use std::path::Path;
    if let Some(uuid) = source.strip_prefix("/dev/disk/by-partuuid/") {
        return resolve_partuuid_at(uuid, Path::new("/dev"), Path::new("/sys/class/block"));
    }
    resolve_disk_source_at(source, Path::new("/dev"), Path::new("/sys/class/nvme"))
}

/// Resolve a `by-partuuid` name through the kernel's own `uevent`, no udev.
///
/// **This is the mechanism that dissolves the by-id prefix seam rather than
/// guarding it** (Ptah VIII, following `b36ed9b6`). The kernel publishes
/// `PARTUUID=` in `/sys/class/block/<dev>/uevent` — measured on this host:
///
/// ```text
/// MAJOR=259 MINOR=3 DEVNAME=nvme0n1p3 DEVTYPE=partition DISKSEQ=10 PARTN=3
/// PARTUUID=70c211d6-4c5a-4684-aad9-215148c4b978
/// ```
///
/// It is there for the same reason `/sys/class/nvme/*/serial` is: the KERNEL
/// wrote it, not a userspace daemon. It comes from the GPT, so it survives
/// controller flips, cable swaps and reordering — and it is
/// **transport-independent**, working identically for `sd*`, `nvme*`, `vd*`
/// and `mmcblk*`.
///
/// That matters because the by-id fix left an asymmetry: NVMe hosts got
/// serial-matched stability while SATA/SAS hosts fell back to `/dev/sda3`,
/// which is assigned in probe-completion order and can shift across a reboot.
/// A better state than the refusal it replaced, and a **less visible** one —
/// nothing would ever surface the difference. PARTUUID removes it.
///
/// ## The limit, measured rather than assumed
///
/// **A whole disk has NO PARTUUID.** `/sys/class/block/nvme0n1/uevent` reports
/// `DEVTYPE=disk` and no `PARTUUID` field at all. So this cannot be the only
/// mechanism: whole-disk and loop sources still need the existing paths, and
/// the by-id/serial route stays. Verified against the live manifest, whose
/// sources are `-part3`/`-part2` partitions plus a `/dev/loop7` — so the
/// partition cases this covers are the real ones.
fn resolve_partuuid_at(
    uuid: &str,
    dev_root: &std::path::Path,
    sys_block: &std::path::Path,
) -> Result<String> {
    let wanted = uuid.trim().to_ascii_lowercase();
    if wanted.is_empty() {
        return Err(BackendError::insufficient_resources(
            "disk source names an empty PARTUUID".to_string()));
    }
    let mut entries: Vec<_> = std::fs::read_dir(sys_block)
        .map_err(|e| BackendError::insufficient_resources(format!(
            "PARTUUID {wanted}: cannot scan {}: {e}", sys_block.display())))?
        .filter_map(|e| e.ok())
        .collect();
    // Deterministic order, so two devices claiming one PARTUUID (a cloned
    // disk) resolve the same way every boot rather than by readdir luck.
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let uevent = match std::fs::read_to_string(entry.path().join("uevent")) {
            Ok(t) => t,
            Err(_) => continue,
        };
        let found = uevent
            .lines()
            .find_map(|l| l.strip_prefix("PARTUUID="))
            .map(|v| v.trim().to_ascii_lowercase());
        if found.as_deref() != Some(wanted.as_str()) {
            continue;
        }
        let fallback = entry.file_name().to_string_lossy().into_owned();
        let devname = uevent
            .lines()
            .find_map(|l| l.strip_prefix("DEVNAME="))
            .map(|v| v.trim().to_string())
            .unwrap_or(fallback);
        let node = dev_root.join(devname);
        return Ok(node.to_string_lossy().into_owned());
    }
    Err(BackendError::insufficient_resources(format!(
        "PARTUUID {wanted} matches no block device in {} — the partition it \
         names is not present on this host. PARTUUID comes from the GPT and \
         is published by the kernel, so this is a missing disk, not a missing \
         udev.", sys_block.display())))
}

fn resolve_disk_source_at(
    source: &str,
    dev_root: &std::path::Path,
    sys_nvme: &std::path::Path,
) -> Result<String> {
    use std::path::Path;
    if Path::new(source).exists() {
        return Ok(source.to_string());
    }
    let name = Path::new(source)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    // The SAME predicate the lift filters on, so the two cannot drift apart
    // again (they did: the producer emitted `scsi-`/`wwn-` names this refuses,
    // and a SATA host died at first guest create AFTER conversion --
    // b36ed9b6). Teaching this function a new prefix must widen the shared
    // predicate, which widens the producer in the same edit.
    if !rotten_apple_manifest::by_id_name_resolvable_without_udev(&name) {
        return Err(BackendError::insufficient_resources(format!(
            "disk source {source} does not exist in this dom0 (no udev, so \
             /dev/disk/* symlinks are never created) and is not a by-id name \
             this backend can resolve via sysfs -- only `nvme-` names are, \
             because resolution matches the trailing serial against \
             /sys/class/nvme/*/serial. A lift should have written the \
             canonical path (e.g. /dev/sda3) for this disk instead; that path \
             is kernel-created and exists here.")));
    }
    let rest = name.strip_prefix("nvme-").unwrap_or(&name);
    // `nvme-<Model_With_Underscores>_<SERIAL>[-part<N>]`
    let (base, part) = match rest.rsplit_once("-part") {
        Some((b, n)) if n.chars().all(|c| c.is_ascii_digit()) && !n.is_empty() =>
            (b, Some(n.to_string())),
        _ => (rest, None),
    };
    let Some((_, serial)) = base.rsplit_once('_') else {
        return Err(BackendError::insufficient_resources(format!(
            "disk source {source}: cannot extract an NVMe serial from {base:?}")));
    };

    let mut controllers: Vec<_> = std::fs::read_dir(sys_nvme)
        .map_err(|e| BackendError::insufficient_resources(format!(
            "disk source {source}: cannot scan {}: {e}", sys_nvme.display())))?
        .filter_map(|e| e.ok())
        .collect();
    controllers.sort_by_key(|e| e.file_name());
    for ctrl in controllers {
        let ctrl_serial = std::fs::read_to_string(ctrl.path().join("serial"))
            .unwrap_or_default();
        if ctrl_serial.trim() != serial {
            continue;
        }
        // Namespace block device lives as a child dir named e.g. nvme0n1.
        let ctrl_name = ctrl.file_name().to_string_lossy().into_owned();
        let mut namespaces: Vec<String> = std::fs::read_dir(ctrl.path())
            .ok()
            .into_iter()
            .flat_map(|it| it.filter_map(|e| e.ok()))
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(&format!("{ctrl_name}n"))
                && n[ctrl_name.len() + 1..].chars().all(|c| c.is_ascii_digit()))
            .collect();
        namespaces.sort();
        let Some(ns) = namespaces.into_iter().next() else {
            return Err(BackendError::insufficient_resources(format!(
                "disk source {source}: controller {ctrl_name} matches serial \
                 {serial} but exposes no namespace block device")));
        };
        let node = match &part {
            Some(p) => dev_root.join(format!("{ns}p{p}")),
            None => dev_root.join(&ns),
        };
        return Ok(node.to_string_lossy().into_owned());
    }
    Err(BackendError::insufficient_resources(format!(
        "disk source {source}: no NVMe controller in {} carries serial \
         {serial} — wrong machine, or the drive did not enumerate",
        sys_nvme.display())))
}

/// Map manifest's `storage.kind` string to the libxl format + backend
/// pair that can read it. Cloud images and instance overlays are qcow2,
/// which MUST go through the qemu-disk backend (the phy backend would
/// hand the qcow2 header to the guest as if it were the boot sector).
/// Bare block devices stay on the phy backend — lowest overhead, no
/// qemu-dm process. Anything we don't recognise defaults to qcow2 over
/// qdisk because guessing wrong toward "raw block" silently corrupts
/// data while guessing wrong toward "qemu file" just costs ~80 MB.
fn pick_format_backend(kind: &str) -> (DiskFormat, DiskBackend) {
    match kind {
        // "passthrough" here means WHOLE-DISK/PARTITION passthrough of a
        // device dom0 CAN see — the phy: backend, raw. It was missing from
        // this arm, so it fell to the catch-all and planned as qcow2 on
        // qdisk; ubuntu-desktop.example.toml ships exactly that spelling
        // against /dev/nvme0n1p2, so an operator starting from the shipped
        // example would get qdisk trying to read a qcow2 header off a raw
        // ext4 partition. Not destructive (the catch-all was chosen to
        // fail safe), but a guest that will not attach and an error that
        // mentions neither the manifest nor the word passthrough.
        //
        // Distinct from storage.root.kind = "pci-passthrough", which means
        // dom0 cannot see the disk at all and plans NO disk (ruling
        // 7ad12b80). Same English word, opposite visibility.
        "block" | "raw-block" | "phy" | "passthrough" =>
            (DiskFormat::Raw, DiskBackend::Phy),
        "raw" | "raw-file" =>
            (DiskFormat::Raw, DiskBackend::Qdisk),
        "qcow2" =>
            (DiskFormat::Qcow2, DiskBackend::Qdisk),
        "vhd" | "vhdx" =>
            (DiskFormat::Vhd, DiskBackend::Qdisk),
        _ =>
            (DiskFormat::Qcow2, DiskBackend::Qdisk),
    }
}

fn is_readonly_mode(mode: &str) -> bool {
    mode == "ro" || mode == "read-only" || mode.starts_with("ro-")
}

/// The read-only DiskPlan for a cloud-init NoCloud seed (run-manifest-at-
/// create, tenant #1), appended AFTER `existing_disk_count` disks so its
/// vdev letter doesn't collide (device letters are positional). `seed_source`
/// must be a BLOCK device on ThinDom0 — dom0 ships no qemu, so a raw *file*
/// can't ride the Qdisk backend and must be loop-mounted first; the create
/// path does that (metal). Kept pure + separate so the plan shape is tested
/// even though the loop-mount is metal-verified.
pub fn run_seed_disk_plan(seed_source: &str, existing_disk_count: usize) -> DiskPlan {
    // Root is index 0 (xvda); extras are xvdb.. — so the next free letter is
    // 'a' + existing_disk_count.
    let letter = (b'a' + existing_disk_count as u8) as char;
    DiskPlan {
        source: seed_source.to_string(),
        vdev: format!("xvd{letter}"),
        readwrite: false, // cloud-init only reads the seed
        format: DiskFormat::Raw,
        backend: DiskBackend::Phy, // block device (loop-mounted file) — no qemu
    }
}

fn default_bridge_name() -> String {
    default_bridge_name_from(std::path::Path::new("/sys/class/net"))
}

fn default_bridge_name_from(sys_class_net: &std::path::Path) -> String {
    // Prefer the intended Xen bridge when present. Otherwise, fall back
    // to any host bridge device rather than pinning libxl to a bridge
    // name the host never created.
    let xenbr0 = sys_class_net.join("xenbr0/bridge");
    if xenbr0.exists() {
        return "xenbr0".into();
    }

    let mut names: Vec<String> = std::fs::read_dir(sys_class_net)
        .ok()
        .into_iter()
        .flat_map(|it| it.filter_map(|entry| entry.ok()))
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            entry.path().join("bridge").exists().then_some(name)
        })
        .collect();
    names.sort();
    names.into_iter().next().unwrap_or_else(|| "xenbr0".into())
}

const NO_SLEEP: &str = "systemd.mask=suspend.target systemd.mask=hibernate.target \
                        systemd.mask=hybrid-sleep.target systemd.mask=suspend-then-hibernate.target";

/// A PVH guest has no ACPI host bridge, and with ACPI routing on Linux then
/// never scans its PCI bus. `pci=noacpi` makes it look for itself, which is
/// how it finds our virtio-gpu and any function handed to it (nested Xen 4.20,
/// 2026-12-22).
///
/// A guest shown on the panel also gets its text there (`console=tty0`), first,
/// so that hvc0 stays the main console. systemd asks for a disk password on
/// every console, and hvc0 alone would be one nobody is looking at.
///
/// Such a guest must not sleep either: nothing could wake it (nested Xen 4.20,
/// 2026-12-23), and its session would be lost. With these masked, a desktop
/// does not offer it.
fn guest_cmdline(profile: &Profile) -> Option<String> {
    let given = profile.boot.cmdline.clone().map(|c| match c.find("console=") {
        Some(at) if profile.autostart.present_on_panel && !c.contains("console=tty") =>
            format!("{}console=tty0 {}", &c[..at], &c[at..]),
        _ => c,
    }).map(|c| if profile.autostart.present_on_panel { format!("{c} {NO_SLEEP}") } else { c });
    let has_pci = profile.gpu.mode == "virtio" || profile.capabilities_required.need_iommu
        || profile.claimed_pci_functions().is_ok_and(|f| !f.is_empty());
    if !has_pci {
        return given;
    }
    Some(format!("{} pci=noacpi", given.unwrap_or_default()).trim_start().to_string())
}

fn pick_display_plan(profile: &Profile, mode: XenDomainMode) -> DisplayPlan {
    match profile.gpu.mode.as_str() {
        // A visible, non-passthrough debug surface. ThinDom0 recovery uses a
        // manifest with gpu.mode="paravirt" specifically so the guest can show
        // an early passphrase prompt without depending on iGPU handoff.
        "paravirt" | "virtual" => match mode {
            XenDomainMode::Hvm => DisplayPlan::HvmVnc,
            XenDomainMode::Pv | XenDomainMode::Pvh => DisplayPlan::PvVnc,
        },
        // Qemu-free path: dom0 has no qemu, so PV/PVH guests get a native
        // vdispl+vkb device pair instead of PvVnc. HVM display is a
        // separate, not-yet-built path — fall back to headless rather
        // than inventing a new error type for it here.
        "pv-display" => match mode {
            XenDomainMode::Pv | XenDomainMode::Pvh => DisplayPlan::PvDisplif,
            XenDomainMode::Hvm => DisplayPlan::None,
        },
        // "virtio" too: the presenter attaches that one, not libxl.
        _ => DisplayPlan::None,
    }
}

// ---------------------------------------------------------------------------
// Owned libxl_domain_config — materialization, drops via libxl_domain_config_dispose

/// Owns a populated `libxl_domain_config` plus a borrowed `*libxl_ctx`
/// used only at drop time. The contained config remains valid until
/// `OwnedDomainConfig` drops; pass `raw_mut()` to `libxl_domain_create_new`.
pub struct OwnedDomainConfig {
    inner: sys::libxl_domain_config,
    /// Not owned. We just need a ctx to perform any libxl-context-bound
    /// operations during the build, but `libxl_domain_config_dispose`
    /// itself takes only the config pointer.
    _ctx: *mut sys::libxl_ctx,
}

impl OwnedDomainConfig {
    /// Materialize a [`DomainConfigPlan`] into a libxl-owned graph.
    ///
    /// # Safety
    ///
    /// `ctx` must be a valid `*libxl_ctx` returned by
    /// `libxl_ctx_alloc`. The returned `OwnedDomainConfig` borrows nothing
    /// from `ctx` for storage but uses it transiently for bitmap alloc.
    pub unsafe fn new(
        ctx: *mut sys::libxl_ctx,
        plan: &DomainConfigPlan,
    ) -> Result<Self> {
        // The entire body is unsafe ops on raw FFI; one umbrella block
        // keeps signatures clean. SAFETY arguments inline.
        unsafe {
            // Build the graph step-by-step; on any failure, dispose what we've
            // built and return the typed error. dispose is safe to call on an
            // init'd-but-partially-populated config because every sub-struct
            // we touch was init'd to a known-good state by libxl_*_init first.
            let mut dc = MaybeUninit::<sys::libxl_domain_config>::uninit();
            sys::libxl_domain_config_init(dc.as_mut_ptr());
            let mut dc = dc.assume_init();

            let xen_type = match plan.mode {
                XenDomainMode::Pv  => sys::libxl_domain_type::LIBXL_DOMAIN_TYPE_PV,
                XenDomainMode::Pvh => sys::libxl_domain_type::LIBXL_DOMAIN_TYPE_PVH,
                XenDomainMode::Hvm => sys::libxl_domain_type::LIBXL_DOMAIN_TYPE_HVM,
            };

            // ---- c_info ----
            compat::set_create_info_type(&mut dc.c_info, xen_type);
            sys::libxl_uuid_generate(&mut dc.c_info.uuid);
            dc.c_info.name = match strdup(&plan.name) {
                Ok(p) => p,
                Err(e) => { sys::libxl_domain_config_dispose(&mut dc); return Err(e); }
            };

            // ---- b_info: must be init'd with the chosen type so the union
            // is in a consistent state. init_type sets type_; we mirror via
            // compat for paranoia and so callers stay symmetric.
            sys::libxl_domain_build_info_init_type(&mut dc.b_info, xen_type);
            compat::set_build_info_type(&mut dc.b_info, xen_type);
            dc.b_info.max_vcpus = plan.max_vcpus as i32;
            dc.b_info.target_memkb = plan.target_memkb;
            dc.b_info.max_memkb = plan.max_memkb;

            // avail_vcpus bitmap — every vcpu starts available; pinning
            // happens later via pin_vcpus().
            let rc = sys::libxl_bitmap_alloc(
                ctx, &mut dc.b_info.avail_vcpus, plan.max_vcpus as i32);
            if rc != 0 {
                sys::libxl_domain_config_dispose(&mut dc);
                return Err(map_rc(rc, "libxl_bitmap_alloc avail_vcpus"));
            }
            for i in 0..plan.max_vcpus {
                sys::libxl_bitmap_set(&mut dc.b_info.avail_vcpus, i as i32);
            }

            // ---- HVM device model + firmware ----
            //
            // All three are set EXPLICITLY, and each for its own reason.
            //
            // device_model_version: qemu-xen is libxl's default today, but
            // the traditional device model is still a live enum value.
            // Naming it costs nothing and makes the create reproducible if
            // a future libxl changes what "default" means.
            //
            // bios: THE ONE THAT WAS ACTUALLY BROKEN. Unset meant SeaBIOS,
            // which cannot boot a GPT/ESP install.
            //
            // device_model_stubdomain: pinned FALSE deliberately. libxl
            // retains every stubdomain knob — override, kernel, ramdisk,
            // memory, cmdline, and a default of ioemu-stubdom.gz — but no
            // stubdom artifact ships in any installed xen package on this
            // machine, and none exists in the archive (measured, ruling
            // 1ba041e2). THE KNOBS OUTLIVE THE ARTIFACT. Leaving this to a
            // default that might one day resolve toward a stubdom would
            // fail the create looking for a file that was never installed.
            if matches!(plan.mode, XenDomainMode::Hvm) {
                compat::set_device_model_version(
                    &mut dc.b_info,
                    sys::libxl_device_model_version::LIBXL_DEVICE_MODEL_VERSION_QEMU_XEN);
                if let Some(mut u) = compat::HvmUnion::new(&mut dc.b_info, true) {
                    compat::set_bios(&mut u, match plan.firmware {
                        Some(HvmFirmware::Seabios) =>
                            sys::libxl_bios_type::LIBXL_BIOS_TYPE_SEABIOS,
                        // Ovmf, and also the None-on-HVM case which
                        // from_profile cannot produce — UEFI is the safe read.
                        _ => sys::libxl_bios_type::LIBXL_BIOS_TYPE_OVMF,
                    });
                }
                compat::set_device_model_stubdomain_false(&mut dc.b_info);
            }

            // bootloader (PV / PVH only — HVM uses firmware)
            if let Some(bl) = &plan.bootloader {
                dc.b_info.bootloader = match strdup(bl) {
                    Ok(p) => p,
                    Err(e) => { sys::libxl_domain_config_dispose(&mut dc); return Err(e); }
                };
            }

            // direct kernel boot (PV / PVH): libxl reads these dom0-side
            // files during domain build — they only need to exist until
            // create returns, so tmpfs staging is fine.
            for (src, field) in [
                (&plan.kernel,  &mut dc.b_info.kernel  as *mut *mut libc::c_char),
                (&plan.ramdisk, &mut dc.b_info.ramdisk as *mut *mut libc::c_char),
                (&plan.cmdline, &mut dc.b_info.cmdline as *mut *mut libc::c_char),
            ] {
                if let Some(v) = src {
                    match strdup(v) {
                        Ok(p) => *field = p,
                        Err(e) => { sys::libxl_domain_config_dispose(&mut dc); return Err(e); }
                    }
                }
            }

            // ---- disks ----
            if !plan.disks.is_empty() {
                let n = plan.disks.len();
                let arr = libc::calloc(n, std::mem::size_of::<sys::libxl_device_disk>())
                    as *mut sys::libxl_device_disk;
                if arr.is_null() {
                    sys::libxl_domain_config_dispose(&mut dc);
                    return Err(BackendError::insufficient_resources("calloc disks"));
                }
                for (i, d) in plan.disks.iter().enumerate() {
                    let slot = arr.add(i);
                    sys::libxl_device_disk_init(slot);
                    let s = &mut *slot;
                    s.pdev_path = match strdup(&d.source) {
                        Ok(p) => p,
                        Err(e) => {
                            // partial array — hand it to libxl so dispose frees what we made
                            dc.disks = arr;
                            dc.num_disks = (i + 1) as i32;
                            sys::libxl_domain_config_dispose(&mut dc);
                            return Err(e);
                        }
                    };
                    s.vdev = match strdup(&d.vdev) {
                        Ok(p) => p,
                        Err(e) => {
                            dc.disks = arr;
                            dc.num_disks = (i + 1) as i32;
                            sys::libxl_domain_config_dispose(&mut dc);
                            return Err(e);
                        }
                    };
                    s.backend = match d.backend {
                        DiskBackend::Phy => sys::libxl_disk_backend::LIBXL_DISK_BACKEND_PHY,
                        DiskBackend::Qdisk => sys::libxl_disk_backend::LIBXL_DISK_BACKEND_QDISK,
                    };
                    s.format = match d.format {
                        DiskFormat::Raw => sys::libxl_disk_format::LIBXL_DISK_FORMAT_RAW,
                        DiskFormat::Qcow2 => sys::libxl_disk_format::LIBXL_DISK_FORMAT_QCOW2,
                        DiskFormat::Vhd => sys::libxl_disk_format::LIBXL_DISK_FORMAT_VHD,
                    };
                    s.readwrite = if d.readwrite { 1 } else { 0 };
                    s.is_cdrom = 0;
                }
                dc.disks = arr;
                dc.num_disks = n as i32;
            }

            // ---- nics ----
            if !plan.nics.is_empty() {
                let n = plan.nics.len();
                let arr = libc::calloc(n, std::mem::size_of::<sys::libxl_device_nic>())
                    as *mut sys::libxl_device_nic;
                if arr.is_null() {
                    sys::libxl_domain_config_dispose(&mut dc);
                    return Err(BackendError::insufficient_resources("calloc nics"));
                }
                for (i, nic) in plan.nics.iter().enumerate() {
                    let slot = arr.add(i);
                    sys::libxl_device_nic_init(slot);
                    let s = &mut *slot;
                    s.bridge = match strdup(&nic.bridge) {
                        Ok(p) => p,
                        Err(e) => {
                            dc.nics = arr;
                            dc.num_nics = (i + 1) as i32;
                            sys::libxl_domain_config_dispose(&mut dc);
                            return Err(e);
                        }
                    };
                    s.nictype = if nic.nictype_is_ioemu {
                        sys::libxl_nic_type::LIBXL_NIC_TYPE_VIF_IOEMU
                    } else {
                        sys::libxl_nic_type::LIBXL_NIC_TYPE_VIF
                    };
                }
                dc.nics = arr;
                dc.num_nics = n as i32;
            }

            // ---- visible guest display ----
            match plan.display {
                DisplayPlan::None => {}
                DisplayPlan::PvVnc => {
                    let vfbs = libc::calloc(1, std::mem::size_of::<sys::libxl_device_vfb>())
                        as *mut sys::libxl_device_vfb;
                    if vfbs.is_null() {
                        sys::libxl_domain_config_dispose(&mut dc);
                        return Err(BackendError::insufficient_resources("calloc vfbs"));
                    }
                    let vfb = vfbs;
                    sys::libxl_device_vfb_init(vfb);
                    let vfb = &mut *vfb;
                    sys::libxl_defbool_set(&mut vfb.vnc.enable, true);
                    sys::libxl_defbool_set(&mut vfb.vnc.findunused, true);
                    vfb.vnc.listen = match strdup("127.0.0.1") {
                        Ok(p) => p,
                        Err(e) => {
                            dc.vfbs = vfbs;
                            dc.num_vfbs = 1;
                            sys::libxl_domain_config_dispose(&mut dc);
                            return Err(e);
                        }
                    };
                    vfb.keymap = match strdup("en-us") {
                        Ok(p) => p,
                        Err(e) => {
                            dc.vfbs = vfbs;
                            dc.num_vfbs = 1;
                            sys::libxl_domain_config_dispose(&mut dc);
                            return Err(e);
                        }
                    };
                    dc.vfbs = vfbs;
                    dc.num_vfbs = 1;

                    let vkbs = libc::calloc(1, std::mem::size_of::<sys::libxl_device_vkb>())
                        as *mut sys::libxl_device_vkb;
                    if vkbs.is_null() {
                        sys::libxl_domain_config_dispose(&mut dc);
                        return Err(BackendError::insufficient_resources("calloc vkbs"));
                    }
                    let vkb = vkbs;
                    sys::libxl_device_vkb_init(vkb);
                    let vkb = &mut *vkb;
                    vkb.backend_type = sys::libxl_vkb_backend::LIBXL_VKB_BACKEND_QEMU;
                    dc.vkbs = vkbs;
                    dc.num_vkbs = 1;
                }
                DisplayPlan::PvDisplif => {
                    // Native Xen paravirtual display: vdispl (framebuffer,
                    // backend = dom0) + vkb with the Linux (not qemu)
                    // backend, since ThinDom0 ships no qemu.
                    let vdispls = libc::calloc(1, std::mem::size_of::<sys::libxl_device_vdispl>())
                        as *mut sys::libxl_device_vdispl;
                    if vdispls.is_null() {
                        sys::libxl_domain_config_dispose(&mut dc);
                        return Err(BackendError::insufficient_resources("calloc vdispls"));
                    }
                    let vdispl = vdispls;
                    sys::libxl_device_vdispl_init(vdispl);
                    let vdispl = &mut *vdispl;
                    vdispl.backend_domid = 0; // dom0 is the backend domain
                    vdispl.be_alloc = false;  // frontend allocates buffers (v1)

                    let connectors = libc::calloc(1, std::mem::size_of::<sys::libxl_connector_param>())
                        as *mut sys::libxl_connector_param;
                    if connectors.is_null() {
                        dc.vdispls = vdispls;
                        dc.num_vdispls = 1;
                        sys::libxl_domain_config_dispose(&mut dc);
                        return Err(BackendError::insufficient_resources("calloc connectors"));
                    }
                    let connector = connectors;
                    sys::libxl_connector_param_init(connector);
                    let connector = &mut *connector;
                    connector.unique_id = match strdup("0") {
                        Ok(p) => p,
                        Err(e) => {
                            vdispl.connectors = connectors;
                            vdispl.num_connectors = 1;
                            dc.vdispls = vdispls;
                            dc.num_vdispls = 1;
                            sys::libxl_domain_config_dispose(&mut dc);
                            return Err(e);
                        }
                    };
                    // Provisional fixed mode — resolution negotiation with
                    // the panel is a later refinement once the dom0 backend
                    // daemon exists.
                    connector.width = 1920;
                    connector.height = 1080;
                    vdispl.connectors = connectors;
                    vdispl.num_connectors = 1;
                    dc.vdispls = vdispls;
                    dc.num_vdispls = 1;

                    let vkbs = libc::calloc(1, std::mem::size_of::<sys::libxl_device_vkb>())
                        as *mut sys::libxl_device_vkb;
                    if vkbs.is_null() {
                        sys::libxl_domain_config_dispose(&mut dc);
                        return Err(BackendError::insufficient_resources("calloc vkbs"));
                    }
                    let vkb = vkbs;
                    sys::libxl_device_vkb_init(vkb);
                    let vkb = &mut *vkb;
                    vkb.backend_type = sys::libxl_vkb_backend::LIBXL_VKB_BACKEND_LINUX;
                    vkb.backend_domid = 0;
                    dc.vkbs = vkbs;
                    dc.num_vkbs = 1;
                }
                DisplayPlan::HvmVnc => {
                    // Allocate BEFORE taking the union witness: the error
                    // path needs `&mut dc` for dispose, which the witness
                    // would be borrowing.
                    let listen = match strdup("127.0.0.1") {
                        Ok(p) => p,
                        Err(e) => { sys::libxl_domain_config_dispose(&mut dc); return Err(e) }
                    };
                    let keymap = match strdup("en-us") {
                        Ok(p) => p,
                        Err(e) => {
                            libc::free(listen as *mut libc::c_void);
                            sys::libxl_domain_config_dispose(&mut dc);
                            return Err(e)
                        }
                    };
                    // THE WITNESS COMES FROM `mode`, NOT FROM `display`.
                    // These write union members, and the union's state was
                    // decided by init_type from `mode`. Selecting them on
                    // `display` — a separate public field — meant the
                    // pairing lived only in pick_display_plan, 340 lines
                    // away, and `DomainConfigPlan { mode: Pvh, display:
                    // HvmVnc }` compiled (Ptah IX, 22d9854a).
                    let is_hvm = matches!(plan.mode, XenDomainMode::Hvm);
                    let Some(mut u) = compat::HvmUnion::new(&mut dc.b_info, is_hvm) else {
                        libc::free(listen as *mut libc::c_void);
                        libc::free(keymap as *mut libc::c_void);
                        sys::libxl_domain_config_dispose(&mut dc);
                        return Err(BackendError::insufficient_resources(format!(
                            "display plan HvmVnc on a {} domain: these are HVM union \
                             members and the union is not in HVM state", plan.mode)));
                    };
                    let b = u.raw();
                    sys::libxl_defbool_set(&mut b.u.hvm.nographic, false);
                    b.u.hvm.vga.kind =
                        sys::libxl_vga_interface_type::LIBXL_VGA_INTERFACE_TYPE_STD;
                    sys::libxl_defbool_set(&mut b.u.hvm.vnc.enable, true);
                    sys::libxl_defbool_set(&mut b.u.hvm.vnc.findunused, true);
                    b.u.hvm.vnc.listen = listen;
                    b.u.hvm.keymap = keymap;
                    sys::libxl_defbool_set(&mut b.u.hvm.vkb_device, true);
                }
            }

            // ---- pci passthrough ----
            // Each entry becomes a libxl_device_pci in dc.pcidevs. libxl
            // inspects this at libxl_domain_create_new and attaches each
            // device to the new domain via xen-pciback (pre-condition:
            // dom0 already has the device assignable, see
            // xen-pciback.hide on the dom0 cmdline). Failure to assign
            // surfaces from libxl_domain_create_new as "device not
            // assignable" — typically means the bootstrapper missed the
            // cmdline wiring or xen_pciback module isn't loaded.
            //
            // We leave msitranslate=false (default), permissive=false
            // (safer — guest can only access devices the IOMMU group
            // exposes), and rdm_policy at libxl's default (RELAXED).
            // power_mgmt=false is the right default for GPUs (don't let
            // the guest D3-suspend the iGPU; that breaks dom0 if the
            // device ever rebinds).
            // libxl knows no passthrough for PVH. There, iommu_flag.rs gets
            // the guest its IOMMU context, and `rotten-apple passthrough`
            // attaches each function before the guest starts.
            if !plan.pci_devices.is_empty() && !matches!(plan.mode, XenDomainMode::Pvh) {
                let n = plan.pci_devices.len();
                let arr = libc::calloc(n, std::mem::size_of::<sys::libxl_device_pci>())
                    as *mut sys::libxl_device_pci;
                if arr.is_null() {
                    sys::libxl_domain_config_dispose(&mut dc);
                    return Err(BackendError::insufficient_resources("calloc pcidevs"));
                }
                for (i, addr) in plan.pci_devices.iter().enumerate() {
                    let slot = arr.add(i);
                    sys::libxl_device_pci_init(slot);
                    let s = &mut *slot;
                    // BDF fields. libxl wants `domain` as a c_int (signed
                    // 32-bit), `bus`/`dev`/`func` as u8. Our PciAddr.domain
                    // is u16, so the cast widens losslessly.
                    s.domain = addr.domain as std::os::raw::c_int;
                    s.bus = addr.bus;
                    s.dev = addr.device;
                    s.func = addr.function;
                }
                dc.pcidevs = arr;
                dc.num_pcidevs = n as i32;
            }

            Ok(OwnedDomainConfig { inner: dc, _ctx: ctx })
        }
    }

    pub fn raw_mut(&mut self) -> *mut sys::libxl_domain_config {
        &mut self.inner
    }
}

impl Drop for OwnedDomainConfig {
    fn drop(&mut self) {
        // libxl walks the device arrays, calls each *_dispose on every
        // element, then frees both the arrays and the strings inside
        // c_info / b_info. We allocated everything via libc::calloc /
        // libc::strdup which is what libxl expects.
        unsafe { sys::libxl_domain_config_dispose(&mut self.inner); }
    }
}

// ---------------------------------------------------------------------------
// strdup helper

fn strdup(s: &str) -> Result<*mut c_char> {
    let cs = CString::new(s).map_err(|_| BackendError::internal(
        format!("string contains interior NUL: {s:?}")))?;
    let p = unsafe { libc::strdup(cs.as_ptr()) };
    if p.is_null() {
        return Err(BackendError::insufficient_resources("strdup"));
    }
    Ok(p)
}

#[allow(dead_code)]
fn null_cstring() -> *mut c_char { ptr::null_mut() }

// ---------------------------------------------------------------------------
// Tests — only the pure DomainConfigPlan layer; OwnedDomainConfig requires
// real libxl_ctx and is exercised end-to-end on a Xen host.

#[cfg(test)]
mod tests {
    use super::*;
    use rotten_apple_manifest::Profile;

    fn load(toml_str: &str) -> Profile {
        let f = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(f.path(), toml_str).unwrap();
        Profile::load(f.path()).unwrap()
    }

    fn ubuntu_profile() -> Profile {
        load(r#"
            [profile]
            name = "ubuntu-domu"
            type = "desktop"
            [meta]
            [resources]
            memory_active = "8G"
            memory_idle = "4G"
            memory_minimum = "2G"
            vcpus_active = 4
            vcpus_idle = 2
            vcpus_minimum = 1
            [storage]
            root = { kind = "block", source = "/dev/nvme0n1", mode = "rw-exclusive" }
            [[network.interfaces]]
            name = "primary"
            mac = "auto"
            egress = "any"
            [gpu]
            mode = "passthrough"
            device = "0000:00:02.0"
            [tpm]
            mode = "none"
            [autostart]
        "#)
    }

    fn windows_profile() -> Profile {
        load(r#"
            [profile]
            name = "win-appliance"
            type = "appliance"
            [meta]
            [resources]
            memory_active = "4G"
            memory_idle = "2G"
            memory_minimum = "1G"
            vcpus_active = 2
            vcpus_idle = 1
            vcpus_minimum = 1
            [storage]
            root = { kind = "qcow2", source = "/var/lib/x.qcow2", mode = "rw-exclusive" }
            [[network.interfaces]]
            name = "primary"
            mac = "auto"
            egress = "any"
            [gpu]
            mode = "virtual"
            [tpm]
            mode = "swtpm"
            [autostart]
        "#)
    }

    #[test]
    fn headroom_derives_from_the_host_and_the_manifest_pins_win() {
        // The operator's ask (2026-07-20): the guest sat at 16G/4vcpu
        // while the host idled on 44G free — max was registered equal to
        // target, so the ceiling was the boot allocation forever.
        let mut p = ubuntu_profile(); // 8G active, 4 vcpus, no maxima
        p.gpu.mode = "none".into(); // a real device rules the headroom out
        let mut plan = DomainConfigPlan::from_profile(&p, XenDomainMode::Pvh).unwrap();
        assert_eq!(plan.max_memkb, plan.target_memkb, "pure default: balloon-down only");

        // This laptop's shape: 64G host, 20 logical CPUs.
        plan.open_host_headroom(&p, 65220, 20);
        assert_eq!(plan.max_memkb, plan.target_memkb * 2,
                   "derived ceiling = 2×active (memmap tax bounds it)");
        assert_eq!(plan.max_vcpus, 20, "derived vcpu ceiling = every host CPU");
        assert_eq!(plan.target_memkb, 8 * 1024 * 1024, "target untouched");

        // A small host: the reserve caps the ceiling below 2×active,
        // but never below the boot allocation itself.
        let mut small = DomainConfigPlan::from_profile(&p, XenDomainMode::Pvh).unwrap();
        small.open_host_headroom(&p, 10240, 4); // 10G host → 5G cap < 8G active
        assert_eq!(small.max_memkb, small.target_memkb,
                   "ceiling never sinks below the boot allocation");
        assert_eq!(small.max_vcpus, 4, "vcpu ceiling never below active");

        // Explicit manifest maxima pin the derivation.
        let pinned = load(r#"
            [profile]
            name = "pinned"
            type = "desktop"
            [meta]
            [resources]
            memory_active = "8G"
            memory_idle = "4G"
            memory_minimum = "2G"
            memory_max = "48G"
            vcpus_active = 4
            vcpus_idle = 2
            vcpus_minimum = 1
            vcpus_max = 12
            [storage]
            root = { kind = "block", source = "/dev/nvme0n1", mode = "rw-exclusive" }
            [[network.interfaces]]
            name = "primary"
            mac = "auto"
            egress = "any"
            [gpu]
            mode = "virtual"
            [tpm]
            mode = "none"
            [autostart]
        "#);
        let mut plan = DomainConfigPlan::from_profile(&pinned, XenDomainMode::Pvh).unwrap();
        plan.open_host_headroom(&pinned, 65220, 20);
        assert_eq!(plan.max_memkb, 48 * 1024 * 1024, "explicit memory_max wins");
        assert_eq!(plan.max_vcpus, 12, "explicit vcpus_max wins");
    }

    #[test]
    fn plan_pvh_has_pygrub_and_paravirt_nic() {
        let p = ubuntu_profile();
        let plan = DomainConfigPlan::from_profile(&p, XenDomainMode::Pvh).unwrap();
        assert_eq!(plan.bootloader.as_deref(), Some("pygrub"));
        assert!(plan.kernel.is_none() && plan.ramdisk.is_none() && plan.cmdline.is_none(),
                "bootloader mode must not carry a direct-boot payload");
        assert_eq!(plan.nics.len(), 1);
        assert!(!plan.nics[0].nictype_is_ioemu);
        assert_eq!(plan.display, DisplayPlan::None);
    }

    fn direct_boot_profile() -> Profile {
        load(r#"
            [profile]
            name = "user-desktop"
            type = "desktop"
            [meta]
            [resources]
            memory_active = "16G"
            memory_idle = "8G"
            memory_minimum = "4G"
            vcpus_active = 4
            vcpus_idle = 4
            vcpus_minimum = 1
            [storage]
            root = { kind = "block", source = "/dev/nvme0n1", mode = "rw-exclusive" }
            [boot]
            mode = "direct"
            kernel = "/run/rotten-apple/guest/vmlinuz"
            initrd = "/run/rotten-apple/guest/initrd.img"
            cmdline = "root=/dev/mapper/ubuntu--vg-ubuntu--lv ro console=hvc0"
            [[network.interfaces]]
            name = "primary"
            [gpu]
            mode = "none"
            [tpm]
            mode = "none"
        "#)
    }

    #[test]
    fn a_guest_with_a_real_device_gets_all_its_memory_at_once() {
        let mut p = direct_boot_profile();
        p.pci_passthrough.push(rotten_apple_manifest::PciPassthrough { device: "00:02.1".into(), description: None });
        let mut plan = DomainConfigPlan::from_profile(&p, XenDomainMode::Pvh).unwrap();
        assert!(plan.cmdline.as_deref().unwrap().ends_with(" pci=noacpi"));
        plan.open_host_headroom(&p, 65220, 20);
        assert_eq!(plan.max_memkb, plan.target_memkb);
    }

    #[test]
    fn a_guest_on_the_panel_prints_there_too() {
        let mut p = direct_boot_profile();
        let line = |p: &Profile| DomainConfigPlan::from_profile(p, XenDomainMode::Pvh).unwrap().cmdline.unwrap();
        assert!(!line(&p).contains("tty0"));
        p.autostart.present_on_panel = true;
        assert!(line(&p).ends_with(&format!(" ro console=tty0 console=hvc0 {NO_SLEEP}")), "{}", line(&p));
        p.boot.cmdline = Some("console=tty1 console=hvc0".into());
        assert_eq!(line(&p), format!("console=tty1 console=hvc0 {NO_SLEEP}"), "the manifest's own choice stands");
    }

    #[test]
    fn a_virtio_gpu_guest_is_told_to_scan_its_pci_bus() {
        let mut p = direct_boot_profile();
        let plain = DomainConfigPlan::from_profile(&p, XenDomainMode::Pvh).unwrap().cmdline.unwrap();
        assert!(!plain.contains("pci="));
        p.gpu.mode = "virtio".into();
        let plan = DomainConfigPlan::from_profile(&p, XenDomainMode::Pvh).unwrap();
        assert_eq!(plan.cmdline.unwrap(), format!("{plain} pci=noacpi"));
        assert!(matches!(plan.display, DisplayPlan::None), "libxl must not add a display of its own");
    }

    #[test]
    fn plan_direct_boot_replaces_pygrub() {
        // ThinDom0's python-less dom0 cannot run pygrub — a PVH config
        // with bootloader-and-no-kernel dies in libxl_domain_create_new
        // with ERROR_INVAL (laptop, 2026-07-11). [boot] mode = "direct"
        // must yield kernel/ramdisk/cmdline and NO bootloader.
        let p = direct_boot_profile();
        let plan = DomainConfigPlan::from_profile(&p, XenDomainMode::Pvh).unwrap();
        assert!(plan.bootloader.is_none(),
                "direct boot must not also set a bootloader");
        assert_eq!(plan.kernel.as_deref(), Some("/run/rotten-apple/guest/vmlinuz"));
        assert_eq!(plan.ramdisk.as_deref(), Some("/run/rotten-apple/guest/initrd.img"));
        assert_eq!(plan.cmdline.as_deref(),
                   Some("root=/dev/mapper/ubuntu--vg-ubuntu--lv ro console=hvc0"));
    }

    #[test]
    fn plan_direct_boot_requires_kernel() {
        let mut p = direct_boot_profile();
        p.boot.kernel = None;
        let err = DomainConfigPlan::from_profile(&p, XenDomainMode::Pvh).unwrap_err();
        assert!(format!("{err:?}").contains("requires `kernel"),
                "missing kernel must be a named, actionable error: {err:?}");
    }

    #[test]
    fn plan_direct_boot_rejects_hvm() {
        let p = direct_boot_profile();
        let err = DomainConfigPlan::from_profile(&p, XenDomainMode::Hvm).unwrap_err();
        assert!(format!("{err:?}").contains("PV/PVH"),
                "HVM + direct boot must be an explicit conflict: {err:?}");
    }

    /// Fake /dev + /sys/class/nvme with one controller (serial padded the
    /// way real sysfs pads it) and one namespace.
    fn fake_nvme_tree() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let dev = t.path().join("dev");
        let sys = t.path().join("sys/class/nvme");
        std::fs::create_dir_all(dev.join("disk/by-id")).unwrap();
        std::fs::create_dir_all(sys.join("nvme0/nvme0n1")).unwrap();
        // Fictional serial: the fixture must NOT collide with a by-id
        // path that really exists on the dev machine, or the exists()
        // pass-through branch fires and the test asserts nothing.
        std::fs::write(sys.join("nvme0/serial"), "FAKESERIAL0042      \n").unwrap();
        std::fs::write(dev.join("nvme0n1"), "").unwrap();
        std::fs::write(dev.join("nvme0n1p2"), "").unwrap();
        (t, dev, sys)
    }

    #[test]
    fn resolve_by_id_nvme_via_sysfs_serial() {
        // The udev-less dom0 has no /dev/disk/by-id — the by-id name in
        // the manifest must resolve through the kernel's own sysfs serial,
        // or libxl INVALs the whole domain create (2026-07-12 boot).
        let (_t, dev, sys) = fake_nvme_tree();
        let src = "/dev/disk/by-id/nvme-Fake_Disk_2TB_FAKESERIAL0042";
        let got = resolve_disk_source_at(src, &dev, &sys).unwrap();
        assert_eq!(got, dev.join("nvme0n1").to_string_lossy());
    }

    #[test]
    fn resolve_by_id_nvme_partition_suffix() {
        let (_t, dev, sys) = fake_nvme_tree();
        let src = "/dev/disk/by-id/nvme-Fake_Disk_2TB_FAKESERIAL0042-part2";
        let got = resolve_disk_source_at(src, &dev, &sys).unwrap();
        assert_eq!(got, dev.join("nvme0n1p2").to_string_lossy());
    }

    #[test]
    fn resolve_existing_path_passes_through() {
        let (_t, dev, sys) = fake_nvme_tree();
        let existing = dev.join("nvme0n1");
        let got = resolve_disk_source_at(&existing.to_string_lossy(), &dev, &sys).unwrap();
        assert_eq!(got, existing.to_string_lossy());
    }

    #[test]
    fn resolve_wrong_serial_is_a_named_error() {
        // Serial mismatch = wrong machine or missing drive. With two NVMes
        // where the other one is the user's Windows disk, silently picking
        // a device would be a data-loss bug — it must be a loud error.
        let (_t, dev, sys) = fake_nvme_tree();
        let src = "/dev/disk/by-id/nvme-Other_Disk_1TB_DIFFERENTSERIAL";
        let err = resolve_disk_source_at(src, &dev, &sys).unwrap_err();
        let msg = format!("{err:?}");
        assert!(msg.contains("DIFFERENTSERIAL") && msg.contains("no NVMe controller"),
                "error must name the unmatched serial: {msg}");
    }

    // -----------------------------------------------------------------
    // Windows-as-domU: a root disk dom0 cannot see (ruling 7ad12b80).

    fn win(storage: &str, pci: &str) -> Profile {
        load(&format!(r#"
            [profile]
            name = "windows"
            type = "appliance"
            [meta]
            [resources]
            memory_active = "16G"
            memory_idle = "8G"
            memory_minimum = "4G"
            vcpus_active = 8
            vcpus_idle = 4
            vcpus_minimum = 2
            [storage]
            {storage}
            {pci}
        "#))
    }

    #[test]
    fn an_hvm_guest_defaults_to_uefi_not_the_legacy_bios_libxl_would_pick() {
        // THE DEFECT THIS CLOSES: nothing set b_info.u.hvm.bios, so every
        // HVM guest silently took libxl's default of SeaBIOS. A GPT/ESP
        // install cannot boot legacy BIOS — firmware never consults the
        // ESP and the guest halts at "no bootable device", naming nothing
        // about firmware. Every Windows install since 2020 is UEFI.
        let p = win(r#"root = { kind = "pci-passthrough" }"#,
                    r#"[[pci_passthrough]]
                       device = "0000:03:00.0"
                       "#);
        let plan = DomainConfigPlan::from_profile(&p, XenDomainMode::Hvm).unwrap();
        assert_eq!(plan.firmware, Some(HvmFirmware::Ovmf));
    }

    #[test]
    fn legacy_bios_is_available_but_must_be_asked_for() {
        let p = win(r#"root = { kind = "block", source = "/dev/nvme0n1" }
                       [boot]
                       firmware = "bios""#, "");
        let plan = DomainConfigPlan::from_profile(&p, XenDomainMode::Hvm).unwrap();
        assert_eq!(plan.firmware, Some(HvmFirmware::Seabios));
    }

    #[test]
    fn paravirt_guests_carry_no_firmware_rather_than_an_ignored_value() {
        // PV/PVH have no firmware at all. None here, not a value nobody
        // reads — a populated field would invite a future caller to act
        // on it.
        let p = win(r#"root = { kind = "block", source = "/dev/nvme0n1" }"#, "");
        for mode in [XenDomainMode::Pv, XenDomainMode::Pvh] {
            let plan = DomainConfigPlan::from_profile(&p, mode).unwrap();
            assert_eq!(plan.firmware, None, "{mode} must carry no firmware");
        }
    }

    #[test]
    fn an_unrecognised_firmware_is_refused_rather_than_guessed() {
        // Guessing picks a firmware that cannot boot the guest's disk and
        // reports it as "no bootable device" — a symptom naming nothing
        // about the manifest.
        let p = win(r#"root = { kind = "block", source = "/dev/nvme0n1" }
                       [boot]
                       firmware = "coreboot""#, "");
        let err = DomainConfigPlan::from_profile(&p, XenDomainMode::Hvm).unwrap_err();
        assert!(format!("{err}").contains("coreboot"), "must quote it: {err}");
    }

    #[test]
    fn pci_passthrough_root_plans_no_disk_but_carries_the_function() {
        let p = win(r#"root = { kind = "pci-passthrough" }"#,
                    r#"[[pci_passthrough]]
                       device = "0000:03:00.0"
                       description = "Toshiba XG5"
                       "#);
        let plan = DomainConfigPlan::from_profile(&p, XenDomainMode::Hvm).unwrap();
        assert!(plan.disks.is_empty(),
                "a disk dom0 cannot see must not be planned: {:?}", plan.disks);
        assert_eq!(plan.pci_devices.len(), 1);
        assert_eq!(plan.pci_devices[0].bus, 0x03);
        assert_eq!(plan.pci_devices[0].device, 0x00);
        assert_eq!(plan.pci_devices[0].function, 0);
    }

    #[test]
    fn pci_passthrough_root_without_a_function_is_refused_at_plan_time() {
        // Without this the domain is created with nothing to boot and the
        // operator meets a firmware "no bootable device" screen that says
        // nothing about the manifest.
        let p = win(r#"root = { kind = "pci-passthrough" }"#, "");
        let err = DomainConfigPlan::from_profile(&p, XenDomainMode::Hvm).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("no disk at all"), "got: {msg}");
    }

    #[test]
    fn a_function_claimed_twice_is_refused_before_libxl_sees_it() {
        let p = win(r#"root = { kind = "pci-passthrough" }"#,
                    r#"[[pci_passthrough]]
                       device = "0000:03:00.0"
                       [[pci_passthrough]]
                       device = "03:00.0"
                       "#);
        let err = DomainConfigPlan::from_profile(&p, XenDomainMode::Hvm).unwrap_err();
        assert!(format!("{err}").contains("already"), "got: {err}");
    }

    #[test]
    fn extra_disks_start_at_xvda_when_the_root_is_passed_through() {
        // The vdev letter used to derive from the loop index, which assumed
        // a root at xvda. With no root disk that left a hole at xvda and
        // started the guest's only disk at xvdb.
        let p = win(r#"root = { kind = "pci-passthrough" }
                       extra_disks = [ { kind = "qcow2", path = "/var/lib/x/data.qcow2" } ]"#,
                    r#"[[pci_passthrough]]
                       device = "0000:03:00.0"
                       "#);
        let plan = DomainConfigPlan::from_profile(&p, XenDomainMode::Hvm).unwrap();
        assert_eq!(plan.disks.len(), 1);
        assert_eq!(plan.disks[0].vdev, "xvda", "no gap where the root would be");
    }

    #[test]
    fn a_normal_root_still_takes_xvda_and_extras_follow_at_xvdb() {
        // The regression guard for the vdev change: every pre-existing
        // profile must letter exactly as it did before.
        let p = win(r#"root = { kind = "block", source = "/dev/nvme0n1" }
                       extra_disks = [ { kind = "qcow2", path = "/var/lib/x/a.qcow2" },
                                       { kind = "qcow2", path = "/var/lib/x/b.qcow2" } ]"#, "");
        let plan = DomainConfigPlan::from_profile(&p, XenDomainMode::Hvm).unwrap();
        assert_eq!(plan.disks.iter().map(|d| d.vdev.as_str()).collect::<Vec<_>>(),
                   vec!["xvda", "xvdb", "xvdc"]);
    }

    #[test]
    fn gpu_and_extra_pci_functions_both_reach_the_plan() {
        let p = win(r#"root = { kind = "block", source = "/dev/nvme0n1" }"#,
                    r#"[gpu]
                       mode = "passthrough"
                       device = "0000:00:02.0"
                       [[pci_passthrough]]
                       device = "0000:03:00.0"
                       "#);
        let plan = DomainConfigPlan::from_profile(&p, XenDomainMode::Hvm).unwrap();
        assert_eq!(plan.pci_devices.len(), 2,
                   "[gpu] and [[pci_passthrough]] must compose: {:?}", plan.pci_devices);
    }

    #[test]
    fn plan_pcidevs_carries_passthrough_gpu_bdf() {
        // Pre-2026-05-07 the manifest's [gpu] mode = "passthrough"
        // was parsed into Profile but silently dropped at the plan
        // boundary — DomainConfigPlan had no pci_devices field. Net
        // effect: guest launched with no GPU, no display, no visible
        // LUKS prompt. Pin the wiring is intact: ubuntu_profile() has
        // [gpu] passthrough device = "0000:00:02.0", the plan must
        // carry exactly that PciAddr in pci_devices.
        let p = ubuntu_profile();
        let plan = DomainConfigPlan::from_profile(&p, XenDomainMode::Pvh).unwrap();
        assert_eq!(plan.pci_devices.len(), 1,
                   "exactly one pci passthrough device expected: {:?}",
                   plan.pci_devices);
        let addr = &plan.pci_devices[0];
        assert_eq!(addr.domain, 0x0000);
        assert_eq!(addr.bus, 0x00);
        assert_eq!(addr.device, 0x02);
        assert_eq!(addr.function, 0);
    }

    #[test]
    fn plan_pcidevs_empty_when_gpu_not_passthrough() {
        // Windows profile uses gpu mode = "virtual" (cirrus emulated
        // via qemu). No PCI device should be requested.
        let p = windows_profile();
        let plan = DomainConfigPlan::from_profile(&p, XenDomainMode::Hvm).unwrap();
        assert!(plan.pci_devices.is_empty(),
                "non-passthrough gpu must yield no pci_devices: {:?}",
                plan.pci_devices);
    }

    #[test]
    fn plan_pcidevs_errors_loudly_on_passthrough_without_device() {
        // A passthrough manifest WITHOUT a device BDF is a config bug —
        // we'd otherwise silently start the guest with no GPU. Return
        // a hard error so the user knows to fill in the BDF.
        let p = load(r#"
            [profile]
            name = "no-bdf"
            type = "desktop"
            [meta]
            [resources]
            memory_active = "1G"
            memory_idle = "1G"
            memory_minimum = "512M"
            vcpus_active = 1
            vcpus_idle = 1
            vcpus_minimum = 1
            [storage]
            root = { kind = "block", source = "/dev/sda", mode = "rw-exclusive" }
            [gpu]
            mode = "passthrough"
            [tpm]
            mode = "none"
            [autostart]
        "#);
        let err = DomainConfigPlan::from_profile(&p, XenDomainMode::Pvh).unwrap_err();
        let msg = format!("{err:?}");
        assert!(msg.contains("device"),
                "error must mention missing device field: {msg}");
    }

    #[test]
    fn plan_pcidevs_errors_loudly_on_malformed_bdf() {
        // Garbage BDF should also be a hard error rather than
        // silently dropping the device.
        let p = load(r#"
            [profile]
            name = "bad-bdf"
            type = "desktop"
            [meta]
            [resources]
            memory_active = "1G"
            memory_idle = "1G"
            memory_minimum = "512M"
            vcpus_active = 1
            vcpus_idle = 1
            vcpus_minimum = 1
            [storage]
            root = { kind = "block", source = "/dev/sda", mode = "rw-exclusive" }
            [gpu]
            mode = "passthrough"
            device = "not-a-bdf"
            [tpm]
            mode = "none"
            [autostart]
        "#);
        let err = DomainConfigPlan::from_profile(&p, XenDomainMode::Pvh).unwrap_err();
        let msg = format!("{err:?}");
        assert!(msg.contains("not-a-bdf") || msg.contains("BDF"),
                "error must mention the bad input: {msg}");
    }

    #[test]
    fn plan_hvm_has_no_bootloader_and_emulated_nic() {
        let p = windows_profile();
        let plan = DomainConfigPlan::from_profile(&p, XenDomainMode::Hvm).unwrap();
        assert_eq!(plan.bootloader, None);
        assert_eq!(plan.nics.len(), 1);
        assert!(plan.nics[0].nictype_is_ioemu);
        assert_eq!(plan.display, DisplayPlan::HvmVnc);
    }

    #[test]
    fn plan_paravirt_gpu_on_pvh_gets_pv_vnc_display() {
        let p = load(r#"
            [profile]
            name = "linux-debug"
            type = "desktop"
            [meta]
            [resources]
            memory_active = "2G"
            memory_idle = "1G"
            memory_minimum = "512M"
            vcpus_active = 2
            vcpus_idle = 1
            vcpus_minimum = 1
            [storage]
            root = { kind = "block", source = "/dev/nvme0n1", mode = "rw-exclusive" }
            [[network.interfaces]]
            name = "primary"
            mac = "auto"
            egress = "any"
            [gpu]
            mode = "paravirt"
            [tpm]
            mode = "none"
            [autostart]
        "#);
        let plan = DomainConfigPlan::from_profile(&p, XenDomainMode::Pvh).unwrap();
        assert_eq!(plan.display, DisplayPlan::PvVnc);
    }

    #[test]
    fn plan_pv_display_gpu_on_pvh_gets_pv_displif() {
        // ThinDom0 ships no qemu, so gpu.mode="pv-display" must route to the
        // qemu-free vdispl+vkb path, not PvVnc, for PV/PVH guests.
        let p = load(r#"
            [profile]
            name = "linux-displif"
            type = "desktop"
            [meta]
            [resources]
            memory_active = "2G"
            memory_idle = "1G"
            memory_minimum = "512M"
            vcpus_active = 2
            vcpus_idle = 1
            vcpus_minimum = 1
            [storage]
            root = { kind = "block", source = "/dev/nvme0n1", mode = "rw-exclusive" }
            [[network.interfaces]]
            name = "primary"
            mac = "auto"
            egress = "any"
            [gpu]
            mode = "pv-display"
            [tpm]
            mode = "none"
            [autostart]
        "#);
        let plan = DomainConfigPlan::from_profile(&p, XenDomainMode::Pvh).unwrap();
        assert_eq!(plan.display, DisplayPlan::PvDisplif);
    }

    #[test]
    fn plan_pv_display_gpu_on_hvm_stays_headless() {
        // HVM display for pv-display isn't built yet; must not silently
        // fall through to PvVnc/HvmVnc or invent an error.
        let p = load(r#"
            [profile]
            name = "windows-displif"
            type = "desktop"
            [meta]
            [resources]
            memory_active = "4G"
            memory_idle = "2G"
            memory_minimum = "1G"
            vcpus_active = 2
            vcpus_idle = 1
            vcpus_minimum = 1
            [storage]
            root = { kind = "block", source = "/dev/nvme0n1", mode = "rw-exclusive" }
            [gpu]
            mode = "pv-display"
            [tpm]
            mode = "none"
            [autostart]
        "#);
        let plan = DomainConfigPlan::from_profile(&p, XenDomainMode::Hvm).unwrap();
        assert_eq!(plan.display, DisplayPlan::None);
    }

    #[test]
    fn plan_none_gpu_keeps_guest_headless() {
        let p = load(r#"
            [profile]
            name = "service"
            type = "service"
            [meta]
            [resources]
            memory_active = "1G"
            memory_idle = "1G"
            memory_minimum = "512M"
            vcpus_active = 1
            vcpus_idle = 1
            vcpus_minimum = 1
            [storage]
            root = { kind = "qcow2", path = "/var/lib/service.qcow2", mode = "rw-exclusive" }
            [gpu]
            mode = "none"
            [tpm]
            mode = "none"
            [autostart]
        "#);
        let plan = DomainConfigPlan::from_profile(&p, XenDomainMode::Hvm).unwrap();
        assert_eq!(plan.display, DisplayPlan::None);
    }

    #[test]
    fn run_seed_disk_plan_appends_readonly_after_existing() {
        // Root only (1 disk): the seed becomes xvdb, read-only, raw block.
        let d = run_seed_disk_plan("/dev/loop8", 1);
        assert_eq!(d.vdev, "xvdb");
        assert!(!d.readwrite, "cloud-init seed is read-only");
        assert_eq!(d.format, DiskFormat::Raw);
        assert_eq!(d.backend, DiskBackend::Phy);
        assert_eq!(d.source, "/dev/loop8");
        // Root + 2 extras (3 disks, xvda..xvdc): the seed lands at xvdd,
        // never colliding with the outbox/guest-esp that precede it.
        assert_eq!(run_seed_disk_plan("/dev/loop8", 3).vdev, "xvdd");
    }

    #[test]
    fn plan_disk_strips_phy_prefix() {
        // build a profile inline with an explicit phy: source
        let p = load(r#"
            [profile]
            name = "x"
            type = "desktop"
            [meta]
            [resources]
            memory_active = "1G"
            memory_idle = "1G"
            memory_minimum = "512M"
            vcpus_active = 1
            vcpus_idle = 1
            vcpus_minimum = 1
            [storage]
            root = { kind = "block", source = "phy:/dev/sda", mode = "rw-exclusive" }
            [tpm]
            mode = "none"
            [autostart]
        "#);
        let plan = DomainConfigPlan::from_profile(&p, XenDomainMode::Pvh).unwrap();
        assert_eq!(plan.disks[0].source, "/dev/sda",
                   "phy: prefix should be stripped — libxl wants the bare path");
        assert_eq!(plan.disks[0].vdev, "xvda");
        assert!(plan.disks[0].readwrite);
        // kind="block" must map to the phy backend with raw format —
        // anything else corrupts data on a real block device.
        assert_eq!(plan.disks[0].backend, DiskBackend::Phy);
        assert_eq!(plan.disks[0].format, DiskFormat::Raw);
    }

    #[test]
    fn plan_qcow2_disk_uses_qdisk_backend() {
        // Cloud images and instance overlays are qcow2. They MUST go
        // through the qemu-disk backend; the phy backend would feed the
        // qcow2 header to the guest as if it were the boot sector and
        // the domain would never get past initial vcpu execution.
        let p = load(r#"
            [profile]
            name = "x"
            type = "appliance"
            [meta]
            [resources]
            memory_active = "2G"
            memory_idle = "1G"
            memory_minimum = "512M"
            vcpus_active = 1
            vcpus_idle = 1
            vcpus_minimum = 1
            [storage]
            root = { kind = "qcow2", path = "/var/lib/x.qcow2", mode = "rw-exclusive" }
            [tpm]
            mode = "none"
            [autostart]
        "#);
        let plan = DomainConfigPlan::from_profile(&p, XenDomainMode::Hvm).unwrap();
        assert_eq!(plan.disks[0].backend, DiskBackend::Qdisk,
            "qcow2 disks must use the qemu-disk backend");
        assert_eq!(plan.disks[0].format, DiskFormat::Qcow2);
    }

    #[test]
    fn pick_format_backend_known_kinds() {
        assert_eq!(pick_format_backend("block"),  (DiskFormat::Raw,   DiskBackend::Phy));
        assert_eq!(pick_format_backend("phy"),    (DiskFormat::Raw,   DiskBackend::Phy));
        assert_eq!(pick_format_backend("raw"),    (DiskFormat::Raw,   DiskBackend::Qdisk));
        assert_eq!(pick_format_backend("qcow2"),  (DiskFormat::Qcow2, DiskBackend::Qdisk));
        assert_eq!(pick_format_backend("vhd"),    (DiskFormat::Vhd,   DiskBackend::Qdisk));
        assert_eq!(pick_format_backend("vhdx"),   (DiskFormat::Vhd,   DiskBackend::Qdisk));
        // Regression: shipped in ubuntu-desktop.example.toml, silently
        // planned as qcow2+qdisk until 2026-08-18.
        assert_eq!(pick_format_backend("passthrough"),
                   (DiskFormat::Raw, DiskBackend::Phy));
    }

    #[test]
    fn pick_format_backend_unknown_defaults_to_qdisk_qcow2() {
        // Defensive default: phy+raw on the wrong kind silently corrupts
        // a real block device. qdisk+qcow2 just fails to attach if the
        // file isn't qcow2 — recoverable, not destructive.
        assert_eq!(pick_format_backend("vmdk"), (DiskFormat::Qcow2, DiskBackend::Qdisk));
        assert_eq!(pick_format_backend(""),     (DiskFormat::Qcow2, DiskBackend::Qdisk));
    }

    #[test]
    fn plan_extra_disks_get_sequential_vdevs() {
        let p = load(r#"
            [profile]
            name = "x"
            type = "desktop"
            [meta]
            [resources]
            memory_active = "1G"
            memory_idle = "1G"
            memory_minimum = "512M"
            vcpus_active = 1
            vcpus_idle = 1
            vcpus_minimum = 1
            [storage]
            root = { kind = "block", source = "/dev/nvme0n1", mode = "rw-exclusive" }
            extra_disks = [
                { kind = "block", source = "/dev/sdb", mode = "rw-exclusive" },
                { kind = "block", source = "/dev/sdc", mode = "ro" },
            ]
            [tpm]
            mode = "none"
            [autostart]
        "#);
        let plan = DomainConfigPlan::from_profile(&p, XenDomainMode::Pvh).unwrap();
        assert_eq!(plan.disks.len(), 3);
        assert_eq!(plan.disks[0].vdev, "xvda");
        assert_eq!(plan.disks[1].vdev, "xvdb");
        assert_eq!(plan.disks[2].vdev, "xvdc");
        assert!(plan.disks[1].readwrite);
        assert!(!plan.disks[2].readwrite, "ro should map to readwrite=false");
    }

    #[test]
    fn rakey_loop_disk_gets_fixed_xvdz_and_stays_read_only() {
        let p = load(r#"
            [profile]
            name = "x"
            type = "desktop"
            [meta]
            [resources]
            memory_active = "1G"
            memory_idle = "1G"
            memory_minimum = "512M"
            vcpus_active = 1
            vcpus_idle = 1
            vcpus_minimum = 1
            [storage]
            root = { kind = "block", source = "/dev/nvme0n1", mode = "rw-exclusive" }
            extra_disks = [
                { kind = "block", source = "/dev/sdb", mode = "rw-exclusive" },
                { kind = "block", source = "/dev/loop5", mode = "ro" },
            ]
            [tpm]
            mode = "none"
            [autostart]
        "#);
        let plan = DomainConfigPlan::from_profile(&p, XenDomainMode::Pvh).unwrap();
        assert_eq!(plan.disks[1].vdev, "xvdb");
        assert_eq!(plan.disks[2].source, "/dev/loop5");
        assert_eq!(plan.disks[2].vdev, "xvdz");
        assert!(!plan.disks[2].readwrite);
    }

    #[test]
    fn plan_uses_active_resources_for_target() {
        let p = ubuntu_profile();
        let plan = DomainConfigPlan::from_profile(&p, XenDomainMode::Pvh).unwrap();
        assert_eq!(plan.max_vcpus, 4);
        // 8 GiB = 8388608 KiB
        assert_eq!(plan.target_memkb, 8 * 1024 * 1024);
        assert_eq!(plan.max_memkb, plan.target_memkb,
                   "we balloon down only — max == target");
    }

    #[test]
    fn plan_path_falls_back_when_source_absent() {
        let p = load(r#"
            [profile]
            name = "x"
            type = "desktop"
            [meta]
            [resources]
            memory_active = "1G"
            memory_idle = "1G"
            memory_minimum = "512M"
            vcpus_active = 1
            vcpus_idle = 1
            vcpus_minimum = 1
            [storage]
            root = { kind = "qcow2", path = "/tmp/x.qcow2", mode = "rw-exclusive" }
            [tpm]
            mode = "none"
            [autostart]
        "#);
        let plan = DomainConfigPlan::from_profile(&p, XenDomainMode::Hvm).unwrap();
        assert_eq!(plan.disks.len(), 1);
        assert_eq!(plan.disks[0].source, "/tmp/x.qcow2");
    }

    #[test]
    fn plan_name_passed_through() {
        let p = ubuntu_profile();
        let plan = DomainConfigPlan::from_profile(&p, XenDomainMode::Pvh).unwrap();
        assert_eq!(plan.name, "ubuntu-domu");
    }

    #[test]
    fn default_bridge_prefers_xenbr0_when_present() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("xenbr0/bridge")).unwrap();
        std::fs::create_dir_all(root.path().join("virbr0/bridge")).unwrap();
        assert_eq!(default_bridge_name_from(root.path()), "xenbr0");
    }

    #[test]
    fn default_bridge_falls_back_to_first_detected_bridge() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("virbr0/bridge")).unwrap();
        assert_eq!(default_bridge_name_from(root.path()), "virbr0");
    }

    // ---- PARTUUID resolution (no udev) ------------------------------------

    /// Build a fake /sys/class/block with kernel-shaped uevent files.
    fn fake_sys_block(dir: &std::path::Path, devs: &[(&str, &str, &str)]) {
        for (name, devtype, partuuid) in devs {
            let d = dir.join(name);
            std::fs::create_dir_all(&d).unwrap();
            let mut u = format!("MAJOR=259\nMINOR=1\nDEVNAME={name}\nDEVTYPE={devtype}\n");
            if !partuuid.is_empty() {
                u.push_str(&format!("PARTUUID={partuuid}\n"));
            }
            std::fs::write(d.join("uevent"), u).unwrap();
        }
    }

    #[test]
    fn a_partuuid_resolves_to_its_device_node_without_udev() {
        let t = tempfile::tempdir().unwrap();
        let sys = t.path().join("sys");
        std::fs::create_dir_all(&sys).unwrap();
        fake_sys_block(&sys, &[
            ("nvme0n1",   "disk",      ""),
            ("nvme0n1p1", "partition", "0e90f3a3-4e41-4bc5-b16c-8f2fec7262ce"),
            ("nvme0n1p3", "partition", "70c211d6-4c5a-4684-aad9-215148c4b978"),
        ]);
        let got = resolve_partuuid_at(
            "70c211d6-4c5a-4684-aad9-215148c4b978",
            std::path::Path::new("/dev"),
            &sys,
        ).unwrap();
        assert_eq!(got, "/dev/nvme0n1p3");
    }

    /// TRANSPORT-INDEPENDENT, which is the entire point: the same code path
    /// must resolve a SATA partition. This project has no SATA hardware to
    /// test on -- that is the audit's own premise -- so the fixture carries
    /// the kernel's documented shape for `sd*`, and this test is the only
    /// place the SATA case is exercised at all.
    #[test]
    fn the_same_resolution_works_for_sata_which_we_cannot_test_on_metal() {
        let t = tempfile::tempdir().unwrap();
        let sys = t.path().join("sys");
        std::fs::create_dir_all(&sys).unwrap();
        fake_sys_block(&sys, &[
            ("sda",  "disk",      ""),
            ("sda3", "partition", "abcdef01-2345-6789-abcd-ef0123456789"),
        ]);
        let got = resolve_partuuid_at(
            "abcdef01-2345-6789-abcd-ef0123456789",
            std::path::Path::new("/dev"),
            &sys,
        ).unwrap();
        assert_eq!(got, "/dev/sda3");
    }

    /// GPT UUIDs are case-insensitive in practice; a manifest written with
    /// upper-case must not silently fail to match a lower-case uevent.
    #[test]
    fn partuuid_matching_is_case_insensitive() {
        let t = tempfile::tempdir().unwrap();
        let sys = t.path().join("sys");
        std::fs::create_dir_all(&sys).unwrap();
        fake_sys_block(&sys, &[("sda3", "partition", "abcdef01-2345-6789-abcd-ef0123456789")]);
        assert!(resolve_partuuid_at(
            "ABCDEF01-2345-6789-ABCD-EF0123456789",
            std::path::Path::new("/dev"), &sys).is_ok());
    }

    /// A WHOLE DISK HAS NO PARTUUID -- measured on this host
    /// (`/sys/class/block/nvme0n1/uevent` reports DEVTYPE=disk and no
    /// PARTUUID). So this mechanism cannot be the only one, and asking for a
    /// PARTUUID that does not exist must REFUSE rather than fall through to
    /// some disk that happens to be first.
    #[test]
    fn an_absent_partuuid_refuses_rather_than_guessing() {
        let t = tempfile::tempdir().unwrap();
        let sys = t.path().join("sys");
        std::fs::create_dir_all(&sys).unwrap();
        fake_sys_block(&sys, &[
            ("nvme0n1", "disk", ""),
            ("sda",     "disk", ""),
        ]);
        let err = resolve_partuuid_at(
            "70c211d6-4c5a-4684-aad9-215148c4b978",
            std::path::Path::new("/dev"), &sys).unwrap_err();
        assert!(format!("{err}").contains("matches no block device"));
    }

    #[test]
    fn an_empty_partuuid_is_refused() {
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(t.path()).unwrap();
        assert!(resolve_partuuid_at("", std::path::Path::new("/dev"), t.path()).is_err());
    }

    /// THE HOST ORACLE: against this machine's REAL sysfs, the resolver must
    /// find the actual root partition. Skips elsewhere.
    #[test]
    fn resolves_this_hosts_real_root_partuuid() {
        let sys = std::path::Path::new("/sys/class/block");
        let uevent = std::path::Path::new("/sys/class/block/nvme0n1p3/uevent");
        if !uevent.exists() {
            return;
        }
        let text = std::fs::read_to_string(uevent).unwrap();
        let Some(uuid) = text.lines().find_map(|l| l.strip_prefix("PARTUUID=")) else {
            return;
        };
        assert_eq!(
            resolve_partuuid_at(uuid.trim(), std::path::Path::new("/dev"), sys).unwrap(),
            "/dev/nvme0n1p3",
            "the kernel's own PARTUUID must resolve back to the device it came from"
        );
    }
}
