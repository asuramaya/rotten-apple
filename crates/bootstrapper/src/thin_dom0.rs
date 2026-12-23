//! ThinDom0 install plan — v0.0.7 destination shape.
//!
//! Architectural decision (2026-05-06, user-explicit, supersedes the
//! v0.0.1 "lift Ubuntu into dom0" expedient documented at lib.rs:1):
//!
//! Target shape is the canonical Xen layout: a thin dom0 (E-cores,
//! 2-4 GB, no DE, just busybox + Xen tooling + rotten-apple) that
//! orchestrates everything-as-guest, including the user's own Ubuntu
//! desktop. The v0.0.1 lift made the user's existing Ubuntu install
//! BECOME dom0; that gave us a working orchestrator end-to-end against
//! real Xen, but it has architectural problems:
//!
//!   1. dom0-as-desktop holds RAM hostage from the balloon driver.
//!   2. The iGPU is welded to dom0, so it can't be leased to a SteamOS
//!      guest.
//!   3. Any browser tab in dom0 has hypervisor privileges.
//!
//! The thin shape solves all three.
//!
//! NON-DESTRUCTIVE BY CONSTRUCTION (sacred Ubuntu image rule):
//!
//! The user's existing Ubuntu install must remain bootable as bare
//! metal at all times. The bootstrapper writes a separate dom0 image
//! to a NEW location and adds a NEW GRUB entry. It never modifies the
//! user's rootfs partition, fstab, kernel, or initramfs. The bare-metal
//! Ubuntu menuentry stays untouched (we verify this post-update-grub).
//!
//! Layout:
//!
//!   /boot/rotten-apple/vmlinuz                     ← dom0 kernel (copy of host's)
//!   /boot/rotten-apple/thin-dom0.cpio.gz           ← dom0 rootfs (lives in RAM at boot)
//!   /etc/default/grub.d/41-rotten-apple-thindom0.cfg
//!     └─ adds a custom menuentry that boots Xen + the above kernel +
//!        the cpio.gz as the dom0 rootfs.
//!   /var/lib/rotten-apple/                         ← persistent state, bind-mounted into dom0
//!   /etc/rotten-apple/user-desktop.toml            ← guest manifest auto-launched by cockpit
//!
//! Boot picture:
//!
//! ```text
//! GRUB
//!  |- Ubuntu (bare metal - sacred, untouched)
//!  `- rotten-apple ThinDom0
//!      -> Xen
//!      -> dom0 (initrd-only Linux, ~150 MB in RAM, our cockpit on tty1)
//!      -> cockpit can start the user-desktop guest:
//!          * disk = host's existing root partition (PHY backend, RAW format)
//!          * the user's existing kernel + initramfs + GNOME boots inside
//!          * display path = PV framebuffer for v0.1; Looking Glass later
//! ```
//!
//! This module owns the planning data structure and a planner that
//! derives it from the host. Actual rootfs build, GRUB write, and
//! manifest generation come in sibling modules (rootfs.rs, grub.rs,
//! user_desktop.rs — landing as separate commits). The planner is
//! testable today against fake mountinfo; real-host fields go through
//! commands (uname, blkid) which are split out so tests don't hit them.

use std::path::{Path, PathBuf};

use rotten_apple_detect::{CpuTopology, Detection};

use crate::thin_dom0_efi::{
    EspStageInputs, EspLocation, ensure_nvram_entry, find_esp_mount, render_xen_cfg,
    stage_esp,
};
use crate::thin_dom0_grub::{
    self, GrubEntryInputs, boot_mount_device_from_mountinfo, discover_xen_image_under,
};
use crate::thin_dom0_manifest::{UserDesktopInputs, UserDesktopDisplayMode, render_user_desktop_manifest};
use crate::thin_dom0_rootfs::{RootfsSpec, build_rootfs};

/// Hard-capped dom0 sizing for ThinDom0. The dom0 runs busybox +
/// xen-tools + the rotten-apple cockpit; idle footprint is still
/// small and one E-core is enough. The large allocation goes to the
/// user-desktop guest (THINDOM0_USER_DESKTOP_MEM_MB), not dom0 —
/// dom0 is the thin orchestrator, not a workload.
///
/// The catch is boot-time staging: the current ThinDom0 image carries
/// the full host /lib/modules tree, which makes the compressed initrd
/// ~250 MB and the loaded initrd region ~400 MB on this laptop. Xen
/// must hold the compressed blob, the unpacked tmpfs rootfs, and the
/// kernel/runtime overhead at the same time. 1 GiB failed in practice
/// with `Initramfs unpacking failed: write error` followed by
/// `No working init found` (2026-05-15 nested repro against the real
/// staged image). 2 GiB then also failed once firmware bundling grew the
/// cpio to ~264 MiB compressed / ~413 MiB unpacked (23k files): the SAME
/// `Initramfs unpacking failed: write error` → dom0 panics BEFORE /init,
/// no log, black screen — this was the multi-week "ThinDom0 won't boot"
/// blocker, misread as a framebuffer fault. QEMU-sim differential
/// (2026-06-12): 2048 panics, 3072 unpacks and reaches `xenstore ready=1`
/// + cockpit handoff. 4096 gives headroom over that floor so a little
/// more firmware/modules can't re-cross it. The 1 GiB steady-state ideal
/// ([[feedback_dom0_sizing]]) is a STEADY-STATE target; this is the
/// transient unpack peak — balloon dom0 down post-boot via `xl mem-set`.
pub const THINDOM0_DOM0_MEM_MB: u64 = 4096;
/// The `max:` ceiling on the Xen `dom0_mem=` cmdline — the most RAM dom0 may
/// balloon UP to post-boot. `dom0-memd` boots dom0 at `THINDOM0_DOM0_MEM_MB`,
/// shrinks it to the 1 GiB steady floor once the unpack peak is freed, and
/// grows it back toward this ceiling on guest/pressure demand. Must be >=
/// `THINDOM0_DOM0_MEM_MB` (Xen rejects a `max:` below the boot allocation)
/// and should match `dom0-memd`'s `--max-mb`.
pub const THINDOM0_DOM0_MEM_MAX_MB: u64 = 4096;
/// dom0 vCPUs: ONE. The keystone (operator, 2026-05-07: "about 1gb 1
/// core"; reaffirmed 2026-11-16). dom0 orchestrates; it does not paint.
/// The guest desktop reaches the panel by zero-copy KMS scanout (decision
/// 92ca3e14): the iGPU's display engine reads the guest's pages and scales
/// them, so no dom0 CPU touches a pixel. A 4-vCPU interim (3213b31) paid
/// for the CPU blit and was reverted once scanout landed. If zero-copy
/// falls back on some machine, the fix is the scanout path, never more
/// dom0 cores; the CPU blit is a degraded safety net, not a design point.
pub const THINDOM0_DOM0_VCPUS: u32 = 1;

/// Guest-side login hook for hvc* consoles (see lift Step 3b). Kept as a
/// const so the file lift installs and the file a human reads in
/// /etc/profile.d are provably the same bytes.
pub const HVC_RESIZE_SH: &str = r##"# rotten-apple (ThinDom0): the Xen PV console carries no window size, so a
# guest login on hvc* believes 80x24 while dom0's panel console is much
# larger, and every TUI renders in a corner. Ask the terminal where the
# cursor lands at 999,999 and adopt that as the real size. Installed by
# `rotten-apple lift`; safe to delete — worst case is small terminals.
_ra_tty=$(tty 2>/dev/null) || _ra_tty=
case "$-@$_ra_tty" in
    *i*@/dev/hvc*)
        if command -v resize >/dev/null 2>&1; then
            eval "$(resize 2>/dev/null)" >/dev/null 2>&1
        else
            _ra_old=$(stty -g 2>/dev/null)
            if [ -n "$_ra_old" ]; then
                stty raw -echo min 0 time 5 2>/dev/null
                printf '\033[s\033[999;999H\033[6n\033[u'
                _ra_pos=$(dd count=1 2>/dev/null)
                stty "$_ra_old" 2>/dev/null
                _ra_pos=${_ra_pos##*\[}
                _ra_rows=${_ra_pos%%;*}
                _ra_cols=${_ra_pos##*;}; _ra_cols=${_ra_cols%%R*}
                case "$_ra_rows$_ra_cols" in
                    ''|*[!0-9]*) ;;
                    *) stty rows "$_ra_rows" cols "$_ra_cols" 2>/dev/null ;;
                esac
            fi
        fi
        # The VC under this console is Linux fbcon — say so, or TUIs
        # negotiate vt220-era capabilities.
        export TERM=linux
        unset _ra_old _ra_pos _ra_rows _ra_cols
        ;;
esac
unset _ra_tty
"##;

#[derive(Debug, Clone)]
pub struct ThinDom0Plan {
    /// Where the dom0 kernel will be installed on the host.
    pub kernel_path: PathBuf,
    /// Where the dom0 initrd (= the entire dom0 rootfs as a cpio.gz)
    /// will be installed.
    pub initrd_path: PathBuf,
    /// Source kernel to copy into `kernel_path`. Defaults to the
    /// running kernel (`/boot/vmlinuz-$(uname -r)`).
    pub kernel_source: PathBuf,
    /// dom0 sizing — hard-capped to `THINDOM0_DOM0_*` constants. The
    /// orchestrator workload doesn't grow with host RAM, so we don't
    /// follow the v0.0.1 planner here.
    pub dom0_mem_mb: u64,
    /// `max:` ceiling for post-boot balloon-up (see [`THINDOM0_DOM0_MEM_MAX_MB`]).
    pub dom0_mem_max_mb: u64,
    pub dom0_vcpus: u32,
    /// Physical CPU index to pin dom0 to. On hybrid CPUs this is the
    /// first E-core (so dom0 never steals P-core cycles from the
    /// user-desktop guest). None on uniform CPUs (xen will round-
    /// robin, which is fine for a 1-vcpu dom0).
    pub dom0_pinned_cpu: Option<u32>,
    /// The user's existing root device — the LV / partition / LUKS
    /// node that holds the rootfs. Identifies "what to mount as /" for
    /// display purposes; the actual passthrough goes through
    /// `user_root_disk` so pygrub can read the guest's /boot from
    /// neighbouring partitions.
    pub user_root_device: PathBuf,
    /// UUID of `user_root_device`. Used to lock the GRUB entry to the
    /// right partition by-uuid (so it survives device renumbering).
    pub user_root_uuid: String,
    /// Parent block device (whole disk) backing `user_root_device`.
    /// e.g. /dev/nvme1n1 for an LV→LUKS→partition→disk chain. dom0 reads
    /// this at install time to discover the boot/EFI partitions.
    ///
    /// NOTE: this is NO LONGER what the guest receives. Whole-disk
    /// passthrough handed the guest the ESP too — and the ESP is the
    /// firmware's COMMONS (\EFI\ubuntu\, \EFI\Dell\, \EFI\xen\ all live
    /// there side by side), not the guest's property. Giving it away left
    /// dom0 with nowhere on the machine to keep persistent state, and let
    /// a routine `grub-install` inside the guest overwrite the bootloader
    /// that starts RA. The guest now gets PARTITIONS (see
    /// `user_root_partition` / `boot_partition`); dom0 keeps the ESP.
    /// Ruling f37f1318, 2026-07-12.
    pub user_root_disk: PathBuf,
    /// The partition that actually carries the user's root — the LUKS
    /// container in an LV→LUKS→partition→disk chain (e.g.
    /// /dev/disk/by-id/nvme-<model>_<serial>-part3). This is what the
    /// guest receives as its root disk. The guest's initrd finds LUKS on
    /// it, unlocks it, activates LVM, and mounts `root=` exactly as on
    /// bare metal — it never needed the whole disk, only this.
    pub user_root_partition: PathBuf,
    /// The separate /boot partition (e.g. …-part2), when one exists.
    /// Handed to the guest so its fstab `/boot` mount (by-UUID) resolves
    /// and kernel upgrades inside the guest land somewhere real. `None`
    /// when /boot is on the root filesystem — then there is nothing extra
    /// to pass.
    pub boot_partition: Option<PathBuf>,
    /// TPM auto-unlock identity (LUKS UUID + mapper name from the host's
    /// /etc/crypttab), `None` = feature OFF. See
    /// `thin_dom0_manifest::derive_guest_unlock`.
    pub guest_unlock: Option<crate::thin_dom0_manifest::GuestUnlock>,
    /// Filesystem type of the user's root (`ext4`, `btrfs`, `xfs`, …).
    /// Surfaced in the plan summary so the user sees what the guest
    /// will be booting against; not used for anything else yet.
    pub user_root_fstype: String,
    /// Where /etc/rotten-apple/ lives on the host. The dom0 mounts a
    /// bind from here so persistent state (manifests, lease registry,
    /// audit log) survives reboots.
    pub persistent_state_dir: PathBuf,
    /// GRUB menuentry name. Defaults to "rotten-apple ThinDom0".
    pub grub_entry_name: String,
    /// True when /boot is a separate filesystem from /. Drives whether
    /// GRUB paths get a "/boot" prefix and whether the boot UUID
    /// differs from the rootfs UUID.
    pub has_separate_boot: bool,
    /// UUID of the partition GRUB will `search --set=root` for. Equal
    /// to `user_root_uuid` when /boot is on /, or to the /boot
    /// partition's UUID otherwise.
    pub boot_fs_uuid: String,
    /// Filename (no directory) of the Xen image discovered in /boot,
    /// e.g. "xen-4.20-amd64.gz". Bare-metal xen-system-amd64 drops it.
    pub xen_image_basename: PathBuf,
    /// PCI BDF of the framebuffer GPU (the one driving fb0 — the
    /// iGPU on this user's Optimus laptop). Passed to the user-desktop
    /// guest manifest as the GPU to passthrough so the daily driver
    /// gets native graphics. None when no framebuffer GPU is detected
    /// (headless server) — the guest then falls back to PV.
    pub framebuffer_gpu_bdf: Option<String>,
    /// PCI functions claimed by GUEST MANIFESTS that are not the
    /// framebuffer GPU — a guest's own NVMe controller, NIC, or USB host
    /// controller. Bound to xen-pciback at boot via the dom0 cmdline.
    ///
    /// Empty on every host built before the Windows guest; empty renders a
    /// byte-identical cmdline, which is the regression bar for a boot-path
    /// change.
    pub guest_pci_bdfs: Vec<String>,
    /// ESP block device (e.g. /dev/nvme0n1p1) when the host is UEFI
    /// AND a xen-*.efi image exists in /boot. Drives the native-EFI
    /// boot path (thin_dom0_efi): ESP staging + chainload GRUB entries
    /// + NVRAM entry. None on BIOS hosts or when the .efi is missing —
    /// GRUB then keeps the classic multiboot2 entries (which only
    /// break on GRUB 2.14 *EFI*; see thin_dom0_efi module docs).
    pub esp_device: Option<PathBuf>,
    /// vfat UUID of `esp_device` (e.g. "B6D5-2FF2"), for the GRUB
    /// chainload entries' `search --set=root`.
    pub esp_fs_uuid: Option<String>,
    /// If true, executors print steps without running them.
    pub dry_run: bool,
    /// Overrule `thin_dom0_efi::guard_signed_artifact` — i.e. knowingly write
    /// an unsigned hypervisor over a signed one (without it the signed one is
    /// RETAINED and the lift continues), or over one we could not read. Defaults false everywhere; the operator
    /// must ask for it by name (`--force-unsigned`). It exists because a
    /// guard with no override becomes a reason to stop running the guard.
    pub force_unsigned: bool,
}

#[derive(Debug)]
pub enum ThinDom0Error {
    PreFlight(String),
}

impl std::fmt::Display for ThinDom0Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ThinDom0Error::PreFlight(s) => write!(f, "pre-flight failed: {s}"),
        }
    }
}

impl std::error::Error for ThinDom0Error {}

pub type Result<T> = std::result::Result<T, ThinDom0Error>;

impl ThinDom0Plan {
    /// Probe the host and produce a plan. Reads `/proc/self/mountinfo`
    /// to find the user's root device, runs `uname -r` and `blkid` to
    /// fill the rest. Pure for the parts that don't need root.
    pub fn for_this_host(dry_run: bool) -> Result<Self> {
        let detection = Detection::run();
        let topo = CpuTopology::probe();
        let _ = rotten_apple_detect::plan(&detection, &topo);

        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo")
            .map_err(|e| ThinDom0Error::PreFlight(
                format!("read /proc/self/mountinfo: {e}")))?;
        let root = parse_user_root_from_mountinfo(&mountinfo)?;

        let uuid = uuid_for_device(&root.device)?;
        let fstype = root.fstype.clone();

        let release = uname_release()?;
        let kernel_source = PathBuf::from(format!("/boot/vmlinuz-{release}"));
        if !kernel_source.exists() {
            return Err(ThinDom0Error::PreFlight(format!(
                "kernel image {} not found — is /boot mounted? \
                 (uname -r returned {release:?})",
                kernel_source.display())));
        }

        // /boot may or may not be a separate partition. When separate,
        // GRUB scripts use partition-relative paths (no "/boot" prefix)
        // and search for the /boot partition's UUID. When /boot is on
        // /, paths keep the "/boot" prefix and search uses the rootfs
        // UUID.
        let boot_dev = boot_mount_device_from_mountinfo(&mountinfo);
        let (has_separate_boot, boot_fs_uuid) = match &boot_dev {
            Some(dev) => (true, uuid_for_device(dev)?),
            None      => (false, uuid.clone()),
        };

        // Resolve to a stable /dev/disk/by-id/ path so the guest manifest
        // doesn't break when NVMe controller enumeration order changes
        // between reboots (which CAN swap nvme0n1 ↔ nvme1n1 on multi-
        // controller hosts — Linux + Windows split across two NVMe disks
        // is the canonical case here). Falls back to canonical path if
        // by-id isn't populated for some reason.
        let user_root_disk = stable_disk_path_for(&parent_disk_for(&root.device)?);

        // The partitions the guest actually receives. Whole-disk
        // passthrough is retired (ruling f37f1318): it handed the guest
        // the ESP, which is the firmware's commons and dom0's only
        // possible home on a machine whose disks are otherwise entirely
        // spoken for. Same by-id stable naming as the disk — backend-xen's
        // resolve_disk_source() understands the `-partN` suffix and maps
        // it through /sys/class/nvme serial matching in the udev-less dom0.
        let user_root_partition =
            stable_partition_path_for(&parent_partition_for(&root.device)?);
        let boot_partition = boot_dev.as_deref().map(stable_partition_path_for);

        let xen_image_basename = discover_xen_image_under(Path::new("/boot"))
            .ok_or_else(|| ThinDom0Error::PreFlight(
                "no xen-*.gz image found in /boot — is xen-system-amd64 \
                 installed? Run `apt install xen-system-amd64` first or \
                 `rotten-apple lift --execute` (the v0.0.1 lift handles \
                 the apt install for you).".to_string()))?;

        // Native-EFI boot path (thin_dom0_efi): needs BOTH a mounted ESP and
        // the packaged xen-*.efi sibling of the .gz. The .efi check happens
        // HERE (plan time) so grub_entry_inputs and execute() can't disagree
        // about which shape we're in.
        //
        // THE TWO CAUSES ARE KEPT APART NOW, and they were not. This used to
        // read `esp_mount_device_from_mountinfo(..).filter(|_| xen_efi.exists())`,
        // folding "no ESP" and "no packaged xen .efi" into ONE `None` — so the
        // operator could not be told which of two very different problems they
        // had, and a THIRD case (a UEFI host whose ESP is at /efi, or
        // unmounted) silently became the first. Found by Ptah VIII auditing
        // #33 against a machine that is not this one.
        //
        // The fallback is still the same, deliberately: this planner does NOT
        // refuse here. `detect`'s !is_uefi blocker is where the UEFI
        // requirement (ruling a87a750b) is enforced, and duplicating a refusal
        // in a second place is how two refusals drift apart. What changes is
        // that the reason is now SAID rather than swallowed.
        let esp = find_esp_mount(&mountinfo);
        let xen_efi_present =
            Path::new("/boot").join(xen_image_basename.with_extension("efi")).exists();
        match (&esp, xen_efi_present) {
            (EspLocation::NotMounted, _) => eprintln!(
                "    [efi] no vfat ESP at any of {:?} — falling back to \
                 BIOS-style multiboot2 GRUB entries. On a UEFI host this means \
                 the ESP is unmounted or lives somewhere unusual, NOT that this \
                 machine is BIOS; `rotten-apple detect` is what refuses a \
                 genuine BIOS host.",
                crate::thin_dom0_efi::ESP_MOUNTPOINT_CANDIDATES),
            (EspLocation::At { mountpoint, .. }, false) => eprintln!(
                "    [efi] ESP found at {} but /boot has no packaged \
                 {}.efi — falling back to BIOS-style multiboot2 GRUB entries. \
                 This is a MISSING PACKAGE, not a missing ESP.",
                mountpoint.display(), xen_image_basename.display()),
            (EspLocation::At { .. }, true) => {}
        }
        let esp_device = esp.device().map(PathBuf::from).filter(|_| xen_efi_present);
        let esp_fs_uuid = match &esp_device {
            Some(dev) => Some(uuid_for_device(dev)?),
            None => None,
        };

        // ThinDom0 hard-caps: the dom0 is busybox + xen-tools + cockpit;
        // the planner sizes for "Ubuntu desktop in dom0" which needs
        // far more. Memory is floored at 2 GiB because the current
        // initrd no longer unpacks reliably under a 1 GiB cap.
        // On hybrid CPUs we pin to the first E-core so dom0 never
        // contends with the user-desktop guest's P-cores.
        let dom0_mem_mb = THINDOM0_DOM0_MEM_MB;
        let dom0_mem_max_mb = THINDOM0_DOM0_MEM_MAX_MB;
        let dom0_vcpus = THINDOM0_DOM0_VCPUS;
        // Pinning is meaningless if we're already inside a Xen domain
        // — /sys/devices/cpu_core/cpus reflects dom0's pinned view,
        // not bare-metal physical CPUs, so picking "first E-core"
        // here would lie. Skip the pin and tell the user.
        let dom0_pinned_cpu = if is_running_under_xen() {
            None
        } else {
            topo.e_cores.first().copied()
        };

        // Computed BEFORE the literal so the paths are still borrowable:
        // these are the controllers dom0's own root, ESP and state volume
        // hang off, and nothing may hide them from it.
        let dom0_reserved = dom0_reserved_pci_functions(&[
            Some(user_root_disk.as_path()),
            esp_device.as_deref(),
            Some(user_root_partition.as_path()),
        ]);
        let guest_unlock =
            crate::thin_dom0_manifest::guest_unlock_for_this_host(&user_root_partition);
        Ok(ThinDom0Plan {
            // Refusal is the default; the operator opts out by name.
            force_unsigned: false,
            kernel_path: PathBuf::from("/boot/rotten-apple/vmlinuz"),
            initrd_path: PathBuf::from("/boot/rotten-apple/thin-dom0.cpio.gz"),
            kernel_source,
            dom0_mem_mb,
            dom0_mem_max_mb,
            dom0_vcpus,
            dom0_pinned_cpu,
            user_root_device: root.device,
            user_root_uuid: uuid,
            user_root_fstype: fstype,
            user_root_disk,
            user_root_partition,
            boot_partition,
            guest_unlock,
            persistent_state_dir: PathBuf::from("/var/lib/rotten-apple"),
            grub_entry_name: "rotten-apple ThinDom0".to_string(),
            has_separate_boot,
            boot_fs_uuid,
            xen_image_basename,
            guest_pci_bdfs: match &dom0_reserved {
                // WE COULD NOT WORK OUT WHICH CONTROLLERS ARE dom0's, so we
                // hand NOTHING to any guest. Fails safe in the direction
                // that matters: nothing is unbound from dom0, dom0 boots,
                // and a guest wanting passthrough refuses to start naming
                // the device it wanted. The opposite default — proceed
                // unguarded — risks dom0 losing root, ESP and state volume
                // mid-boot, which is not recoverable in place.
                Dom0Reserved::Undetermined(inputs) => {
                    eprintln!("    [plan] REFUSING all guest PCI passthrough: could not \
                               determine dom0's own storage controllers from {inputs:?}. \
                               dom0 will boot; guests claiming a device will not start.");
                    Vec::new()
                }
                Dom0Reserved::Known { unresolved, .. } => {
                    if !unresolved.is_empty() {
                        eprintln!("    [plan] WARNING: dom0 controller unresolved for \
                                   {unresolved:?} — the reserve list may be incomplete");
                    }
                    guest_pci_bdfs_from_dir(
                        Path::new("/etc/rotten-apple"),
                        framebuffer_gpu_bdf().as_deref(),
                        dom0_reserved.functions())
                }
            },
            framebuffer_gpu_bdf: framebuffer_gpu_bdf(),
            esp_device,
            esp_fs_uuid,
            dry_run,
        })
    }

    /// Build the inputs to `thin_dom0_grub::render_grub_script` from
    /// this plan. Computes partition-relative paths based on whether
    /// /boot is a separate filesystem.
    pub fn grub_entry_inputs(&self) -> GrubEntryInputs {
        // When /boot is a separate fs, paths in the GRUB entry are
        // relative to the /boot fs root (so "rotten-apple/vmlinuz",
        // not "boot/rotten-apple/vmlinuz"). When /boot is on /, they
        // need the "boot/" prefix to anchor at the rootfs.
        let strip_boot = |p: &Path| -> PathBuf {
            let s = p.to_string_lossy();
            let trimmed = s.trim_start_matches('/');
            match trimmed.strip_prefix("boot/") {
                Some(rest) if self.has_separate_boot => PathBuf::from(rest),
                _ => PathBuf::from(trimmed),
            }
        };
        let xen_image = if self.has_separate_boot {
            // xen-system-amd64 drops the .gz directly under /boot, so
            // partition-relative is just the basename.
            self.xen_image_basename.clone()
        } else {
            let mut p = PathBuf::from("boot");
            p.push(&self.xen_image_basename);
            p
        };
        GrubEntryInputs {
            entry_name: self.grub_entry_name.clone(),
            boot_fs_uuid: self.boot_fs_uuid.clone(),
            xen_image,
            dom0_kernel: strip_boot(&self.kernel_path),
            dom0_initrd: strip_boot(&self.initrd_path),
            dom0_mem_mb: self.dom0_mem_mb,
            dom0_mem_max_mb: self.dom0_mem_max_mb,
            dom0_vcpus: self.dom0_vcpus,
            user_root_uuid: self.user_root_uuid.clone(),
            dom0_pinned_cpu: self.dom0_pinned_cpu,
            framebuffer_gpu_bdf: self.framebuffer_gpu_bdf.clone(),
            hide_pci_bdfs: self.guest_pci_bdfs.clone(),
            // ParavirtOnly default: dom0 keeps the framebuffer GPU so cockpit
            // is visible on the laptop panel. Passthrough (lease the GPU to
            // the guest) is a later explicit step. See [[display_model]].
            display_mode: crate::thin_dom0_manifest::UserDesktopDisplayMode::ParavirtOnly,
            esp_fs_uuid: self.esp_fs_uuid.clone(),
        }
    }

    /// Render the executable shell script that the install will write
    /// to /etc/grub.d/41_rotten_apple_thindom0. Pure — no I/O.
    pub fn render_grub_script(&self) -> String {
        thin_dom0_grub::render_grub_script(&self.grub_entry_inputs())
    }

    /// Recovery path: skip apt + rootfs build + kernel copy. Only
    /// rewrite the GRUB script + run update-grub + verify both
    /// menuentries are present. Used when a previous `execute()` got
    /// far enough to land the cpio.gz but the GRUB step bombed (e.g.
    /// a renderer bug shipped a script that update-grub rejected).
    /// `execute()` is the default install path; this is for surgical
    /// recovery only.
    pub fn execute_grub_only(&self) -> Result<()> {
        eprintln!("==> rotten-apple ThinDom0 install: GRUB-ONLY recovery");
        eprintln!("    Assumes a prior `--execute` already wrote the cpio.gz,");
        eprintln!("    kernel, and host-side manifest. Only the GRUB step is");
        eprintln!("    redone. For a clean install, drop --grub-only.");
        eprintln!();

        let cpio = &self.initrd_path;
        let kernel = &self.kernel_path;
        if !cpio.exists() {
            return Err(ThinDom0Error::PreFlight(format!(
                "{} missing — run `sudo rotten-apple lift --execute` (without \
                 --grub-only) first to build the cpio.gz.",
                cpio.display())));
        }
        if !kernel.exists() {
            return Err(ThinDom0Error::PreFlight(format!(
                "{} missing — kernel was never copied. Run \
                 `sudo rotten-apple lift --execute` first.", kernel.display())));
        }
        let cpio_kb = std::fs::metadata(cpio).map(|m| m.len() / 1024).unwrap_or(0);
        eprintln!("    [verify cpio]   {} ({} KB) — OK",  cpio.display(),  cpio_kb);
        eprintln!("    [verify kernel] {} — OK", kernel.display());

        let grub_script_path = Path::new("/etc/grub.d/41_rotten_apple_thindom0");
        let grub_script = self.render_grub_script();
        if self.dry_run {
            eprintln!("    [grub script] would write {} ({} bytes, chmod 0755)",
                      grub_script_path.display(), grub_script.len());
            eprintln!("    [update-grub] would run update-grub");
            return Ok(());
        }
        std::fs::write(grub_script_path, &grub_script).map_err(|e|
            ThinDom0Error::PreFlight(format!(
                "write {}: {e}", grub_script_path.display())))?;
        chmod_executable(grub_script_path)?;
        eprintln!("    [grub script] → {}", grub_script_path.display());

        let out = std::process::Command::new("update-grub").output()
            .map_err(|e| ThinDom0Error::PreFlight(
                format!("spawn update-grub: {e}")))?;
        if !out.status.success() {
            return Err(ThinDom0Error::PreFlight(format!(
                "update-grub exit={}: {}",
                out.status, String::from_utf8_lossy(&out.stderr))));
        }
        eprintln!("    [update-grub] OK");

        verify_grub_dual_entry(&self.grub_entry_name)?;

        eprintln!();
        eprintln!("==> GRUB-only recovery complete.");
        eprintln!("    GRUB entries:");
        eprintln!("      · 'Ubuntu' (bare metal, untouched, default)");
        eprintln!("      · {:?} (new)", self.grub_entry_name);
        eprintln!("    Reboot and pick the ThinDom0 entry to boot into it.");
        Ok(())
    }

    /// Execute the install. Replaces the v0.0.1 lift end-to-end:
    ///   1. Build the dom0 cpio.gz (mmdebstrap + bake binary + /init).
    ///   2. Copy the host kernel to /boot/rotten-apple/vmlinuz.
    ///   3. Write the user-desktop guest manifest under /etc/rotten-apple/.
    ///   4. Drop /etc/grub.d/41_rotten_apple_thindom0, chmod +x.
    ///   5. update-grub.
    ///   6. Verify bare-metal Ubuntu entry survived AND new ThinDom0
    ///      entry is present.
    ///
    /// Bare-metal Ubuntu stays the GRUB default — user can always
    /// boot back to stock by picking it.
    pub fn execute(&self) -> Result<()> {
        // WHERE ARE WE? The three answers behave differently and the old
        // code collapsed them to a bool, which hid a silent no-op (see
        // `xen_role_from`). The text this replaced described the RETIRED
        // v0.0.1 FatDom0 architecture — it promised the new entry would
        // land "alongside the existing FatDom0 entry (which stays as a
        // fallback)", and that entry has not existed since the ThinDom0
        // pivot. Documentation-by-code, teaching a shape that is gone.
        let role = xen_role_from(
            Path::new("/proc/xen"),
            std::fs::read_to_string("/proc/xen/capabilities").ok().as_deref(),
            std::fs::read_to_string("/sys/hypervisor/type").ok().as_deref(),
        );
        if role == XenRole::DomU && !self.dry_run {
            return Err(ThinDom0Error::PreFlight(domu_lift_refusal()));
        }
        eprintln!("==> rotten-apple ThinDom0 install: {}{}",
                  if self.dry_run { "DRY RUN" } else { "EXECUTE" },
                  match role {
                      XenRole::BareMetal => "",
                      XenRole::Dom0 => " (from dom0)",
                      XenRole::DomU => " (from a guest — DRY RUN only)",
                  });
        eprintln!("    user root:        {}", self.user_root_device.display());
        eprintln!("    parent disk:      {} (handed to user-desktop guest)",
                  self.user_root_disk.display());
        eprintln!("    dom0 kernel:      {} -> {}",
                  self.kernel_source.display(), self.kernel_path.display());
        eprintln!("    dom0 initrd:      {}", self.initrd_path.display());
        eprintln!("    GRUB entry:       {:?}", self.grub_entry_name);
        eprintln!();

        // Step -1: PRESERVE BEFORE ANYTHING WRITES.
        //
        // ORDERING IS THE ENTIRE MECHANISM. This first sat next to the
        // kernel copy, which reads later than it looks: the rootfs build
        // (step 1) packs STRAIGHT ONTO /boot/rotten-apple/thin-dom0.cpio.gz,
        // so by the time a step-2 preserve ran, the old image was already
        // gone and it would have copied the NEW one aside — reporting
        // success while destroying exactly what it exists to protect. A
        // preservation that runs after the overwrite is worse than none,
        // because it claims a safety it does not provide. Caught in the
        // dry-run output before it ever ran for real.
        if let Some(dir) = self.kernel_path.parent() {
            match preserve_staged_assets(dir, self.dry_run)? {
                Preserved::NothingStaged =>
                    eprintln!("    [preserve] nothing staged yet — first lift"),
                // RESTORABLE, not bootable: the boot path reads the ESP
                // and these are kept in /boot/rotten-apple, so falling
                // back means copying them over the ESP's copies first.
                Preserved::Kept(paths) => eprintln!(
                    "    [preserve] {} fallback asset(s) kept BEFORE any write. To fall \
                     back: copy them over /boot/efi/EFI/xen/{{vmlinuz,initrd.cpio.gz}} — \
                     RESTORABLE, not directly bootable.", paths.len()),
            }
        }

        // Step 0: ensure the rootfs builder's tools are installed. The
        // user wants "ready to reboot" — no surprise dependency walls
        // mid-install. apt-get install is idempotent and quiet.
        if !self.dry_run {
            apt_install_dependencies()?;
        } else {
            eprintln!("    [apt] would `apt-get install -y mmdebstrap cpio`");
        }

        // Step 1: build the cpio.gz. The framebuffer GPU was detected
        // at plan time; install pipes it through to the user-desktop
        // manifest so the daily driver gets native graphics.
        if let Some(bdf) = &self.framebuffer_gpu_bdf {
            eprintln!("    [gpu] iGPU at {bdf} → user-desktop guest passthrough");
        } else {
            eprintln!("    [gpu] no framebuffer GPU detected → guest falls back to PV");
        }
        // Production default is ParavirtOnly: dom0 keeps the iGPU so cockpit
        // stays visible on the laptop panel and the guest renders to a PV
        // display. Passthrough (guest takes the physical iGPU, dom0 goes
        // headless, reached over SSH) is the eventual daily-driver target —
        // flipped here once visible boot is solid. (Decision 2026-06-03.)
        let user_desktop_facts = crate::thin_dom0_manifest::UserDesktopHostFacts::from(self);
        let user_desktop_manifest = render_user_desktop_manifest(&user_desktop_facts, &UserDesktopInputs {
            gpu_bdf: self.framebuffer_gpu_bdf.clone(),
            display_mode: UserDesktopDisplayMode::ParavirtOnly,
            tpm_mode: rotten_apple_manifest::TpmMode::None,
            autostart_enabled: true,
            present_on_panel: true,
        });
        // Second profile baked alongside: an always-visible paravirtual view
        // for passphrase / LUKS bring-up. Never autostarted — cockpit offers
        // it as the manual fallback when the primary guest can't surface its
        // own console.
        let user_desktop_visible_manifest = render_user_desktop_manifest(&user_desktop_facts, &UserDesktopInputs {
            gpu_bdf: self.framebuffer_gpu_bdf.clone(),
            display_mode: UserDesktopDisplayMode::ParavirtOnly,
            tpm_mode: rotten_apple_manifest::TpmMode::None,
            autostart_enabled: false,
            present_on_panel: false,
        });
        let cli_binary = std::env::current_exe()
            .map_err(|e| ThinDom0Error::PreFlight(
                format!("could not locate own binary path: {e}")))?;
        let release = uname_release()?;
        let authorized_ssh_keys = collect_user_ssh_keys();
        if authorized_ssh_keys.is_empty() {
            eprintln!("    [ssh] WARNING — no SSH public keys found for invoking user. \
                      \n           dom0 will be unreachable while the user-desktop guest holds \
                      \n           the iGPU. Add a key to ~/.ssh/authorized_keys (or generate \
                      \n           one with ssh-keygen) and re-run, or accept the limitation.");
        } else {
            let n = authorized_ssh_keys.lines().filter(|l| !l.trim().is_empty()).count();
            eprintln!("    [ssh] {n} authorized key(s) baked → dom0 reachable as `ssh root@<dom0-ip>` from guest");
        }
        // WiFi: dom0 owns the radio, guests reach it only via NAT (operator
        // ruling). Harvested from the host's NetworkManager keyfiles at lift
        // time — never print SSIDs-with-PSKs, count + driver name only.
        let wifi_networks = collect_wifi_networks();
        let wifi_driver = host_wireless_driver();
        if wifi_networks.is_empty() {
            eprintln!("    [wifi] no known networks harvested from NetworkManager — \
                      \n           dom0 uplink falls back to the first wired interface");
        } else {
            eprintln!("    [wifi] {} known network(s) harvested from NetworkManager \
                      → baked into wpa_supplicant.conf", wifi_networks.len());
        }
        match &wifi_driver {
            Some(d) => eprintln!("    [wifi] wireless driver: {d}"),
            None    => eprintln!("    [wifi] no wireless NIC detected — wired/NAT uplink only"),
        }
        let wifi_module_holders = wifi_driver
            .as_deref()
            .map(host_wifi_module_holders)
            .unwrap_or_default();
        if !wifi_module_holders.is_empty() {
            eprintln!(
                "    [wifi] op-mode module(s) holding the driver: {}",
                wifi_module_holders.join(", ")
            );
        }
        let host_loaded_modules = host_loaded_modules();
        eprintln!(
            "    [modules] seeding the closure with all {} host-loaded modules \
             (runtime request_module deps are invisible to modules.dep)",
            host_loaded_modules.len()
        );
        // Hardware census: per-machine inventory, gathered while the
        // native drivers still own everything (a routine per lift, never
        // a hand harvest — the HP/Lenovo portability rule; under Xen,
        // dom0's simpledrm can't even read the panel's mode list).
        let hardware_census = crate::hardware_census::gather(Path::new("/"));
        for line in &hardware_census.summary {
            eprintln!("    [census] {line}");
        }
        let spec = RootfsSpec {
            rotten_apple_binary: cli_binary,
            user_desktop_manifest: user_desktop_manifest.clone(),
            user_desktop_visible_manifest,
            user_desktop_host_facts: user_desktop_facts,
            framebuffer_gpu_bdf: self.framebuffer_gpu_bdf.clone(),
            framebuffer_gpu_driver: framebuffer_gpu_driver(),
            authorized_ssh_keys,
            wifi_networks,
            wifi_driver,
            wifi_module_holders,
            host_loaded_modules,
            output_cpio: self.initrd_path.clone(),
            workdir: PathBuf::from("/var/cache/rotten-apple/dom0-rootfs"),
            suite: host_ubuntu_codename().unwrap_or_else(|| "noble".to_string()),
            xen_version: xen_version_from_image(&self.xen_image_basename)
                .unwrap_or_else(|| "4.20".to_string()),
            mirror: "http://archive.ubuntu.com/ubuntu".to_string(),
            kernel_release: release.clone(),
            hardware_census,
        };
        build_rootfs(&spec, self.dry_run).map_err(|e| ThinDom0Error::PreFlight(
            format!("build rootfs: {e}")))?;

        // Step 2: copy host kernel. Preservation already ran BEFORE the
        // rootfs build — see the comment there for why the ordering is
        // the whole point.
        copy_kernel(&self.kernel_source, &self.kernel_path, self.dry_run)?;

        // Step 2.5: native-EFI boot path — stage xen.efi + kernel +
        // rootfs + xen.cfg onto the ESP and ensure the NVRAM entry.
        // Runs on EVERY lift so the ESP copies track /boot/rotten-apple
        // (the 2026-07-08 manual bring-up staging went stale on the
        // very next lift — never again). Skipped on BIOS hosts.
        if let Some(esp_dev) = &self.esp_device {
            let esp_inputs = EspStageInputs {
                esp_mount: PathBuf::from("/boot/efi"),
                xen_efi_source: Path::new("/boot")
                    .join(self.xen_image_basename.with_extension("efi")),
                kernel_source: self.kernel_path.clone(),
                initrd_source: self.initrd_path.clone(),
            };
            let xen_cfg = render_xen_cfg(&self.grub_entry_inputs());
            stage_esp(&esp_inputs, &xen_cfg, self.dry_run, self.force_unsigned)
                .map_err(|e| ThinDom0Error::PreFlight(e.to_string()))?;
            match partition_number_of(esp_dev) {
                Some(part) => {
                    let disk = parent_disk_for(esp_dev)?;
                    ensure_nvram_entry(&disk, part, self.dry_run);
                }
                None => eprintln!(
                    "    [nvram] cannot parse partition number from {} — \
                     skipping NVRAM entry (GRUB chainload entries still work)",
                    esp_dev.display()),
            }
        } else {
            eprintln!("    [esp] no ESP + xen-*.efi pair detected — BIOS-style \
                       multiboot2 GRUB entries only");
        }

        // Step 2b: dom0's HOME. ThinDom0 runs from RAM and owns no
        // partition, so without this it forgets everything at every
        // reboot — including, once the mesh lands, its own identity.
        // state.img (ext4-in-a-file, loop-mounted at /var/lib/rotten-apple)
        // and guest-esp.img (the guest's synthetic ESP) both live in
        // \rotten-apple\ on the ESP, which is the firmware's commons and
        // the one writable surface on this machine that no guest owns.
        // Create-if-missing: state.img will hold the node key, so a re-lift
        // must never wipe it. See thin_dom0_esp_state (ruling f37f1318).
        if let (Some(esp_dev), Some(esp_uuid)) = (&self.esp_device, &self.esp_fs_uuid) {
            let _ = esp_dev;
            let state_inputs = crate::thin_dom0_esp_state::EspStateInputs {
                esp_mount: PathBuf::from("/boot/efi"),
                esp_fs_uuid: esp_uuid.clone(),
            };
            crate::thin_dom0_esp_state::stage_esp_state(&state_inputs, self.dry_run)
                .map_err(|e| ThinDom0Error::PreFlight(format!("esp state: {e}")))?;
        } else {
            eprintln!("    [esp-state] no ESP — dom0 has no persistent home; \
                       logs fall back to /boot-host and a debug stick");
        }

        // Step 3: persist the user-desktop manifest on host (in addition to
        // baking it into the cpio). Lets the user `cat /etc/rotten-apple/...`
        // from their daily desktop without booting ThinDom0 — faster review.
        let host_manifest = Path::new("/etc/rotten-apple/user-desktop.toml");
        if self.dry_run {
            eprintln!("    [bake host manifest] would write {} ({} bytes)",
                      host_manifest.display(), user_desktop_manifest.len());
        } else {
            if let Some(parent) = host_manifest.parent() {
                std::fs::create_dir_all(parent).map_err(|e| ThinDom0Error::PreFlight(
                    format!("mkdir {}: {e}", parent.display())))?;
            }
            std::fs::write(host_manifest, &user_desktop_manifest).map_err(|e|
                ThinDom0Error::PreFlight(
                    format!("write {}: {e}", host_manifest.display())))?;
            eprintln!("    [bake host manifest] → {}", host_manifest.display());
        }

        // Step 3b: hvc console winsize hook — a GUEST-side integration
        // artifact, but the host filesystem IS the guest filesystem
        // (partition passthrough), so lift is its natural installer. The
        // Xen PV console ring carries no winsize: a guest login on hvc0
        // believes 80x24 while dom0's 4K panel console is 240x75, and
        // every TUI renders in a corner (metal 2026-07-19, boot #14 —
        // reported as "resolution does not scale"). The hook self-sizes
        // interactive hvc* logins via the cursor-position query.
        let resize_hook = Path::new("/etc/profile.d/rotten-apple-hvc-resize.sh");
        if self.dry_run {
            eprintln!("    [hvc resize hook] would write {} ({} bytes)",
                      resize_hook.display(), HVC_RESIZE_SH.len());
        } else {
            std::fs::write(resize_hook, HVC_RESIZE_SH).map_err(|e|
                ThinDom0Error::PreFlight(
                    format!("write {}: {e}", resize_hook.display())))?;
            eprintln!("    [hvc resize hook] → {}", resize_hook.display());
        }

        // Step 4: GRUB script.
        let grub_script_path = Path::new("/etc/grub.d/41_rotten_apple_thindom0");
        let grub_script = self.render_grub_script();
        if self.dry_run {
            eprintln!("    [grub script] would write {} ({} bytes, chmod 0755)",
                      grub_script_path.display(), grub_script.len());
        } else {
            std::fs::write(grub_script_path, &grub_script).map_err(|e|
                ThinDom0Error::PreFlight(
                    format!("write {}: {e}", grub_script_path.display())))?;
            chmod_executable(grub_script_path)?;
            eprintln!("    [grub script] → {}", grub_script_path.display());
        }

        // Step 5: update-grub.
        if self.dry_run {
            eprintln!("    [update-grub] would run update-grub");
        } else {
            let out = std::process::Command::new("update-grub").output()
                .map_err(|e| ThinDom0Error::PreFlight(
                    format!("spawn update-grub: {e}")))?;
            if !out.status.success() {
                return Err(ThinDom0Error::PreFlight(format!(
                    "update-grub exit={}: {}",
                    out.status, String::from_utf8_lossy(&out.stderr))));
            }
            eprintln!("    [update-grub] OK");
        }

        // Step 6: verify both entries are present in the new grub.cfg.
        if !self.dry_run {
            verify_grub_dual_entry(&self.grub_entry_name)?;
        }

        eprintln!();
        eprintln!("==> ThinDom0 install complete.");
        eprintln!("    GRUB entries:");
        eprintln!("      · 'Ubuntu' (bare metal, untouched, default)");
        eprintln!("      · {:?} (normal)", self.grub_entry_name);
        eprintln!("      · {:?} (recovery, no autostart)", self.grub_entry_name);
        eprintln!("    First boot: prefer '{} (recovery, no autostart)' for bring-up.",
                  self.grub_entry_name);
        eprintln!("    That lands in cockpit on tty1 without auto-firing the");
        eprintln!("    user-desktop guest. Once dom0 looks healthy, start the");
        eprintln!("    guest from cockpit using /etc/rotten-apple/user-desktop.toml.");
        eprintln!("    Recovery: pick 'Ubuntu' (no Xen) at GRUB to return to stock.");
        Ok(())
    }
}

/// What preserving the currently-staged dom0 assets did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Preserved {
    /// Nothing was staged yet — a first lift. Nothing to lose.
    NothingStaged,
    /// The existing assets were copied aside under these paths.
    Kept(Vec<PathBuf>),
}

/// The suffix a staged asset is preserved under: the kernel RELEASE it
/// belongs to, e.g. `7.0.0-27-generic`.
///
/// Self-describing on purpose. A numbered generation (`.1`, `.2`) tells a
/// successor nothing about what it is holding, and the whole reason these
/// files matter is that apt has already deleted the kernel they came from
/// — the name is the last record of which one.
pub fn preserve_suffix_for(vmlinuz: &Path) -> String {
    std::fs::read(vmlinuz).ok()
        .and_then(|b| crate::kernel_drift::bzimage_release(&b).ok())
        .unwrap_or_else(|| "unknown-release".to_string())
}

/// Copy the currently-staged dom0 kernel and initrd aside BEFORE a lift
/// overwrites them.
///
/// WHY THIS EXISTS. `copy_kernel` was a plain `fs::copy` onto
/// /boot/rotten-apple/vmlinuz, and the rootfs builder writes straight
/// over thin-dom0.cpio.gz. So a re-lift silently destroyed BOTH the only
/// image that has ever booted this machine and — measured — the only
/// surviving copy of its kernel: /boot has vmlinuz-7.0.0-29 and -30, and
/// apt has already garbage-collected vmlinuz-7.0.0-27-generic. The staged
/// copy is the last one in existence (task #35, finding 9ff89ac1).
///
/// A fresh build is the RIGHT move — it is the only way today's fixes
/// reach a boot — but "rebuild" and "destroy the fallback" are separable,
/// and only one of them was ever chosen.
///
/// Returns Err rather than warning when preservation fails: the caller is
/// about to overwrite, and a failure here means the overwrite is
/// irreversible. That is a refusal, not a note.
pub fn preserve_staged_assets(dir: &Path, dry_run: bool) -> Result<Preserved> {
    let vmlinuz = dir.join("vmlinuz");
    let cpio = dir.join("thin-dom0.cpio.gz");
    let present: Vec<&Path> = [vmlinuz.as_path(), cpio.as_path()]
        .into_iter().filter(|p| p.exists()).collect();
    if present.is_empty() {
        return Ok(Preserved::NothingStaged);
    }
    let suffix = preserve_suffix_for(&vmlinuz);
    let mut kept = Vec::new();
    for src in present {
        let name = src.file_name().and_then(|n| n.to_str()).unwrap_or("asset");
        let dst = dir.join(format!("{name}.{suffix}"));
        if dst.exists() {
            // Already preserved for this release — do NOT overwrite it
            // with whatever is staged now. The older copy is the one that
            // has survived longest, and clobbering it here would defeat
            // the entire purpose on the second lift.
            eprintln!("    [preserve] {} already exists — keeping the older copy",
                      dst.display());
            kept.push(dst);
            continue;
        }
        if dry_run {
            eprintln!("    [preserve] would keep {} -> {}", src.display(), dst.display());
            kept.push(dst);
            continue;
        }
        std::fs::copy(src, &dst).map_err(|e| ThinDom0Error::PreFlight(format!(
            "REFUSING THE LIFT: could not preserve {} -> {}: {e}. The staged dom0 is \
             about to be overwritten, and for the kernel that is irreversible — apt has \
             already deleted the vmlinuz it came from. Free space or fix permissions \
             first.", src.display(), dst.display())))?;
        eprintln!("    [preserve] kept {} -> {}", src.display(), dst.display());
        kept.push(dst);
    }
    Ok(Preserved::Kept(kept))
}

fn copy_kernel(src: &Path, dst: &Path, dry_run: bool) -> Result<()> {
    if dry_run {
        eprintln!("    [kernel] would copy {} -> {}", src.display(), dst.display());
        return Ok(());
    }
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent).map_err(|e| ThinDom0Error::PreFlight(
            format!("mkdir {}: {e}", parent.display())))?;
    }
    std::fs::copy(src, dst).map_err(|e| ThinDom0Error::PreFlight(
        format!("copy {} -> {}: {e}", src.display(), dst.display())))?;
    eprintln!("    [kernel] {} -> {}", src.display(), dst.display());
    Ok(())
}

fn chmod_executable(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perm = std::fs::metadata(path).map_err(|e| ThinDom0Error::PreFlight(
        format!("stat {}: {e}", path.display())))?.permissions();
    perm.set_mode(0o755);
    std::fs::set_permissions(path, perm).map_err(|e| ThinDom0Error::PreFlight(
        format!("chmod 755 {}: {e}", path.display())))
}

fn verify_grub_dual_entry(thindom0_name: &str) -> Result<()> {
    let cfg = std::fs::read_to_string("/boot/grub/grub.cfg").map_err(|e|
        ThinDom0Error::PreFlight(format!("read /boot/grub/grub.cfg: {e}")))?;
    let has_bare_metal = cfg.matches("menuentry 'Ubuntu").count() >= 1;
    if !has_bare_metal {
        return Err(ThinDom0Error::PreFlight(
            "bare-metal Ubuntu menuentry missing from grub.cfg after \
             update-grub. Refusing to leave the system without a recovery \
             path. Restore from /etc/grub.d/ defaults and re-run.".into()));
    }
    let has_thindom0 = cfg.contains(&format!("menuentry '{thindom0_name}'"));
    if !has_thindom0 {
        return Err(ThinDom0Error::PreFlight(format!(
            "ThinDom0 menuentry {thindom0_name:?} missing from grub.cfg \
             after update-grub. Did 41_rotten_apple_thindom0 emit anything? \
             Try: `sh -x /etc/grub.d/41_rotten_apple_thindom0` to debug.")));
    }
    eprintln!("    [verify] OK — bare-metal Ubuntu + ThinDom0 entries both present");
    Ok(())
}

/// Collect SSH public keys that should be authorized to log in as root
/// on dom0. Reads:
///
///   1. $SUDO_USER's ~/.ssh/authorized_keys (most users have keys here
///      from prior `ssh-copy-id` to their own machine)
///   2. $SUDO_USER's ~/.ssh/id_*.pub (their own pubkeys — they can log
///      in to dom0 with the matching private key)
///
/// Returns the concatenated content suitable for /root/.ssh/authorized_keys.
/// Empty when nothing found — caller decides whether that's a hard
/// failure or a warning.
fn collect_user_ssh_keys() -> String {
    let user = std::env::var("SUDO_USER").ok()
        .filter(|u| !u.is_empty() && u != "root")
        .or_else(|| std::env::var("USER").ok());
    let home = match user.as_deref() {
        Some(u) => PathBuf::from(format!("/home/{u}")),
        None    => return String::new(),
    };
    if !home.exists() {
        return String::new();
    }
    let ssh = home.join(".ssh");
    let mut out = String::new();

    // authorized_keys verbatim — the user already curated who has access
    if let Ok(s) = std::fs::read_to_string(ssh.join("authorized_keys")) {
        out.push_str(&s);
        if !out.ends_with('\n') {
            out.push('\n');
        }
    }

    // *.pub — their own public keys, so they can ssh from this same
    // machine using their private key. Skip duplicates trivially by
    // checking substring presence.
    if let Ok(rd) = std::fs::read_dir(&ssh) {
        for entry in rd.flatten() {
            let name = entry.file_name();
            let name_s = name.to_string_lossy();
            if !name_s.ends_with(".pub") {
                continue;
            }
            if let Ok(s) = std::fs::read_to_string(entry.path())
                && !out.contains(s.trim())
            {
                out.push_str(&s);
                if !out.ends_with('\n') {
                    out.push('\n');
                }
            }
        }
    }
    out
}

/// True when the running system is itself a Xen domain (typically the
/// v0.0.1 FatDom0 lift). Used to skip operations whose results are
/// meaningless inside a domain — most importantly E-core pinning,
/// because /sys reflects dom0's pinned vcpu view, not bare-metal
/// physical CPUs. install-thindom0 still runs fine from inside Xen
/// (it just produces a cpio + GRUB entry), but the resulting boot
/// won't have an accurate dom0 pin until the user re-runs it from
/// bare-metal Ubuntu.
fn is_running_under_xen() -> bool {
    !matches!(xen_role_from(
        std::path::Path::new("/proc/xen"),
        std::fs::read_to_string("/proc/xen/capabilities").ok().as_deref(),
        std::fs::read_to_string("/sys/hypervisor/type").ok().as_deref(),
    ), XenRole::BareMetal)
}

/// Where `lift` is running. The three cases behave differently enough that
/// collapsing them to a bool (which `is_running_under_xen` was) hides a
/// real bug — see [`xen_role_from`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XenRole {
    /// No hypervisor. The normal lift, first-time or update.
    BareMetal,
    /// The privileged domain. Under ThinDom0 this is a RAM-rooted busybox
    /// with no apt and no cargo, so lift does not run here in practice —
    /// but it is a distinct answer, not "some kind of guest".
    Dom0,
    /// An unprivileged domain. Under ThinDom0 this is the operator's own
    /// desktop, and it is where an "update" would most naturally be typed.
    DomU,
}

/// Classify by the same evidence Xen itself publishes: `/proc/xen` exists
/// in any Xen domain, and `/proc/xen/capabilities` contains `control_d`
/// only in the privileged one.
///
/// WHY THIS IS NOT A BOOL. Lift writes the EFI chainload entry to the ESP,
/// and under ThinDom0 the ESP belongs to dom0 — the guest is handed its
/// root and boot partitions and nothing else. So in a domU there is no
/// `/boot/efi` to find, `esp_device` comes back `None`, and lift SILENTLY
/// degrades to "BIOS-style multiboot2 entries only", writing a GRUB config
/// into the guest's own `/boot` — a partition that does not drive this
/// machine's boot at all — and reporting success. Nothing fails. The next
/// reboot simply ignores everything that was just written.
///
/// That is the worst available outcome: an update that reports success and
/// changes nothing. Hence a named role and a refusal, not a bool.
pub fn xen_role_from(
    proc_xen: &std::path::Path,
    capabilities: Option<&str>,
    hypervisor_type: Option<&str>,
) -> XenRole {
    let in_xen = proc_xen.exists()
        || hypervisor_type.map(|s| s.trim() == "xen").unwrap_or(false);
    if !in_xen {
        return XenRole::BareMetal;
    }
    match capabilities {
        Some(c) if c.split_whitespace().any(|t| t == "control_d") => XenRole::Dom0,
        // No capabilities file readable but we ARE in Xen: an unprivileged
        // domain cannot read one, so DomU is the safe reading. Guessing
        // Dom0 here would re-enable the silent-no-op path.
        _ => XenRole::DomU,
    }
}

/// The message a domU gets instead of a silent no-op. Pure so the wording
/// is under test — this is the text that has to stop someone from
/// believing their update landed.
pub fn domu_lift_refusal() -> String {
    "refusing to lift from inside an unprivileged Xen domain.\n\n\
     You are running in the guest. Under ThinDom0 the ESP belongs to dom0 — \
     this domain was handed its root and boot partitions and nothing else — \
     so there is no /boot/efi here to write the Xen chainload entry to. \
     Lifting anyway would write a GRUB config into THIS domain's /boot, \
     which does not drive the machine's boot, and would report success \
     while changing nothing about what boots next.\n\n\
     To update rotten-apple from inside the guest, use the build-from-inside \
     path, which pushes signed assets to dom0 over the existing channel:\n\
     \x20   build-dom0\n\
     \x20   rotten-apple seal -n 4\n\n\
     To re-lift from scratch, reboot and choose the bare-metal Ubuntu entry, \
     then run lift there."
        .to_string()
}

/// Pull the framebuffer GPU's PCI BDF out of the host's GPU
/// enumeration. The framebuffer GPU is the one currently driving
/// /sys/class/graphics/fb0 (= the laptop screen on this user's host
/// = the Intel iGPU at 0000:00:02.0). Returns None on a host with no
/// framebuffer GPU (server / no display attached).
fn framebuffer_gpu_bdf() -> Option<String> {
    use rotten_apple_detect::gpu::{GpuRole, enumerate_gpus};
    enumerate_gpus().into_iter()
        .find(|g| matches!(g.role, GpuRole::Framebuffer))
        .map(|g| g.bdf)
}

/// The PCI function of the controller a block device hangs off, e.g.
/// `/dev/nvme0n1` -> `0000:02:00.0`.
///
/// Walks sysfs, not udev: `/sys/block/<name>/device` is a symlink into
/// the device tree, and the PCI function is the ancestor whose name
/// parses as a BDF. dom0 is udev-less, so `/dev/disk/by-*` does not
/// exist there and this is the only route.
///
/// THREE STATES, not two. `None` used to mean BOTH "this device is not
/// behind PCI at all" (a DETERMINATION) and "the lookup failed" (an
/// INABILITY).
///
/// THE OLD DOCSTRING'S EXAMPLES WERE "loop, virtio-blk, USB" AND TWO OF
/// THE THREE ARE WRONG — measured, not argued (3dbd01d0). USB resolves to
/// its xHCI controller's BDF and always did, which is CORRECT and stays:
/// unbinding the xHCI really would take a USB-rooted dom0's disk.
/// virtio-blk resolves through its virtio-pci parent for the same reason.
/// Only loop and dm are genuinely not behind PCI. The parenthetical was
/// repeated as behaviour by both of us without either checking it. Folding them let a correct answer of
/// "there is nothing here to protect" surface to the caller as "I could
/// not tell", so a dom0 rooted on USB or a loop image refused every
/// guest's passthrough on a machine where nothing was ever at risk
/// (Ptah IX, ruling 59a660d0).
///
/// That is 60bc15db one layer down. The enum above it separated the two
/// meanings for its OWN caller and then derived both from this single
/// `None` — right idea, one layer too high. The distinction has to start
/// where the knowledge is.
///
/// The discriminator is whether sysfs answered at all: a device link we
/// resolved but which has no PCI ancestor is a determination; a link we
/// could not resolve is an inability.
pub fn pci_function_of_block_device(dev: &Path) -> Option<String> {
    match pci_function_of(dev) {
        PciFunctionOf::Function(b) => Some(b),
        _ => None,
    }
}

/// What sysfs could tell us about the controller behind a block device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PciFunctionOf {
    /// Resolved: this is the controller's BDF.
    Function(String),
    /// DETERMINED that it is not behind PCI — loop, virtio-blk, USB.
    /// There is genuinely nothing to reserve, which is not a failure.
    NotBehindPci,
    /// Could not tell. sysfs did not answer; the caller must not read
    /// this as either of the above.
    Undetermined,
}

/// The three-state form. [`pci_function_of_block_device`] is the lossy
/// wrapper kept for callers that only want the BDF.
pub fn pci_function_of(dev: &Path) -> PciFunctionOf {
    // CANONICALIZE FIRST. /sys/block/<name> exists only for KERNEL names,
    // and the callers that matter hand us /dev/disk/by-id/... — which is
    // what stable_disk_path_for and stable_partition_path_for correctly
    // return for their own purposes. Measured on this host:
    //   /dev/nvme0n1                      -> 0000:02:00.0
    //   /dev/disk/by-id/nvme-eui...-part1 -> None
    // Not a property of this disk: a property of any host with by-id
    // populated, which is every modern one.
    let dev = std::fs::canonicalize(dev).unwrap_or_else(|_| dev.to_path_buf());
    let Some(name) = dev.file_name().and_then(|n| n.to_str()) else {
        return PciFunctionOf::Undetermined;
    };
    // Partition -> whole disk: nvme0n1p2 -> nvme0n1, sda3 -> sda. Only
    // the disk carries the `device` link.
    // THE SEAM IS "DOES SYSFS KNOW THIS DEVICE", NOT "IS THERE A DEVICE
    // LINK". The first version used the link alone, and Ptah IX classified
    // every block device on this host under it (ruling 3dbd01d0):
    //
    //     Function        3   nvme0n1, nvme0n1p*
    //     Undetermined   43   every loop*, dm-0, dm-1
    //     NotBehindPci    0   NEVER REACHED
    //
    // loop and dm are the canonical not-behind-PCI devices and they have
    // no `device` link — so the rule sent every determination to the
    // inability state, and the state it was added for was unreachable.
    //
    // A device sysfs KNOWS but that has no device link is a VIRTUAL device
    // (loop, dm, zram): determined, nothing to reserve. A name sysfs does
    // not know at all is the genuine inability — an unplugged disk, a path
    // we cannot resolve.
    let disk = whole_disk_name(name);
    // symlink_metadata, NOT exists(): `Path::exists()` returns false on
    // ANY io error, so an unreadable /sys would report "sysfs does not
    // know this device" when the truth is "I could not look". That falls
    // safe here — !known yields Undetermined, which refuses — and it is
    // near-unreachable for root on a 0755 /sys. It is fixed anyway
    // because it is the SAME shape corrected twice in three days one
    // layer up (Ptah IX, 2098f175): a call that cannot tell "no" from "I
    // could not tell", reporting "no". Making the third instance
    // impossible beats it happening to land safe.
    let sysfs_says = |n: &str| -> Option<bool> {
        for base in ["/sys/block", "/sys/class/block"] {
            match std::fs::symlink_metadata(format!("{base}/{n}")) {
                Ok(_) => return Some(true),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => return None,   // could not look — not the same as absent
            }
        }
        Some(false)
    };
    let mut known = false;
    for n in [Some(name.to_string()), disk.clone()].into_iter().flatten() {
        match sysfs_says(&n) {
            Some(true) => { known = true; break }
            Some(false) => {}
            None => return PciFunctionOf::Undetermined,   // an inability, said so
        }
    }
    if !known {
        return PciFunctionOf::Undetermined;
    }
    let link = [format!("/sys/block/{name}/device"),
                format!("/sys/class/block/{name}/device")]
        .into_iter()
        .map(PathBuf::from)
        .find_map(|p| std::fs::canonicalize(&p).ok())
        .or_else(|| {
            let d = disk?;
            std::fs::canonicalize(PathBuf::from(format!("/sys/block/{d}/device"))).ok()
        });
    // Known to sysfs, no device link => virtual. A determination.
    let Some(link) = link else { return PciFunctionOf::NotBehindPci };
    // Nearest PCI ancestor. nvme sits one level below its function
    // (.../0000:02:00.0/nvme/nvme0); sd sits several below a host.
    // We RESOLVED the link. If nothing in its ancestry is a BDF, the
    // device is genuinely not behind PCI — a determination, not a
    // failure, and the difference is the whole point of this enum.
    match link.ancestors()
        .filter_map(|a| a.file_name()?.to_str())
        .find_map(rotten_apple_manifest::normalize_bdf)
    {
        Some(bdf) => PciFunctionOf::Function(bdf),
        None => PciFunctionOf::NotBehindPci,
    }
}

/// `nvme0n1p2` -> `nvme0n1`; `sda3` -> `sda`. `None` when `name` is
/// already a whole disk.
///
/// Deliberately pattern-matched per naming scheme rather than "strip
/// trailing digits": that shortcut turns `nvme0n1` — a whole disk — into
/// `nvme0n`, which is not a device at all. The two schemes disagree about
/// what a trailing digit MEANS, so a rule that ignores the difference is
/// wrong for one of them.
fn whole_disk_name(name: &str) -> Option<String> {
    // nvme/mmcblk: partitions are `<disk>p<N>`, and the disk itself ends
    // in a digit — which is exactly why the generic rule fails here.
    if name.starts_with("nvme") || name.starts_with("mmcblk") {
        let i = name.rfind('p')?;
        let (disk, part) = (&name[..i], &name[i + 1..]);
        return (!part.is_empty()
                && part.chars().all(|c| c.is_ascii_digit())
                && disk.chars().next_back().is_some_and(|c| c.is_ascii_digit()))
            .then(|| disk.to_string());
    }
    // sd/vd/hd: partitions are `<letters><N>`, disk never ends in a digit.
    let trimmed = name.trim_end_matches(|c: char| c.is_ascii_digit());
    (trimmed != name && !trimmed.is_empty()).then(|| trimmed.to_string())
}

/// PCI functions that dom0 MUST KEEP — the controllers its own root, ESP
/// and state volume hang off.
///
/// The unbind step makes /init able to take a device away from a live
/// driver. That is required (nvme has already claimed every controller by
/// the time the bind runs) and it is a loaded gun: unbinding nvme from
/// dom0's own controller removes its root, ESP and state volume mid-boot.
/// Nothing upstream prevents it — `claimed_pci_functions` checks syntax
/// and double-claims, and the guest filter only excludes the framebuffer
/// GPU. One wrong hex digit is the whole distance between a Windows guest
/// and an unbootable dom0.
pub fn dom0_reserved_pci_functions(devices: &[Option<&Path>]) -> Dom0Reserved {
    let mut out: Vec<String> = Vec::new();
    let mut unresolved: Vec<String> = Vec::new();
    for d in devices.iter().flatten() {
        match pci_function_of(d) {
            PciFunctionOf::Function(bdf) => if !out.contains(&bdf) { out.push(bdf) },
            // DETERMINED not to be behind PCI — a dom0 on USB or a loop
            // image. There is genuinely nothing to reserve here, and
            // calling that an inability would refuse every guest's
            // passthrough on a machine where nothing was at risk.
            PciFunctionOf::NotBehindPci => {}
            // A REAL inability. A device dom0 boots from whose controller
            // we could not identify is the exact case this guard exists
            // for, and dropping it is how the guard fails open.
            PciFunctionOf::Undetermined => unresolved.push(d.display().to_string()),
        }
    }
    if out.is_empty() && !unresolved.is_empty() {
        return Dom0Reserved::Undetermined(unresolved);
    }
    Dom0Reserved::Known { functions: out, unresolved }
}

/// The controllers dom0 must keep — or an honest admission that we could
/// not work them out.
///
/// This is an enum and not a `Vec` because the empty vector was load-
/// bearing in the wrong direction: it meant BOTH "dom0 has no PCI storage
/// to protect" and "every input failed to resolve", and the caller could
/// not tell them apart. `pci_function_of_block_device`'s own docstring
/// warned about precisely this — "the caller uses this to REFUSE and must
/// not treat 'couldn't tell' as 'cleared'" — and its only caller did it
/// anyway, fifty lines below (Ptah IX, ruling 6d9c74f8). Same shape as
/// 03cf4fde, in a guard for an irreversible act.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dom0Reserved {
    /// We know what to protect. `functions` MAY BE EMPTY — a host whose
    /// dom0 is not behind PCI at all (USB, a loop image) has genuinely
    /// nothing to reserve, and that is an answer rather than a failure.
    /// The earlier wording claimed "at least one controller resolved",
    /// an invariant the constructor never held (Ptah IX, 59a660d0).
    /// `unresolved` lists inputs sysfs could not answer for, so a partial
    /// answer stays visibly partial.
    Known { functions: Vec<String>, unresolved: Vec<String> },
    /// Inputs were given and NONE resolved. The caller must refuse to
    /// hand any device to a guest rather than proceed unguarded.
    Undetermined(Vec<String>),
}

impl Dom0Reserved {
    /// The functions to exclude. `Undetermined` yields none — callers must
    /// branch on the variant, never call this and hope.
    pub fn functions(&self) -> &[String] {
        match self {
            Dom0Reserved::Known { functions, .. } => functions,
            Dom0Reserved::Undetermined(_) => &[],
        }
    }
    pub fn is_undetermined(&self) -> bool {
        matches!(self, Dom0Reserved::Undetermined(_))
    }
}

/// PCI functions that guest manifests claim, minus the framebuffer GPU.
///
/// THE EXCLUSION IS LOAD-BEARING, not tidiness. The framebuffer GPU is
/// already handled by `display_mode`: in ParavirtOnly (the production
/// default) dom0 KEEPS it so cockpit is visible on the laptop panel, and
/// binding it to xen-pciback would unbind i915 and black the screen —
/// the 2026-05-07 failure. A guest manifest that names the iGPU must not
/// be able to override that decision by a side door.
///
/// Pure over the profiles it is given; the directory read is the caller's.
pub fn guest_claimed_pci_bdfs(
    profiles: &[rotten_apple_manifest::Profile],
    framebuffer_gpu: Option<&str>,
) -> Vec<String> {
    guest_claimed_pci_bdfs_excluding(profiles, framebuffer_gpu, &[])
}

/// As above, plus functions dom0 must keep (see
/// [`dom0_reserved_pci_functions`]). A reserved function is DROPPED, not
/// merely skipped quietly: it never reaches the cmdline, so /init can
/// never unbind dom0's own storage. The guest that wanted it refuses to
/// start on its own, naming the device — a legible failure instead of a
/// dom0 that loses its root partition halfway through boot.
pub fn guest_claimed_pci_bdfs_excluding(
    profiles: &[rotten_apple_manifest::Profile],
    framebuffer_gpu: Option<&str>,
    reserved: &[String],
) -> Vec<String> {
    use std::collections::{BTreeMap, BTreeSet};
    let fb = framebuffer_gpu.and_then(rotten_apple_manifest::normalize_bdf);
    let mut out: Vec<String> = Vec::new();
    let mut claimants: BTreeMap<String, String> = BTreeMap::new();
    let mut conflicted: BTreeSet<String> = BTreeSet::new();
    for p in profiles {
        // A malformed BDF is refused loudly at manifest validate and at
        // plan time. Here — assembling a BOOT cmdline — skipping it is the
        // safe half of the trade: a bad string on the dom0 cmdline risks
        // the boot itself, and the guest that needs the device will refuse
        // to start with a message naming the exact line.
        let Ok(claimed) = p.claimed_pci_functions() else { continue };
        for bdf in claimed {
            if Some(&bdf) == fb.as_ref() { continue }
            if reserved.contains(&bdf) {
                eprintln!("    [plan] REFUSED: profile {:?} claims {bdf}, which is a \
                           controller dom0 boots from — dropping it. That guest will \
                           not start.", p.name());
                continue;
            }
            // EVERY repeat is a conflict here, because the caller has
            // already guaranteed each profile is a DISTINCT FILE. The
            // previous version excluded same-name claimants to forgive a
            // manifest appearing twice — but nothing in this workspace
            // enforces name uniqueness (Ptah IX censused it: manifest
            // validate has no such check), so two DIFFERENT manifests both
            // called "windows" claiming one BDF passed as not-a-conflict.
            // The dedup added to forgive a filesystem accident reopened
            // exactly the failure the check exists to prevent.
            if let Some(first) = claimants.get(&bdf) {
                // A CONFLICT, NOT A DUPLICATE. Deduping here produces ONE
                // hide_pci entry and TWO guests each believing they own
                // the card; the second one to start fails inside libxl
                // with a message about neither manifest. The schema cannot
                // catch this — it is a fact about a SET of files, and
                // load_examples.rs asserts it only for the two we ship,
                // which is exactly the coverage that stops at our own
                // manifests (Ptah IX, babc02d7).
                eprintln!("    [plan] CONFLICT: {bdf} is claimed by BOTH {first:?} and \
                           {:?}. One physical function cannot go to two guests — \
                           dropping it from the cmdline; neither guest will start \
                           until the manifests are fixed.", p.name());
                conflicted.insert(bdf.clone());
                continue;
            }
            claimants.insert(bdf.clone(), p.name().to_string());
            if !out.contains(&bdf) { out.push(bdf); }
        }
    }
    // A conflicted function must reach NO guest. Leaving it with whichever
    // profile happened to be read first would resolve the operator's
    // ambiguity by directory order.
    out.retain(|b| !conflicted.contains(b));
    out
}

/// Read every `*.toml` under `dir` as a guest manifest and collect what
/// they claim. Unreadable or unparseable files are skipped: this runs
/// while building a boot cmdline, where refusing to boot over a stray
/// file in a config directory is the worse failure.
pub fn guest_pci_bdfs_from_dir(
    dir: &Path,
    framebuffer_gpu: Option<&str>,
    reserved: &[String],
) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut paths: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "toml"))
        .collect();
    paths.sort();   // deterministic cmdline across runs

    // ONE FILE, ONE CLAIMANT — deduped by IDENTITY, not by the name
    // written inside it.
    //
    // read_dir cannot hand back the same entry twice, so the only way one
    // manifest reaches the loop below twice is a SYMLINK, a HARDLINK or a
    // copy. `(dev, ino)` is the exact test for the first two; canonical
    // path catches the symlink alone. A copy is a genuinely separate file
    // and SHOULD contend.
    //
    // This is what the conflict check needed all along. Excluding
    // same-NAME claimants forgave the filesystem accident and reopened
    // the real failure — two different manifests both called "windows",
    // nothing anywhere enforcing name uniqueness. Deduping here keeps
    // `guest_claimed_pci_bdfs_excluding` pure over profiles, which was
    // the point of splitting it from the directory read, and leaves
    // Profile::name() where it belongs: in the message to the operator,
    // never in the decision.
    {
        use std::collections::HashSet;
        use std::os::unix::fs::MetadataExt;
        let mut seen: HashSet<(u64, u64)> = HashSet::new();
        paths.retain(|p| match std::fs::metadata(p) {
            Ok(m) => seen.insert((m.dev(), m.ino())),
            // Unstattable: keep it. Profile::load will fail and be
            // reported by name — better than silently dropping a file
            // the operator wrote.
            Err(_) => true,
        });
    }
    // A manifest we cannot parse is SKIPPED — refusing to boot over a
    // stray file in a config directory is the worse failure — but never
    // SILENTLY: the operator otherwise gets no signal their manifest was
    // ignored in its entirety, and the guest simply never appears.
    let profiles: Vec<_> = paths.iter()
        .filter_map(|p| match rotten_apple_manifest::Profile::load(p) {
            Ok(prof) => Some(prof),
            Err(e) => {
                eprintln!("    [plan] IGNORED {}: {e} — any PCI device this manifest \
                           claims will stay with dom0", p.display());
                None
            }
        })
        .collect();
    guest_claimed_pci_bdfs_excluding(&profiles, framebuffer_gpu, reserved)
}

/// The kernel driver bound to the framebuffer GPU on this host (e.g.
/// "i915", "amdgpu", "nouveau"). Used to bundle exactly that driver's
/// firmware into the dom0 cpio so the panel lights — vendor-agnostic,
/// derived from the live machine. None when no framebuffer GPU is bound
/// to a driver (headless host, or driver not yet loaded).
fn framebuffer_gpu_driver() -> Option<String> {
    use rotten_apple_detect::gpu::{GpuRole, enumerate_gpus};
    enumerate_gpus().into_iter()
        .find(|g| matches!(g.role, GpuRole::Framebuffer))
        .and_then(|g| g.current_driver)
}

/// One WiFi network harvested from the host's NetworkManager connection
/// profiles, to be baked into the dom0 rootfs's wpa_supplicant.conf (dom0
/// owns the radio now; guests reach it only via NAT — operator ruling).
/// Carries a live credential — deliberately NOT `#[derive(Debug)]`; an
/// auto-derived Debug would print the PSK into any `{:?}` logging call.
/// The manual impl below redacts it.
#[derive(Clone, PartialEq, Eq)]
pub struct WifiNetwork {
    pub ssid: String,
    pub psk: String,
}

impl std::fmt::Debug for WifiNetwork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WifiNetwork")
            .field("ssid", &self.ssid)
            .field("psk", &"<redacted>")
            .finish()
    }
}

/// Harvest known WiFi networks from `<sysroot>/etc/NetworkManager/
/// system-connections/` so dom0 can associate on its own at boot without
/// the user re-entering every PSK. NM keyfiles are INI-style, one file per
/// connection; we only keep `[connection] type=wifi` entries that carry
/// BOTH an ssid and a psk (802.1x / open networks have no psk — nothing to
/// bake, so they're skipped). WPA3-personal (`key-mgmt=sae`) is skipped
/// for v1 too: wpa_supplicant can consume it under `key-mgmt=SAE`, but
/// that's follow-up work, not this ruling — simplest correct thing for
/// now. Non-UTF8 SSIDs (NM's `;`-separated decimal-byte-list keyfile form)
/// are skipped gracefully rather than baking in a mis-encoded SSID.
/// Sorted by SSID for a deterministic render. Missing directory (no NM,
/// or nothing saved yet) yields an empty Vec, not an error.
///
/// FALLBACK ONLY as of the nmcli harvest below: this directory is where
/// classic NM keyfile-backend hosts store connections, but modern Ubuntu
/// Desktop (this laptop included, resolute/26.04) hands connection storage
/// off to the netplan backend instead — profiles live at
/// `/etc/netplan/90-NM-<uuid>.yaml`, and system-connections/ sits EMPTY
/// even with two dozen saved WiFi profiles. `wifi_networks_via_nmcli`
/// queries NetworkManager itself (storage-agnostic, always live-accurate)
/// and is tried first by `collect_wifi_networks`; this keyfile parser only
/// runs when `nmcli` is unavailable/broken (no NetworkManager at all).
pub fn wifi_networks_from_networkmanager(sysroot: &Path) -> Vec<WifiNetwork> {
    let dir = sysroot.join("etc/NetworkManager/system-connections");
    let mut out: Vec<WifiNetwork> = match std::fs::read_dir(&dir) {
        Ok(rd) => rd.flatten()
            .filter(|e| e.path().is_file())
            .filter_map(|e| std::fs::read_to_string(e.path()).ok())
            .filter_map(|content| parse_nm_keyfile(&content))
            .collect(),
        Err(_) => Vec::new(),
    };
    out.sort_by(|a, b| a.ssid.cmp(&b.ssid));
    out
}

/// Pure INI-keyfile parser for one NM connection file's content. Returns
/// `None` for anything that isn't a usable wpa-psk WiFi network (wrong
/// type, no ssid/psk, sae, or a non-UTF8 byte-list ssid).
fn parse_nm_keyfile(content: &str) -> Option<WifiNetwork> {
    let mut section = String::new();
    let mut conn_type: Option<String> = None;
    let mut ssid: Option<String> = None;
    let mut key_mgmt: Option<String> = None;
    let mut psk: Option<String> = None;

    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = name.trim().to_string();
            continue;
        }
        let Some((key, value)) = line.split_once('=') else { continue };
        match (section.as_str(), key.trim()) {
            ("connection", "type")       => conn_type = Some(value.trim().to_string()),
            ("wifi", "ssid")             => ssid      = Some(value.trim().to_string()),
            ("wifi-security", "key-mgmt") => key_mgmt  = Some(value.trim().to_string()),
            ("wifi-security", "psk")     => psk       = Some(value.trim().to_string()),
            _ => {}
        }
    }

    if conn_type.as_deref() != Some("wifi") {
        return None;
    }
    let ssid = ssid?;
    let psk = psk?;
    if is_nm_byte_list_ssid(&ssid) {
        return None; // non-UTF8 NM keyfile form — skip gracefully
    }
    match key_mgmt.as_deref() {
        Some("wpa-psk") => Some(WifiNetwork { ssid, psk }),
        // WPA3-personal wants `key-mgmt=SAE` on the wpa_supplicant side —
        // not emitted for v1 (see doc comment above).
        _ => None,
    }
}

/// NM's keyfile form for a non-UTF8 SSID is a `;`-separated list of
/// decimal byte values (e.g. "72;101;108;108;111"), not the literal
/// string. Detect it so we skip rather than bake in a mis-encoded SSID.
fn is_nm_byte_list_ssid(ssid: &str) -> bool {
    let trimmed = ssid.trim_end_matches(';');
    !trimmed.is_empty()
        && trimmed.split(';').all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

/// The kernel driver bound to the host's wireless NIC (e.g. "iwlwifi"),
/// walking `<sysroot>/sys/class/net/*` for the first interface that
/// carries a `wireless` subdirectory or a `phy80211` entry — both mark a
/// netdev as WiFi in sysfs, same doctrine as `enumerate_gpus_under`'s PCI
/// class check. Deterministic (sorted) so a host with more than one
/// wireless NIC always picks the same one. None when no wireless netdev
/// is found, or its driver symlink can't be resolved (not yet bound).
pub fn wireless_driver_from_sysfs(sysroot: &Path) -> Option<String> {
    let net_root = sysroot.join("sys/class/net");
    let mut ifaces: Vec<PathBuf> = std::fs::read_dir(&net_root).ok()?
        .flatten()
        .map(|e| e.path())
        .collect();
    ifaces.sort();
    for iface in ifaces {
        let is_wireless = iface.join("wireless").is_dir() || iface.join("phy80211").exists();
        if !is_wireless {
            continue;
        }
        if let Some(driver) = read_driver_symlink(&iface.join("device/driver")) {
            return Some(driver);
        }
    }
    None
}

fn read_driver_symlink(path: &Path) -> Option<String> {
    let target = std::fs::read_link(path).ok()?;
    target.file_name()?.to_str().map(str::to_string)
}

/// Splits an `nmcli -t` terse-mode line on the LAST colon that isn't
/// backslash-escaped. nmcli escapes literal `:` and `\` inside field
/// values as `\:` / `\\`, but the field separator itself is always a bare
/// `:`; the key/field-name side (TYPE, or an nmcli property key like
/// `802-11-wireless.ssid`) never itself contains a colon, so the last
/// unescaped one in the line is always the true separator even when the
/// value does (e.g. a connection NAME with a colon in it). Returns `None`
/// for a line with no unescaped colon at all.
fn split_last_unescaped_colon(line: &str) -> Option<(&str, &str)> {
    let mut last: Option<usize> = None;
    let mut escaped = false;
    for (i, c) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' => escaped = true,
            ':' => last = Some(i),
            _ => {}
        }
    }
    let idx = last?;
    Some((&line[..idx], &line[idx + 1..]))
}

/// Undoes nmcli terse-mode escaping in one field: `\:` -> `:`, `\\` -> `\`.
fn unescape_nmcli_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some(next) => out.push(next),
                None => out.push(c),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Pure parser for `nmcli -t -f NAME,TYPE connection show` terse output —
/// one `NAME:TYPE` line per saved connection profile. Returns the
/// connection NAMEs (unescaped) whose TYPE is `802-11-wireless`, nmcli's
/// internal type string for a WiFi profile regardless of which backend
/// (keyfile or netplan) NetworkManager actually used to persist it.
fn parse_nmcli_connection_list(output: &str) -> Vec<String> {
    output
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|line| {
            let (name_raw, type_raw) = split_last_unescaped_colon(line)?;
            (type_raw == "802-11-wireless").then(|| unescape_nmcli_field(name_raw))
        })
        .collect()
}

/// Pure parser for `nmcli -s -t connection show <NAME>` terse output —
/// one `key:value` line per property, secrets included (`-s`). Extracts
/// the three fields the dom0 wpa_supplicant.conf needs and applies the
/// same wpa-psk-only, non-empty-ssid-and-psk gate as the keyfile parser
/// (see `parse_nm_keyfile`'s doc comment): `sae` and anything else besides
/// `wpa-psk` is skipped — same v1 scope-cut, not a new ruling.
fn parse_nmcli_connection_detail(output: &str) -> Option<WifiNetwork> {
    let mut ssid: Option<String> = None;
    let mut key_mgmt: Option<String> = None;
    let mut psk: Option<String> = None;

    for line in output.lines() {
        let Some((key, value)) = split_last_unescaped_colon(line) else { continue };
        match key {
            "802-11-wireless.ssid"              => ssid     = Some(unescape_nmcli_field(value)),
            "802-11-wireless-security.key-mgmt" => key_mgmt = Some(unescape_nmcli_field(value)),
            "802-11-wireless-security.psk"      => psk      = Some(unescape_nmcli_field(value)),
            _ => {}
        }
    }

    let ssid = ssid.filter(|s| !s.is_empty())?;
    let psk = psk.filter(|s| !s.is_empty())?;
    match key_mgmt.as_deref() {
        Some("wpa-psk") => Some(WifiNetwork { ssid, psk }),
        _ => None,
    }
}

/// Harvest WiFi networks by querying NetworkManager directly via `nmcli`
/// instead of reading its on-disk connection storage — storage-backend
/// agnostic, so it works whether NM persists connections as classic
/// keyfiles OR (as on this laptop, and modern Ubuntu Desktop generally)
/// hands storage off to the netplan backend, where system-connections/
/// sits empty. `nmcli` is NetworkManager's own query tool and always
/// reflects the live truth regardless of backend, so `collect_wifi_networks`
/// tries this first and only falls back to the keyfile parser when nmcli
/// itself is unavailable.
///
/// Runs as root (the lift always does): plain `connection show` redacts
/// secrets, but `-s` reveals them — that's the whole reason this harvest
/// must happen at lift time on the live host rather than by reading NM's
/// storage out-of-band later.
///
/// Returns `None` when `nmcli` is missing or the connection-list query
/// itself fails (NetworkManager effectively absent) — distinct from
/// `Some(vec![])`, which means nmcli ran fine but found zero WiFi
/// profiles, an honest answer we must NOT paper over with the keyfile
/// fallback.
fn wifi_networks_via_nmcli() -> Option<Vec<WifiNetwork>> {
    let list_out = std::process::Command::new("nmcli")
        .args(["-t", "-f", "NAME,TYPE", "connection", "show"])
        .output()
        .ok()?;
    if !list_out.status.success() {
        return None;
    }
    let names = parse_nmcli_connection_list(&String::from_utf8_lossy(&list_out.stdout));

    let mut out: Vec<WifiNetwork> = Vec::new();
    for name in names {
        let Ok(detail_out) = std::process::Command::new("nmcli")
            .args(["-s", "-t", "connection", "show", &name])
            .output()
        else {
            continue; // this one connection is unreadable — skip, don't abort the harvest
        };
        if !detail_out.status.success() {
            continue;
        }
        let detail = String::from_utf8_lossy(&detail_out.stdout).into_owned();
        if let Some(net) = parse_nmcli_connection_detail(&detail) {
            out.push(net);
            continue;
        }
        // Agent-owned secrets (psk-flags != 0): the PSK lives in the
        // desktop user's keyring, so root's nmcli returns it EMPTY — and
        // the network silently lost is exactly the one the operator
        // joined most recently (metal 2026-07-18: DaranKH). Retry through
        // the invoking user's session bus, where the keyring agent
        // answers; if that also fails, say so instead of skipping mute.
        if detail_agent_owned_psk(&detail) {
            if let Some(net) = user_bus_connection_detail(&name) {
                out.push(net);
            } else {
                eprintln!(
                    "    [wifi] '{name}': psk is keyring-owned and unreadable from \
                     this context — NOT baked. Join it from the cockpit [N] panel, \
                     or store it system-wide (wifi-sec.psk-flags 0) and re-lift.");
            }
        }
    }
    out.sort_by(|a, b| a.ssid.cmp(&b.ssid));
    Some(out)
}

/// SSID present but the psk is agent-owned (`psk-flags` != 0) — the shape
/// root's `nmcli -s` returns for a keyring-stored passphrase.
fn detail_agent_owned_psk(detail: &str) -> bool {
    let mut has_ssid = false;
    let mut flags_nonzero = false;
    for line in detail.lines() {
        let Some((key, value)) = split_last_unescaped_colon(line) else { continue };
        match key {
            "802-11-wireless.ssid" if !value.is_empty() => has_ssid = true,
            "802-11-wireless-security.psk-flags" if value.trim() != "0" => {
                flags_nonzero = true;
            }
            _ => {}
        }
    }
    has_ssid && flags_nonzero
}

/// Re-query one connection's secrets AS the invoking desktop user, over
/// their session bus — that's where the keyring secret agent lives. The
/// lift runs as root under sudo from the user's own session, so
/// SUDO_USER + /run/user/<uid>/bus locate it. Env travels via an `env`
/// argv wrapper, immune to sudo's env_reset policy.
fn user_bus_connection_detail(name: &str) -> Option<WifiNetwork> {
    let user = std::env::var("SUDO_USER").ok().filter(|u| !u.is_empty())?;
    let uid_out = std::process::Command::new("id").args(["-u", &user]).output().ok()?;
    if !uid_out.status.success() {
        return None;
    }
    let uid = String::from_utf8_lossy(&uid_out.stdout).trim().to_string();
    let out = std::process::Command::new("sudo")
        .args([
            "-u", &user, "env",
            &format!("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus"),
            "nmcli", "-s", "-t", "connection", "show", name,
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_nmcli_connection_detail(&String::from_utf8_lossy(&out.stdout))
}

/// WiFi networks harvested from THIS host, at lift time. Tries
/// `wifi_networks_via_nmcli` first — see its doc comment for why nmcli,
/// not NM's on-disk storage, is the primary source (netplan-backend hosts
/// leave system-connections/ empty). Falls back to the keyfile parser
/// (`wifi_networks_from_networkmanager`) only when nmcli itself is
/// unavailable/broken, i.e. no NetworkManager at all. If nmcli runs but
/// reports zero WiFi connections, that IS the result — no fallback, no
/// double-counting; empty is honest.
fn collect_wifi_networks() -> Vec<WifiNetwork> {
    wifi_networks_via_nmcli().unwrap_or_else(|| wifi_networks_from_networkmanager(Path::new("/")))
}

/// Kernel driver bound to THIS host's wireless NIC, at lift time. Thin
/// wrapper over `wireless_driver_from_sysfs` with the real filesystem root.
fn host_wireless_driver() -> Option<String> {
    wireless_driver_from_sysfs(Path::new("/"))
}

/// Runtime CONSUMERS of the wireless driver, read from the live host's
/// /proc/modules — e.g. iwlwifi's op-mode module iwlmvm. Holders depend
/// ON the driver, so a dependency closure seeded only with the driver
/// never pulls them — and without its op mode the driver loads ucode and
/// then goes SILENT: no error, no phy, no wlan0 (metal boot 2026-07-17).
/// Host-derived, never a vendor table: the host runs the same kernel and
/// hardware, so whatever holds the driver there is what dom0 needs.
fn host_wifi_module_holders(driver: &str) -> Vec<String> {
    std::fs::read_to_string("/proc/modules")
        .map(|s| parse_module_holders(&s, driver))
        .unwrap_or_default()
}

/// EVERY module the live host is running — /proc/modules first fields.
/// The module closure is seeded with all of them, because modules.dep
/// only knows LINK-TIME dependencies: anything the kernel pulls at
/// runtime via request_module — crypto transforms (ccm/cmac for WPA key
/// install), op-modes, alias-loaded USB drivers — is invisible to a
/// seeds-only closure, and each miss is a silent metal failure (iwlmvm
/// 2026-07-17; ccm.ko 2026-07-18: 4-way handshake died at PTK install
/// and wpa blamed the password). The host runs this exact workload on
/// this exact kernel: what is loaded THERE is the ground truth of what
/// dom0 can ever need. Cost: a few MB of .ko in the cpio.
pub fn host_loaded_modules() -> Vec<String> {
    std::fs::read_to_string("/proc/modules")
        .map(|s| {
            s.lines()
                .filter_map(|l| l.split_whitespace().next())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Pure parse of a /proc/modules line:
/// `name size refcount holder1,holder2,[-] state addr`.
pub fn parse_module_holders(proc_modules: &str, driver: &str) -> Vec<String> {
    for line in proc_modules.lines() {
        let mut f = line.split_whitespace();
        if f.next() != Some(driver) {
            continue;
        }
        let holders = f.nth(2).unwrap_or("-");
        return holders
            .split(',')
            .filter(|h| !h.is_empty() && *h != "-")
            .map(str::to_string)
            .collect();
    }
    Vec::new()
}

/// `apt-get install -y mmdebstrap cpio`. The rootfs builder needs both;
/// without them install-thindom0 stops mid-flight with a noisy error.
/// We run it before the rootfs build so the user gets a single apt
/// transaction at the start instead of two surprise prompts later.
fn apt_install_dependencies() -> Result<()> {
    eprintln!("    [apt] apt-get install -y mmdebstrap cpio");
    let out = std::process::Command::new("apt-get")
        // Ubuntu updates itself in the background; wait for it, up to 5 minutes.
        .args(["-o", "DPkg::Lock::Timeout=300", "install", "-y", "--no-install-recommends", "mmdebstrap", "cpio"])
        .env("DEBIAN_FRONTEND", "noninteractive")
        .output()
        .map_err(|e| ThinDom0Error::PreFlight(format!("spawn apt-get: {e}")))?;
    if !out.status.success() {
        return Err(ThinDom0Error::PreFlight(format!(
            "apt-get install mmdebstrap cpio exit={}: {}",
            out.status, String::from_utf8_lossy(&out.stderr))));
    }
    Ok(())
}

/// The host's Ubuntu suite codename, read verbatim from /etc/os-release
/// (e.g. "resolute" for 26.04, "noble" for 24.04). We deliberately do NOT
/// allowlist codenames: the dom0 rootfs is bootstrapped from the SAME suite
/// the host runs, so whatever the host calls itself IS the right apt suite —
/// an allowlist just rots every six months and silently mis-bootstraps onto
/// an older suite (which is how a `noble` fallback tried to install Xen 4.20
/// packages that only exist on `resolute`). Returns None only when
/// /etc/os-release is missing or carries no codename.
fn host_ubuntu_codename() -> Option<String> {
    let os_release = std::fs::read_to_string("/etc/os-release").ok()?;
    let field = |key: &str| {
        os_release
            .lines()
            .find_map(|l| l.strip_prefix(key))
            .map(|v| v.trim().trim_matches('"').trim().to_string())
            .filter(|v| !v.is_empty())
    };
    // VERSION_CODENAME is the apt suite; UBUNTU_CODENAME is an equivalent
    // fallback present even on some derivatives.
    field("VERSION_CODENAME=").or_else(|| field("UBUNTU_CODENAME="))
}

/// Extract the Xen major.minor (e.g. "4.20") from the discovered Xen image
/// basename ("xen-4.20-amd64.gz"). The dom0 rootfs must install the matching
/// `xen-utils-<ver>` / `libxenmisc<ver>`, so we derive the version from the
/// image the host actually boots rather than hardcoding it — same reason as
/// the suite above.
fn xen_version_from_image(basename: &Path) -> Option<String> {
    let name = basename.file_name()?.to_str()?;
    // "xen-4.20-amd64.gz" → "4.20"
    let ver = name.strip_prefix("xen-")?.split('-').next()?;
    (ver.contains('.') && ver.starts_with(|c: char| c.is_ascii_digit()))
        .then(|| ver.to_string())
}

/// One row of mountinfo, narrowed to the fields we need. Struct exists
/// so tests can construct fake input without a real /proc.
#[derive(Debug, Clone, PartialEq, Eq)]
struct UserRoot {
    device: PathBuf,
    fstype: String,
}

/// Parse `/proc/self/mountinfo` and return the device backing `/`. The
/// mountinfo format (man 5 proc):
///
/// ```text
/// 36 35 98:0 /mnt1 /mnt/parent rw,relatime master:1 - ext3 /dev/root rw,errors=continue
/// │  │  │   │     │            │           │       │ │   │           └─ super options
/// │  │  │   │     │            │           │       │ │   └─ device
/// │  │  │   │     │            │           │       │ └─ fs type
/// │  │  │   │     │            │           │       └─ field separator
/// │  │  │   │     │            │           └─ optional fields ("master:1")
/// │  │  │   │     │            └─ mount options
/// │  │  │   │     └─ MOUNT POINT (we filter on this)
/// │  │  │   └─ root within the FS
/// │  │  └─ st_dev
/// │  └─ parent ID
/// └─ mount ID
/// ```
///
/// We pick the entry whose mount point is exactly "/" — the line whose
/// 5th field equals "/". Returns the device path and fs type.
fn parse_user_root_from_mountinfo(mountinfo: &str) -> Result<UserRoot> {
    for line in mountinfo.lines() {
        let mut parts = line.split(" - ");
        let pre = parts.next().unwrap_or("");
        let post = parts.next();

        let mp = pre.split_whitespace().nth(4);
        if mp != Some("/") {
            continue;
        }
        let post = post.ok_or_else(|| ThinDom0Error::PreFlight(
            format!("mountinfo line missing ' - ' separator: {line}")))?;
        let mut after = post.split_whitespace();
        let fstype = after.next()
            .ok_or_else(|| ThinDom0Error::PreFlight(
                format!("mountinfo line missing fstype: {line}")))?;
        let device = after.next()
            .ok_or_else(|| ThinDom0Error::PreFlight(
                format!("mountinfo line missing device: {line}")))?;
        return Ok(UserRoot {
            device: PathBuf::from(device),
            fstype: fstype.to_string(),
        });
    }
    Err(ThinDom0Error::PreFlight(
        "no entry with mount point '/' found in /proc/self/mountinfo".into()))
}

/// Walk the block-device dependency chain rooted at `dev` and return
/// the underlying physical disk. For an LV→LUKS→partition→disk chain
/// like /dev/mapper/ubuntu--vg-ubuntu--lv, returns /dev/nvme1n1. Uses
/// `lsblk --inverse -no PATH,TYPE` and picks the first row whose TYPE
/// is `disk`. lsblk reads /sys, no privileges needed.
fn parent_disk_for(dev: &Path) -> Result<PathBuf> {
    let dev_s = dev.to_str().ok_or_else(|| ThinDom0Error::PreFlight(
        format!("non-utf8 device path: {}", dev.display())))?;
    let out = std::process::Command::new("lsblk")
        .args(["--inverse", "-no", "PATH,TYPE", dev_s])
        .output()
        .map_err(|e| ThinDom0Error::PreFlight(
            format!("spawn lsblk: {e} (is util-linux installed?)")))?;
    if !out.status.success() {
        return Err(ThinDom0Error::PreFlight(format!(
            "lsblk exit={} for {}: {}",
            out.status, dev.display(),
            String::from_utf8_lossy(&out.stderr))));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_lsblk_for_disk(&text)
        .ok_or_else(|| ThinDom0Error::PreFlight(
            describe_stack_refusal(&text, dev, "disk")))
}

/// Walk the same dependency chain as [`parent_disk_for`], but stop one
/// level earlier: return the PARTITION that carries `dev`, not the disk.
/// For /dev/mapper/ubuntu--vg-ubuntu--lv (LV→LUKS→partition→disk) this
/// returns /dev/nvme0n1p3 — the LUKS container.
///
/// That partition, not the whole disk, is what the user-desktop guest
/// receives. Its initrd finds LUKS on it, unlocks, activates LVM and
/// mounts `root=` exactly as on bare metal; it never needed the disk.
/// Keeping the disk lets dom0 keep the ESP, which is the only place on
/// this machine dom0 can persist anything (ruling f37f1318).
fn parent_partition_for(dev: &Path) -> Result<PathBuf> {
    let dev_s = dev.to_str().ok_or_else(|| ThinDom0Error::PreFlight(
        format!("non-utf8 device path: {}", dev.display())))?;
    let out = std::process::Command::new("lsblk")
        .args(["--inverse", "-no", "PATH,TYPE", dev_s])
        .output()
        .map_err(|e| ThinDom0Error::PreFlight(
            format!("spawn lsblk: {e} (is util-linux installed?)")))?;
    if !out.status.success() {
        return Err(ThinDom0Error::PreFlight(format!(
            "lsblk exit={} for {}: {}",
            out.status, dev.display(),
            String::from_utf8_lossy(&out.stderr))));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_lsblk_for_partition(&text)
        .ok_or_else(|| ThinDom0Error::PreFlight(
            describe_stack_refusal(&text, dev, "part")))
}

/// Pure parser for `lsblk --inverse -no PATH,TYPE <dev>`: the TYPE=part
/// row, and only if there is EXACTLY ONE. Sibling of
/// [`parse_lsblk_for_disk`]; the rows live in the same output (…crypt,
/// lvm, disk, part on this laptop), so we parse whichever level the caller
/// wants.
fn parse_lsblk_for_partition(stdout: &str) -> Option<PathBuf> {
    let parts = lsblk_rows_of_type(stdout, "part");
    match parts.len() {
        1 => parts.into_iter().next(),
        _ => None,
    }
}

/// All distinct rows of a given TYPE, in order.
///
/// WHY THE CALLER DEMANDS EXACTLY ONE. `--inverse` walks a device stack
/// downward, and on every layout we have actually seen it bottoms out in a
/// single partition on a single disk:
///
///   LV -> crypt -> disk -> part    (this laptop: LVM on LUKS)
///   disk -> part                   (a plain install; resolves to itself)
///
/// A root on mdadm RAID, multi-device btrfs, or an LVM group spanning
/// several PVs bottoms out in SEVERAL partitions on SEVERAL disks. The old
/// code returned the first row it saw. That does not fail — it SUCCEEDS,
/// and hands the guest one member of an array as though it were the whole
/// root. The guest then mounts a fragment, or writes to half a mirror while
/// the host holds the other half. There is no good outcome down that path
/// and there was no error message, which is the entire reason this now
/// refuses. Detecting it costs one `len()`.
fn lsblk_rows_of_type(stdout: &str, want: &str) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for line in stdout.lines() {
        let mut cols = line.split_whitespace();
        let (Some(path), Some(kind)) = (cols.next(), cols.next()) else { continue };
        if kind == want {
            let p = PathBuf::from(path);
            if !out.contains(&p) { out.push(p); }
        }
    }
    out
}

/// Why a device stack could not be resolved to a single partition or disk.
/// Pure, so the message a stranger reads on their first lift is itself
/// under test rather than assembled at the point of failure.
fn describe_stack_refusal(stdout: &str, dev: &Path, want: &str) -> String {
    let rows = lsblk_rows_of_type(stdout, want);
    if rows.is_empty() {
        format!(
            "no row of TYPE={want} in lsblk output for {} — the root device \
             sits directly on a disk with no partition table, or on storage \
             lsblk cannot walk (ZFS is the usual case). Partition passthrough \
             needs a single {want} to hand the guest.",
            dev.display())
    } else {
        format!(
            "root resolves to {} separate {want}s ({}) — this looks like RAID, \
             multi-device btrfs, or an LVM group spanning several disks. \
             rotten-apple hands the guest a SINGLE {want} and has never been \
             exercised against a multi-device root, so it is refusing rather \
             than passing through one member of the set and letting the guest \
             mount a fragment. This is a missing feature, not a broken \
             machine — say so if you need it.",
            rows.len(),
            rows.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", "))
    }
}

/// Partition number of a partition device node, for `efibootmgr -p`.
/// Trailing decimal digits: /dev/nvme0n1p1 → 1, /dev/sda3 → 3. Whole
/// disks (/dev/nvme0n1) would mis-parse — but callers only pass ESP
/// partition nodes from mountinfo, and nvme disks end in `n<digit>`
/// which the `p<digits>` check below rejects.
fn partition_number_of(dev: &Path) -> Option<u32> {
    let s = dev.to_string_lossy();
    let digits: String = s.chars().rev()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>().chars().rev().collect();
    if digits.is_empty() || digits.len() == s.len() {
        return None;
    }
    let stem = &s[..s.len() - digits.len()];
    // nvme whole-disk nodes end in "n<digits>" (namespace); partitions
    // end in "p<digits>". Plain sd/vd disks end in a letter.
    if stem.ends_with('n') && stem.contains("nvme") {
        return None;
    }
    digits.parse().ok()
}

/// Pure parser for `lsblk --inverse -no PATH,TYPE <dev>` output.
/// Each row is two whitespace-separated columns. Pick the first row
/// whose TYPE column is exactly "disk".
fn parse_lsblk_for_disk(stdout: &str) -> Option<PathBuf> {
    // Same "exactly one" rule as [`parse_lsblk_for_partition`], and for the
    // same reason: several disks under one root means a multi-device array,
    // and picking the first is a silent wrong answer.
    let disks = lsblk_rows_of_type(stdout, "disk");
    match disks.len() {
        1 => disks.into_iter().next(),
        _ => None,
    }
}

/// Resolve a canonical block-device path (e.g. `/dev/nvme1n1`) to a
/// stable identifier under `/dev/disk/by-id/`. Critical for guest disk
/// passthrough on multi-NVMe hosts: NVMe controller enumeration order
/// is BIOS-firmware-dependent and can swap nvme0n1 ↔ nvme1n1 between
/// reboots, so a manifest hardcoding `/dev/nvme1n1` will eventually
/// hand the WRONG disk (e.g. Windows) to a Linux guest. The by-id
/// path is keyed on model + serial — only changes if the disk is
/// physically replaced. Pure: takes a list of (link, target) tuples
/// (caller reads the directory and resolves symlinks).
///
/// Picking strategy:
///   1. Filter to entries whose target equals `canonical`.
///   2. Filter to entries whose link basename starts with `nvme-` or
///      `wwn-` or `scsi-` (skip eui-style hex blobs and `-part*` rows).
///   3. Prefer entries that DON'T end with `_<digit>` (those are
///      duplicate per-namespace symlinks; the un-suffixed form is
///      the "primary" link).
///   4. Among remaining candidates, pick the lexicographically
///      smallest link path (deterministic).
///
/// Returns `Some(by-id path)` on success, `None` if no by-id entry
/// matches (caller falls back to `canonical`).
fn pick_stable_disk_path(canonical: &Path, by_id_entries: &[(PathBuf, PathBuf)])
    -> Option<PathBuf>
{
    pick_stable_path(canonical, by_id_entries, ByIdKind::Disk)
}

/// Whole-disk by-id names (`nvme-<model>_<serial>`) vs partition ones
/// (`nvme-<model>_<serial>-part3`). Same picking rules, opposite filter —
/// and getting the filter backwards is not a cosmetic bug: the partition
/// path is what the guest's ROOT DISK is named, and falling back to the
/// canonical `/dev/nvme0n1p3` re-opens exactly the hazard by-id exists to
/// close (NVMe enumeration flips nvme0 ↔ nvme1 between boots, and the
/// other disk on this machine is the user's Windows install — handing it
/// out `rw-exclusive` would eat it).
///
/// DO NOT "CORRECT" THE SENTENCE ABOVE AS STALE. It is true, and it is
/// invisible to the obvious checks. The second disk is a Toshiba XG5 NVMe at
/// `03:00.0`, deliberately bound to `vfio-pci` for passthrough
/// (`/etc/modprobe.d/vfio.conf`: `options vfio-pci ids=1179:0116` plus
/// `softdep nvme pre: vfio-pci`, so vfio claims it BEFORE the nvme driver).
/// Consequently it has no `/sys/class/nvme` entry, no block device, and no
/// `lsblk` row — it appears only in `lspci`, which reads config space
/// directly. Alone in IOMMU group 18.
///
/// Ra XXXVIII removed this justification on 2026-08-18 (commit 02f5acc) after
/// a scan using exactly those blind instruments reported "there is no second
/// disk", and reverted it the same day when Ptah VIII measured `lspci`. The
/// probe could not distinguish ABSENT from CLAIMED-BY-ANOTHER-DRIVER and
/// reported absent — `60bc15db` inside a correction filed for staleness.
/// **To check for a passed-through device, use `lspci -k`, never `lsblk` or
/// `/sys/class/<subsystem>`: a vfio-bound device is missing from every
/// subsystem view by design.**
#[derive(Clone, Copy, PartialEq, Eq)]
enum ByIdKind { Disk, Partition }

fn pick_stable_partition_path(canonical: &Path, by_id_entries: &[(PathBuf, PathBuf)])
    -> Option<PathBuf>
{
    pick_stable_path(canonical, by_id_entries, ByIdKind::Partition)
}

fn pick_stable_path(
    canonical: &Path,
    by_id_entries: &[(PathBuf, PathBuf)],
    kind: ByIdKind,
) -> Option<PathBuf> {
    let mut candidates: Vec<&Path> = by_id_entries.iter()
        .filter(|(_, target)| target == canonical)
        .map(|(link, _)| link.as_path())
        .filter(|link| {
            let name = link.file_name().and_then(|s| s.to_str()).unwrap_or("");
            // A `-partN` suffix is exactly what distinguishes the two.
            let is_part = name.contains("-part");
            if is_part != (kind == ByIdKind::Partition) { return false; }
            // ONE definition, shared with the consumer that must resolve
            // this path inside a udev-less dom0. This used to accept `wwn-`
            // and `scsi-` too, which backend-xen structurally refuses --
            // handing a SATA/SAS host a manifest path that dies at first
            // guest create, AFTER conversion. Narrowing is the FIX: with no
            // match we fall back to the canonical path below, which is
            // kernel-created and therefore exists in dom0. See
            // rotten_apple_manifest::by_id_name_resolvable_without_udev.
            rotten_apple_manifest::by_id_name_resolvable_without_udev(name)
        })
        .collect();
    if candidates.is_empty() { return None; }
    // Prefer un-suffixed names (e.g. `nvme-Samsung_..._S7U6` over
    // `nvme-Samsung_..._S7U6_1`, a duplicate namespace alias). For
    // partitions the `_1` sits BEFORE the `-partN`, so strip that first —
    // otherwise every partition name ends in a digit and the check is
    // meaningless.
    let unsuffixed: Vec<&&Path> = candidates.iter()
        .filter(|p| {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            let base = match name.rsplit_once("-part") {
                Some((b, n)) if !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()) => b,
                _ => name,
            };
            let bytes = base.as_bytes();
            !(bytes.len() >= 2
              && bytes[bytes.len() - 2] == b'_'
              && bytes[bytes.len() - 1].is_ascii_digit())
        })
        .collect();
    if !unsuffixed.is_empty() {
        candidates = unsuffixed.into_iter().copied().collect();
    }
    candidates.sort();
    candidates.first().map(|p| p.to_path_buf())
}

/// A `/dev/disk/by-partuuid/` path for `canonical`, VERIFIED to point back at
/// it — or `None`.
///
/// **Verified at lift time, on the machine being lifted, where udev exists.**
/// That is what makes this safe to emit for hardware nobody here can test: we
/// do not reason about what the symlink should be, we read it and confirm it
/// resolves to the device we mean. If it does not, we emit nothing and the
/// caller falls back.
///
/// WHY THIS EXISTS: the by-id fix (`b36ed9b6`) left an asymmetry. NVMe hosts
/// get serial-matched stability; SATA/SAS hosts fell back to `/dev/sda3`,
/// which is assigned in probe-completion order under the async SCSI scan and
/// can shift across a reboot. That is the exact hazard by-id exists to
/// prevent — and the same hazard the NVMe path calls a correctness matter,
/// since the other disk on this machine is the operator's Windows install and
/// handing it out `rw-exclusive` would eat it. The SATA host was BLOCKED
/// before the fix and is now quietly exposed: a better state, and a less
/// visible one (Ptah VIII).
///
/// PARTUUID is the kernel's own answer — published in
/// `/sys/class/block/<dev>/uevent`, not by udev, so `backend-xen` can resolve
/// it inside dom0 the same way it resolves an NVMe serial, and it is
/// transport-independent.
///
/// DELIBERATELY A FALLBACK, NOT A REPLACEMENT. The NVMe by-id path is working,
/// well-reasoned and proven on metal; switching it wholesale would churn a
/// path that is not broken to fix one that is. So this fires only where by-id
/// would have yielded nothing. Unifying on PARTUUID and retiring the prefix
/// vocabulary entirely is the larger prize (it would delete the seam rather
/// than guard it) and belongs to a deliberate decision, not to this fix.
fn verified_partuuid_path_for(canonical: &Path) -> Option<PathBuf> {
    let dir = Path::new("/dev/disk/by-partuuid");
    let target = std::fs::canonicalize(canonical).ok()?;
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let link = entry.path();
        if std::fs::canonicalize(&link).ok()? == target {
            return Some(link);
        }
    }
    None
}

/// I/O wrapper: read `/dev/disk/by-id/`, resolve every symlink target,
/// and call `pick_stable_disk_path`. Falls back to `canonical` if the
/// directory is missing or no by-id entry matches.
fn stable_disk_path_for(canonical: &Path) -> PathBuf {
    let by_id = Path::new("/dev/disk/by-id");
    let entries: Vec<(PathBuf, PathBuf)> = match std::fs::read_dir(by_id) {
        Ok(rd) => rd.flatten()
            .filter_map(|entry| {
                let link = entry.path();
                let target = std::fs::canonicalize(&link).ok()?;
                Some((link, target))
            })
            .collect(),
        Err(_) => return canonical.to_path_buf(),
    };
    pick_stable_disk_path(canonical, &entries)
        .unwrap_or_else(|| canonical.to_path_buf())
}

/// Same as [`stable_disk_path_for`], but for a PARTITION node
/// (/dev/nvme0n1p3 → /dev/disk/by-id/nvme-<model>_<serial>-part3).
///
/// The guest's root disk is a partition now, so this is the path that
/// protects it. backend-xen's `resolve_disk_source()` re-resolves the
/// `-partN` suffix through /sys/class/nvme serial matching inside the
/// udev-less dom0, which is what keeps the guest off the Windows disk when
/// NVMe enumeration flips.
fn stable_partition_path_for(canonical: &Path) -> PathBuf {
    // by-id first (unchanged, proven on metal), then a VERIFIED PARTUUID for
    // the transports by-id cannot serve, then canonical. Each step is
    // strictly more stable than the one after it.
    if let Some(p) = stable_partition_path_by_id(canonical) {
        return p;
    }
    if let Some(p) = verified_partuuid_path_for(canonical) {
        return p;
    }
    canonical.to_path_buf()
}

fn stable_partition_path_by_id(canonical: &Path) -> Option<PathBuf> {
    let by_id = Path::new("/dev/disk/by-id");
    let entries: Vec<(PathBuf, PathBuf)> = std::fs::read_dir(by_id)
        .ok()?
        .flatten()
        .filter_map(|entry| {
            let link = entry.path();
            let target = std::fs::canonicalize(&link).ok()?;
            Some((link, target))
        })
        .collect();
    pick_stable_partition_path(canonical, &entries)
}

fn uname_release() -> Result<String> {
    // Kernel PIN override. The dom0 kernel normally tracks the host's running
    // kernel (uname -r), but that's NOT guaranteed to boot as a Xen PV dom0:
    // the host's newest kernel can regress PV-dom0 support on a given machine.
    // CONFIRMED on this Dell (2026-06): 6.17.0-23 reached /init and logged
    // (init-20260522-000049.log); every 7.0.0-x boot since died BEFORE /init
    // (no log, black) — the lift silently switched dom0 to 7.0 when the host
    // kernel updated. `RA_DOM0_KERNEL=<release>` pins the dom0 kernel (and its
    // module set) to a known-good PV release, decoupled from uname -r.
    // See [[project_thindom0_boot_wedge]] / [[feedback_xen_pv_vs_pvh_dom0]].
    if let Ok(k) = std::env::var("RA_DOM0_KERNEL") {
        let k = k.trim();
        if !k.is_empty() {
            return Ok(k.to_string());
        }
    }
    let out = std::process::Command::new("uname").arg("-r").output()
        .map_err(|e| ThinDom0Error::PreFlight(format!("spawn uname -r: {e}")))?;
    if !out.status.success() {
        return Err(ThinDom0Error::PreFlight(format!(
            "uname -r exit={}: {}",
            out.status, String::from_utf8_lossy(&out.stderr))));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Resolve a block device path to its filesystem UUID by walking
/// /dev/disk/by-uuid/. udev populates this directory at boot with one
/// symlink per recognised filesystem; the symlink target points back at
/// the canonical device node. Reading it requires no privileges and no
/// subprocess (vs. blkid which on Ubuntu falls back to /run/blkid/blkid.tab
/// only when running as root). Returns the first UUID whose symlink
/// resolves to the same canonical path as `dev`.
/// Best-effort UUID lookup for callers outside this module (None on failure).
pub(crate) fn uuid_for_device_pub(dev: &Path) -> Option<String> {
    uuid_for_device(dev).ok()
}

fn uuid_for_device(dev: &Path) -> Result<String> {
    uuid_for_device_under(dev, Path::new("/dev/disk/by-uuid"))
}

fn uuid_for_device_under(dev: &Path, by_uuid_dir: &Path) -> Result<String> {
    let target = std::fs::canonicalize(dev).map_err(|e| ThinDom0Error::PreFlight(
        format!("canonicalize {}: {e}", dev.display())))?;
    let entries = std::fs::read_dir(by_uuid_dir).map_err(|e| ThinDom0Error::PreFlight(
        format!("read {}: {e}", by_uuid_dir.display())))?;
    for entry in entries.flatten() {
        let candidate = match std::fs::canonicalize(entry.path()) {
            Ok(p) => p,
            Err(_) => continue,
        };
        if candidate == target {
            let name = entry.file_name();
            let name_s = name.to_string_lossy().to_string();
            if !name_s.is_empty() {
                return Ok(name_s);
            }
        }
    }
    Err(ThinDom0Error::PreFlight(format!(
        "no UUID symlink in {} resolves to {} — is the device an \
         unrecognised filesystem, or did udev not populate by-uuid?",
        by_uuid_dir.display(), target.display())))
}

impl std::fmt::Display for ThinDom0Plan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "rotten-apple ThinDom0 install plan")?;
        writeln!(f, "──────────────────────────────────")?;
        writeln!(f, "dom0 kernel target:  {}", self.kernel_path.display())?;
        writeln!(f, "dom0 initrd target:  {}", self.initrd_path.display())?;
        writeln!(f, "dom0 kernel source:  {} (host's running kernel)",
                 self.kernel_source.display())?;
        writeln!(f, "dom0_mem:            {} MB (hard-cap)", self.dom0_mem_mb)?;
        writeln!(f, "dom0_max_vcpus:      {} (hard-cap)", self.dom0_vcpus)?;
        match self.dom0_pinned_cpu {
            Some(cpu) => writeln!(f, "dom0 vcpu pin:       physical CPU {cpu} (first E-core)")?,
            None if is_running_under_xen() => writeln!(f,
                "dom0 vcpu pin:       SKIPPED — already inside a Xen domain. \
                 \n                     Re-run from bare-metal Ubuntu for accurate E-core pinning.")?,
            // "no E-cores detected" is what was MEASURED; "uniform-core host"
            // is an inference the data cannot support. `read_cpulist_file`
            // returns an empty vec for THREE reasons -- absent file (genuinely
            // not hybrid), unreadable file, unparseable contents -- and this
            // line used to assert the first. On a real hybrid box whose
            // cpu_atom file could not be read, dom0 then goes unpinned onto
            // the very P-cores the pin exists to protect.
            //
            // GRADED LOW ON PURPOSE and fixed only in the wording (Ptah VIII,
            // ruling 0bbde3f3): the trigger is unlikely (those sysfs files are
            // world-readable where they exist) and the consequence is CPU
            // contention, not an unbootable guest or a disk handed out
            // rw-exclusive. Reporting it at the volume of 03cf4fde would
            // devalue the one that matters. A three-state read_cpulist_file
            // would be more correct and is not worth it at this severity.
            //
            // The evidence it is real rather than theoretical is an asymmetry
            // inside CpuTopology::probe: `all_cpus` explicitly handles the
            // empty-on-failure case with a fallback, so the author DID think
            // about this helper failing -- and `p_cores`/`e_cores`, three
            // lines away, have no equivalent. Third "notice the neighbour"
            // of the day.
            None => writeln!(f, "dom0 vcpu pin:       none (no E-cores detected)")?,
        }
        writeln!(f, "Xen image:           /boot/{}", self.xen_image_basename.display())?;
        match &self.framebuffer_gpu_bdf {
            Some(bdf) => writeln!(f, "framebuffer GPU:     {bdf} → user-desktop guest passthrough")?,
            None => writeln!(f, "framebuffer GPU:     none detected → guest gets PV framebuffer")?,
        }
        writeln!(f, "user root device:    {}",  self.user_root_device.display())?;
        writeln!(f, "  UUID:              {}",  self.user_root_uuid)?;
        writeln!(f, "  fstype:            {}",  self.user_root_fstype)?;
        writeln!(f, "  parent disk:       {} (whole-disk passthrough source)",
                 self.user_root_disk.display())?;
        if self.has_separate_boot {
            writeln!(f, "/boot partition:     separate, UUID {}", self.boot_fs_uuid)?;
        } else {
            writeln!(f, "/boot partition:     on rootfs (UUID {})", self.boot_fs_uuid)?;
        }
        writeln!(f, "persistent state:    {}",  self.persistent_state_dir.display())?;
        writeln!(f, "GRUB entry:          {:?}", self.grub_entry_name)?;
        writeln!(f, "dry-run:             {}",  self.dry_run)?;
        writeln!(f)?;
        writeln!(f, "What this WILL do (when executed):")?;
        writeln!(f, "  1. Build a thin-dom0 cpio.gz containing busybox + Xen tools")?;
        writeln!(f, "     + rotten-apple, sized ~150 MB. Boots entirely in RAM.")?;
        writeln!(f, "  2. Install the cpio.gz + a copy of the host's kernel under")?;
        writeln!(f, "     /boot/rotten-apple/.")?;
        writeln!(f, "  3. Drop /etc/grub.d/41_rotten_apple_thindom0 + run update-grub")?;
        writeln!(f, "     to add the menuentry {:?}.", self.grub_entry_name)?;
        writeln!(f, "  4. Generate /etc/rotten-apple/user-desktop.toml describing")?;
        writeln!(f, "     a guest that owns the user's existing root partition.")?;
        writeln!(f)?;
        writeln!(f, "What this WILL NOT do (sacred Ubuntu image rule):")?;
        writeln!(f, "  · No changes to the bare-metal Ubuntu menuentry.")?;
        writeln!(f, "  · No changes to the user's rootfs ({}), fstype {}.",
                 self.user_root_device.display(), self.user_root_fstype)?;
        writeln!(f, "  · No changes to the user's kernel or initramfs.")?;
        writeln!(f, "  · No partition table modifications.")?;
        writeln!(f)?;
        writeln!(f, "Recovery: at any GRUB menu, pick 'Ubuntu' (no Xen) to boot")?;
        writeln!(f, "stock bare-metal. The ThinDom0 entry is purely additive.")?;
        writeln!(f)?;
        writeln!(f, "Preview — /etc/grub.d/41_rotten_apple_thindom0:")?;
        writeln!(f, "─────────────────────────────────────────────")?;
        for line in self.render_grub_script().lines() {
            writeln!(f, "  {line}")?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Tests

#[cfg(test)]
mod lift_context_tests {
    //! "Lift should work on xen or bare metal, first time lift or update"
    //! (operator, 2026-08-16). These pin WHERE lift thinks it is, because
    //! the wrong answer there is a silent no-op rather than a failure.
    use super::*;

    fn p(s: &str) -> std::path::PathBuf { std::path::PathBuf::from(s) }

    #[test]
    fn bare_metal_is_bare_metal() {
        assert_eq!(xen_role_from(&p("/definitely/no/proc/xen"), None, None),
                   XenRole::BareMetal);
        // A non-xen hypervisor string must not read as Xen.
        assert_eq!(xen_role_from(&p("/definitely/no/proc/xen"), None, Some("kvm")),
                   XenRole::BareMetal);
    }

    #[test]
    fn dom0_is_recognised_by_control_d() {
        assert_eq!(xen_role_from(&p("/proc"), Some("control_d\n"), Some("xen")),
                   XenRole::Dom0);
        assert_eq!(xen_role_from(&p("/proc"), Some("control_d"), None), XenRole::Dom0);
    }

    #[test]
    fn a_guest_is_a_guest_and_an_unreadable_capabilities_file_is_too() {
        // THE LOAD-BEARING CASE. An unprivileged domain often cannot read
        // /proc/xen/capabilities at all. Reading that absence as Dom0
        // would re-enable the silent-no-op this whole change exists to
        // kill, so absence must mean DomU.
        assert_eq!(xen_role_from(&p("/proc"), None, Some("xen")), XenRole::DomU);
        assert_eq!(xen_role_from(&p("/proc"), Some(""), Some("xen")), XenRole::DomU);
        assert_eq!(xen_role_from(&p("/proc"), Some("some_other_cap"), Some("xen")),
                   XenRole::DomU);
    }

    #[test]
    fn control_d_must_be_a_whole_token_not_a_substring() {
        assert_eq!(xen_role_from(&p("/proc"), Some("not_control_domain"), Some("xen")),
                   XenRole::DomU, "substring matching would misclassify a guest as dom0");
    }

    #[test]
    fn the_refusal_explains_the_silent_failure_and_names_the_real_path() {
        // Someone reading this believes their update landed. The message
        // has to break that belief and hand them the command that works.
        let m = domu_lift_refusal();
        assert!(m.contains("ESP belongs to dom0"), "{m}");
        assert!(m.contains("report success while changing nothing"),
                "must name the actual failure mode, not just refuse: {m}");
        assert!(m.contains("build-dom0") && m.contains("seal"),
                "must name the working path: {m}");
        assert!(m.contains("bare-metal Ubuntu entry"),
                "must name the re-lift route too: {m}");
    }

    #[test]
    fn is_running_under_xen_still_agrees_with_the_role() {
        // The old bool is still used for the E-core pin decision; it must
        // not drift from the new classifier.
        assert!(!matches!(xen_role_from(&p("/nope"), None, None), XenRole::Dom0 | XenRole::DomU));
    }
}

#[cfg(test)]
mod stranger_disk_layout_tests {
    //! The lift is meant to take a STRANGER from stock Ubuntu into
    //! rotten-apple on the first try (operator, 2026-08-16). These pin the
    //! layouts a stranger might actually arrive with — not just the one
    //! this laptop happens to have.
    use super::*;

    /// This laptop, verbatim from `lsblk --inverse -no PATH,TYPE
    /// /dev/mapper/ubuntu--vg-ubuntu--lv`, 2026-08-16. LVM on LUKS.
    const LVM_ON_LUKS: &str = "\
/dev/mapper/dm_crypt-0            crypt
/dev/mapper/ubuntu--vg-ubuntu--lv lvm
/dev/nvme0n1                      disk
/dev/nvme0n1p3                    part
";
    /// A plain install with no LVM and no LUKS, verbatim from this machine
    /// for /dev/nvme0n1p2. Resolves to itself.
    const PLAIN_PARTITION: &str = "\
/dev/nvme0n1   disk
/dev/nvme0n1p2 part
";
    /// A two-disk mdadm mirror. The layout that used to SUCCEED wrongly.
    const RAID1_MIRROR: &str = "\
/dev/md0        raid1
/dev/nvme0n1    disk
/dev/nvme0n1p3  part
/dev/nvme1n1    disk
/dev/nvme1n1p3  part
";

    #[test]
    fn this_laptops_lvm_on_luks_still_resolves() {
        assert_eq!(parse_lsblk_for_partition(LVM_ON_LUKS),
                   Some(PathBuf::from("/dev/nvme0n1p3")));
        assert_eq!(parse_lsblk_for_disk(LVM_ON_LUKS),
                   Some(PathBuf::from("/dev/nvme0n1")));
    }

    #[test]
    fn a_plain_partition_root_resolves_to_itself() {
        // The single most likely stranger layout: no LVM, no LUKS.
        assert_eq!(parse_lsblk_for_partition(PLAIN_PARTITION),
                   Some(PathBuf::from("/dev/nvme0n1p2")));
        assert_eq!(parse_lsblk_for_disk(PLAIN_PARTITION),
                   Some(PathBuf::from("/dev/nvme0n1")));
    }

    #[test]
    fn a_multi_device_root_refuses_instead_of_picking_one() {
        // THE BUG THIS EXISTS TO KILL. The old code returned
        // /dev/nvme0n1p3 here and lift carried on, handing the guest one
        // half of a mirror as though it were the whole root.
        assert_eq!(parse_lsblk_for_partition(RAID1_MIRROR), None);
        assert_eq!(parse_lsblk_for_disk(RAID1_MIRROR), None);
    }

    #[test]
    fn the_refusal_names_what_it_found_and_says_it_is_a_missing_feature() {
        let m = describe_stack_refusal(RAID1_MIRROR, Path::new("/dev/md0"), "part");
        assert!(m.contains("2 separate parts"), "{m}");
        assert!(m.contains("/dev/nvme0n1p3") && m.contains("/dev/nvme1n1p3"),
                "must name the actual devices so the reader can see the array: {m}");
        assert!(m.contains("RAID"), "{m}");
        assert!(m.contains("missing feature"),
                "a stranger must not read this as their machine being broken: {m}");
    }

    #[test]
    fn an_unwalkable_root_says_so_and_names_zfs() {
        // ZFS roots produce no part/disk rows at all. The old message
        // guessed "no partition table?"; naming ZFS is the actionable half.
        let m = describe_stack_refusal("", Path::new("/dev/zroot/ROOT"), "part");
        assert!(m.contains("ZFS"), "{m}");
        assert!(m.contains("no partition table"), "{m}");
    }

    #[test]
    fn duplicate_rows_do_not_read_as_multiple_devices() {
        // lsblk can repeat a device when several children lead to it (a
        // VG with two LVs, say). Deduplication is what keeps that from
        // being misread as an array and refused.
        let dup = "/dev/nvme0n1 disk\n/dev/nvme0n1p3 part\n/dev/nvme0n1p3 part\n";
        assert_eq!(parse_lsblk_for_partition(dup), Some(PathBuf::from("/dev/nvme0n1p3")));
    }

    #[test]
    fn malformed_rows_are_skipped_not_fatal() {
        let ragged = "\n/dev/nvme0n1\n/dev/nvme0n1p3 part\n";
        assert_eq!(parse_lsblk_for_partition(ragged), Some(PathBuf::from("/dev/nvme0n1p3")));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_MOUNTINFO: &str = "\
22 25 0:21 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw
23 25 0:4 / /proc rw,nosuid,nodev,noexec,relatime shared:13 - proc proc rw
24 25 0:6 / /dev rw,nosuid shared:2 - devtmpfs udev rw,size=8123456k
25 1 259:2 / / rw,relatime shared:1 - ext4 /dev/mapper/ubuntu--vg-ubuntu--lv rw,errors=remount-ro
26 22 0:23 / /sys/kernel/security rw,nosuid shared:8 - securityfs securityfs rw
27 25 0:24 / /run rw,nosuid,nodev shared:5 - tmpfs tmpfs rw,size=...
";

    #[test]
    fn parses_lvm_root_from_mountinfo() {
        // Real shape from this laptop: LVM root over LUKS on Ubuntu 24.04.
        let r = parse_user_root_from_mountinfo(SAMPLE_MOUNTINFO).unwrap();
        assert_eq!(r.device, PathBuf::from("/dev/mapper/ubuntu--vg-ubuntu--lv"));
        assert_eq!(r.fstype, "ext4");
    }

    #[test]
    fn parses_btrfs_root() {
        // Btrfs hosts identify the root mount point the same way; only
        // fstype differs. Pin the fstype field is faithfully captured.
        let info = "1 1 0:1 / / rw - btrfs /dev/sda2 rw,subvol=@\n";
        let r = parse_user_root_from_mountinfo(info).unwrap();
        assert_eq!(r.fstype, "btrfs");
        assert_eq!(r.device, PathBuf::from("/dev/sda2"));
    }

    #[test]
    fn parses_partition_root() {
        // Plain partition (no LVM, no LUKS) — fastest path. Common on
        // newcomers running their first Ubuntu install.
        let info = "30 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n";
        let r = parse_user_root_from_mountinfo(info).unwrap();
        assert_eq!(r.device, PathBuf::from("/dev/sda1"));
    }

    #[test]
    fn skips_non_root_mounts() {
        // /proc, /sys, /run, et al. all sit alongside /. Pin: parser
        // doesn't accidentally pick the first line.
        let info = "\
22 25 0:21 / /sys rw - sysfs sysfs rw
25 1 259:2 / / rw - ext4 /dev/sda3 rw
27 25 0:24 / /run rw - tmpfs tmpfs rw
";
        let r = parse_user_root_from_mountinfo(info).unwrap();
        assert_eq!(r.device, PathBuf::from("/dev/sda3"));
    }

    #[test]
    fn errors_when_root_missing() {
        // If somehow / isn't in mountinfo, fail loud rather than picking
        // a bind-mount or tmpfs by accident.
        let info = "27 25 0:24 / /run rw - tmpfs tmpfs rw\n";
        let err = parse_user_root_from_mountinfo(info).unwrap_err();
        match err {
            ThinDom0Error::PreFlight(msg) => {
                assert!(msg.contains("no entry with mount point '/'"),
                        "unexpected message: {msg}");
            }
        }
    }

    #[test]
    fn errors_on_malformed_line() {
        // No ' - ' separator means we can't reach the device field.
        // This only matters for the line that actually mounts /; other
        // lines without a separator are simply skipped above.
        let info = "1 1 0:1 / / rw nosep ext4 /dev/sda1 rw\n";
        let err = parse_user_root_from_mountinfo(info).unwrap_err();
        match err {
            ThinDom0Error::PreFlight(msg) => {
                assert!(msg.contains("missing ' - ' separator")
                     || msg.contains("no entry with mount point '/'"),
                        "unexpected message: {msg}");
            }
        }
    }

    #[test]
    fn pick_stable_disk_path_prefers_unsuffixed_model_serial() {
        // Real shape from /dev/disk/by-id/ on a host with two NVMe disks
        // (Linux on Samsung 1.8T, Windows on Toshiba 953G). Both have
        // duplicate "_1" namespace aliases plus an exotic eui hex blob.
        // Pin: we pick the un-suffixed nvme- entry pointing to nvme1n1
        // (the Linux disk), and we ignore -part rows, eui, and _1 dups.
        let canonical = PathBuf::from("/dev/nvme1n1");
        let entries: Vec<(PathBuf, PathBuf)> = vec![
            // matches but is a partition row
            (PathBuf::from("/dev/disk/by-id/nvme-Samsung_SSD_990_EVO_Plus_2TB_S7U6NU0Y743256F-part1"),
             PathBuf::from("/dev/nvme1n1p1")),
            // matches and is the unsuffixed primary — should win
            (PathBuf::from("/dev/disk/by-id/nvme-Samsung_SSD_990_EVO_Plus_2TB_S7U6NU0Y743256F"),
             PathBuf::from("/dev/nvme1n1")),
            // matches but is the _1 namespace dup — should lose
            (PathBuf::from("/dev/disk/by-id/nvme-Samsung_SSD_990_EVO_Plus_2TB_S7U6NU0Y743256F_1"),
             PathBuf::from("/dev/nvme1n1")),
            // matches but is exotic eui hex — should lose (not human readable)
            (PathBuf::from("/dev/disk/by-id/nvme-eui.0025385751a1216d"),
             PathBuf::from("/dev/nvme1n1")),
            // doesn't match — wrong target
            (PathBuf::from("/dev/disk/by-id/nvme-KXG50ZNV1T02_NVMe_TOSHIBA_1024GB_58JS10DVT8LQ"),
             PathBuf::from("/dev/nvme0n1")),
        ];
        let pick = pick_stable_disk_path(&canonical, &entries).unwrap();
        assert_eq!(pick, PathBuf::from(
            "/dev/disk/by-id/nvme-Samsung_SSD_990_EVO_Plus_2TB_S7U6NU0Y743256F"));
    }

    #[test]
    fn pick_stable_partition_path_keeps_the_part_suffix() {
        // The guest's ROOT DISK is a partition now. This nearly shipped
        // broken: pick_stable_disk_path drops every `-part` row (it was
        // written for whole disks), so the partition silently fell back to
        // the canonical /dev/nvme0n1p3 — re-opening the exact hazard by-id
        // exists to close. NVMe enumeration is firmware-dependent and can
        // swap nvme0 ↔ nvme1 between boots; the other disk here is the
        // user's WINDOWS install, and the guest takes its root rw-exclusive.
        //
        // Real by-id shape from this laptop, `_1` namespace dups included.
        let canonical = PathBuf::from("/dev/nvme0n1p3");
        let entries: Vec<(PathBuf, PathBuf)> = vec![
            // the whole-disk row — must LOSE when we want a partition
            (PathBuf::from("/dev/disk/by-id/nvme-Samsung_SSD_990_EVO_Plus_2TB_S7U6NU0Y743256F"),
             PathBuf::from("/dev/nvme0n1")),
            // the _1 namespace dup of the partition — must LOSE. Note the
            // `_1` sits BEFORE `-part3`, so a naive "ends with _<digit>"
            // check never sees it (every partition name ends in a digit).
            (PathBuf::from("/dev/disk/by-id/nvme-Samsung_SSD_990_EVO_Plus_2TB_S7U6NU0Y743256F_1-part3"),
             PathBuf::from("/dev/nvme0n1p3")),
            // the primary partition row — must WIN
            (PathBuf::from("/dev/disk/by-id/nvme-Samsung_SSD_990_EVO_Plus_2TB_S7U6NU0Y743256F-part3"),
             PathBuf::from("/dev/nvme0n1p3")),
            // a DIFFERENT partition of the same disk — must LOSE
            (PathBuf::from("/dev/disk/by-id/nvme-Samsung_SSD_990_EVO_Plus_2TB_S7U6NU0Y743256F-part2"),
             PathBuf::from("/dev/nvme0n1p2")),
        ];
        let pick = pick_stable_partition_path(&canonical, &entries).unwrap();
        assert_eq!(pick, PathBuf::from(
            "/dev/disk/by-id/nvme-Samsung_SSD_990_EVO_Plus_2TB_S7U6NU0Y743256F-part3"));

        // And the two pickers must never trade places.
        assert!(pick_stable_disk_path(&canonical, &entries).is_none(),
                "a partition must not resolve through the whole-disk picker");
    }

    #[test]
    fn pick_stable_disk_path_returns_none_when_no_matches() {
        // If by-id is empty or nothing points at our canonical device,
        // return None so the caller can fall back to the canonical path
        // rather than crashing the lift.
        let canonical = PathBuf::from("/dev/nvme1n1");
        assert!(pick_stable_disk_path(&canonical, &[]).is_none());
        // All entries point elsewhere
        let entries = vec![
            (PathBuf::from("/dev/disk/by-id/nvme-Other"),
             PathBuf::from("/dev/nvme0n1")),
        ];
        assert!(pick_stable_disk_path(&canonical, &entries).is_none());
    }

    #[test]
    fn pick_stable_disk_path_falls_back_to_eui_only_when_nothing_else() {
        // Fallback rule: if there's literally nothing model-named, we
        // STILL prefer no match over an eui-style hex blob. Caller will
        // fall back to the canonical /dev/nvmeXn1 path, which IS stable
        // within a single boot — better than a random-looking eui.
        let canonical = PathBuf::from("/dev/nvme0n1");
        let entries = vec![
            (PathBuf::from("/dev/disk/by-id/nvme-eui.deadbeef"),
             PathBuf::from("/dev/nvme0n1")),
        ];
        assert!(pick_stable_disk_path(&canonical, &entries).is_none(),
                "eui-only entries should not be picked — caller falls back");
    }

    /// INVERTED, because it pinned the DEFECT AS THE CONTRACT.
    ///
    /// It read: "Non-NVMe disks use scsi- or wwn- prefix. Pin both work so
    /// this isn't NVMe-only" — and asserted the producer emits
    /// `scsi-SATA_INTEL_...`. That is exactly the name `backend-xen`
    /// structurally REFUSES inside a udev-less dom0, so the test was
    /// guarding the path that kills a SATA host at first guest create, AFTER
    /// the machine has been converted (Ptah VIII, b36ed9b6).
    ///
    /// Both sides were tested and both suites passed. The defect lived in the
    /// seam between them, and this test made the producer's half look
    /// deliberate — "pin both work" reads as coverage of a considered case.
    ///
    /// THE CORRECT BEHAVIOUR IS TO DECLINE, and declining is not a loss: the
    /// caller falls back to the CANONICAL path (`/dev/sda`), which is
    /// kernel-created rather than a udev symlink, so it EXISTS in dom0 and
    /// the backend accepts any path that exists. The narrow version worked;
    /// the widening broke it.
    #[test]
    fn scsi_and_wwn_names_are_declined_so_the_caller_falls_back_to_canonical() {
        let canonical = PathBuf::from("/dev/sda");
        let entries = vec![
            (PathBuf::from("/dev/disk/by-id/scsi-SATA_INTEL_SSDSC2BW12_BTHV1234"),
             PathBuf::from("/dev/sda")),
            (PathBuf::from("/dev/disk/by-id/wwn-0x500a07511a234567"),
             PathBuf::from("/dev/sda")),
        ];
        assert!(
            pick_stable_disk_path(&canonical, &entries).is_none(),
            "emitting a by-id name the backend cannot resolve is worse than \
             emitting the canonical path, which exists in dom0"
        );
    }

    /// The seam itself, asserted end to end rather than per-side: EVERY name
    /// this producer is willing to emit must be one the consumer's shared
    /// predicate accepts. This is the assertion neither suite could make
    /// while each tested only its own half.
    #[test]
    fn every_name_the_producer_emits_is_one_the_consumer_can_resolve() {
        let canonical = PathBuf::from("/dev/nvme0n1");
        let entries = vec![
            (PathBuf::from("/dev/disk/by-id/nvme-Samsung_SSD_990_PRO_4TB_S7U6NU0Y743256F"),
             PathBuf::from("/dev/nvme0n1")),
            (PathBuf::from("/dev/disk/by-id/wwn-0x500a07511a234567"),
             PathBuf::from("/dev/nvme0n1")),
            (PathBuf::from("/dev/disk/by-id/scsi-SATA_INTEL_SSDSC2BW12_BTHV1234"),
             PathBuf::from("/dev/nvme0n1")),
            (PathBuf::from("/dev/disk/by-id/nvme-eui.deadbeef"),
             PathBuf::from("/dev/nvme0n1")),
        ];
        let picked = pick_stable_disk_path(&canonical, &entries)
            .expect("an nvme- name is present, so one must be picked");
        let name = picked.file_name().unwrap().to_str().unwrap();
        assert!(
            rotten_apple_manifest::by_id_name_resolvable_without_udev(name),
            "producer emitted {name:?}, which the consumer refuses"
        );
    }

    #[test]
    fn uuid_lookup_walks_by_uuid_dir() {
        // Build a fake /dev/disk/by-uuid/ pointing at a real file so
        // canonicalize() resolves; pin that the function picks the
        // matching UUID symlink and ignores the others.
        let tmp = tempfile::tempdir().unwrap();
        let device = tmp.path().join("real-device");
        std::fs::write(&device, b"").unwrap();
        let other = tmp.path().join("other-device");
        std::fs::write(&other, b"").unwrap();

        let by_uuid = tmp.path().join("by-uuid");
        std::fs::create_dir(&by_uuid).unwrap();
        std::os::unix::fs::symlink(&device, by_uuid.join("aaaa-1111")).unwrap();
        std::os::unix::fs::symlink(&other,  by_uuid.join("bbbb-2222")).unwrap();

        let uuid = uuid_for_device_under(&device, &by_uuid).unwrap();
        assert_eq!(uuid, "aaaa-1111");
    }

    #[test]
    fn uuid_lookup_errors_when_device_unknown() {
        // No symlink resolves to the device — confirm we surface a
        // PreFlight error rather than panicking or returning empty.
        let tmp = tempfile::tempdir().unwrap();
        let device = tmp.path().join("real-device");
        std::fs::write(&device, b"").unwrap();
        let by_uuid = tmp.path().join("by-uuid");
        std::fs::create_dir(&by_uuid).unwrap();
        let err = uuid_for_device_under(&device, &by_uuid).unwrap_err();
        match err {
            ThinDom0Error::PreFlight(msg) => assert!(msg.contains("no UUID symlink")),
        }
    }

    fn sample_plan() -> ThinDom0Plan {
        ThinDom0Plan {
            guest_pci_bdfs: Vec::new(),
            force_unsigned: false,
            kernel_path: PathBuf::from("/boot/rotten-apple/vmlinuz"),
            initrd_path: PathBuf::from("/boot/rotten-apple/thin-dom0.cpio.gz"),
            kernel_source: PathBuf::from("/boot/vmlinuz-6.17.0-23-generic"),
            dom0_mem_mb: THINDOM0_DOM0_MEM_MB,
            dom0_mem_max_mb: THINDOM0_DOM0_MEM_MAX_MB,
            dom0_vcpus: 1,
            dom0_pinned_cpu: Some(12),
            user_root_device: PathBuf::from("/dev/mapper/ubuntu--vg-ubuntu--lv"),
            user_root_uuid: "abcd-1234-cafe-babe".to_string(),
            user_root_fstype: "ext4".to_string(),
            user_root_disk: PathBuf::from("/dev/nvme1n1"),
            user_root_partition: PathBuf::from("/dev/nvme1n1p3"),
            boot_partition: Some(PathBuf::from("/dev/nvme1n1p2")),
            guest_unlock: None,
            persistent_state_dir: PathBuf::from("/var/lib/rotten-apple"),
            grub_entry_name: "rotten-apple ThinDom0".to_string(),
            has_separate_boot: true,
            boot_fs_uuid: "boot-uuid-1111".to_string(),
            xen_image_basename: PathBuf::from("xen-4.20-amd64.gz"),
            framebuffer_gpu_bdf: Some("0000:00:02.0".to_string()),
            esp_device: Some(PathBuf::from("/dev/nvme0n1p1")),
            esp_fs_uuid: Some("B6D5-2FF2".to_string()),
            dry_run: true,
        }
    }

    #[test]
    fn lsblk_parser_picks_disk_from_lvm_chain() {
        // Real shape from the user's laptop: LV→LUKS→partition→disk.
        // The disk row is third in inverse order; we must find it by
        // TYPE column, not position.
        let out = "\
/dev/mapper/dm_crypt-0            crypt
/dev/mapper/ubuntu--vg-ubuntu--lv lvm
/dev/nvme1n1                      disk
/dev/nvme1n1p3                    part
";
        assert_eq!(parse_lsblk_for_disk(out),
                   Some(PathBuf::from("/dev/nvme1n1")));
    }

    #[test]
    fn lsblk_parser_picks_disk_from_plain_partition() {
        // Plain partition (no LVM, no LUKS) — disk is one row above
        // the partition. Pin: still picked by TYPE, not position.
        let out = "\
/dev/sda1 part
/dev/sda  disk
";
        assert_eq!(parse_lsblk_for_disk(out),
                   Some(PathBuf::from("/dev/sda")));
    }

    #[test]
    fn lsblk_parser_returns_none_when_no_disk_row() {
        // Odd output (loop device, ramdisk, etc.) — caller surfaces a
        // clear PreFlight error rather than guessing.
        let out = "/dev/loop0 loop\n";
        assert_eq!(parse_lsblk_for_disk(out), None);
    }

    #[test]
    fn lsblk_parser_skips_partitions_before_disk() {
        // Multiple partitions of the same disk show up before the disk
        // row in inverse order. Pin: the first DISK row wins, not the
        // first row.
        let out = "\
/dev/sda1 part
/dev/sda2 part
/dev/sda3 part
/dev/sda  disk
";
        assert_eq!(parse_lsblk_for_disk(out),
                   Some(PathBuf::from("/dev/sda")));
    }

    #[test]
    fn plan_summary_marks_sacred_ubuntu_as_untouched() {
        // The Display impl is the surface the user reads when they run
        // `rotten-apple plan-thindom0`. Pin: the summary explicitly says
        // the bare-metal entry and the user's rootfs are untouched —
        // this is the user-facing affordance for the sacred rule.
        let s = format!("{}", sample_plan());
        assert!(s.contains("No changes to the bare-metal Ubuntu menuentry"),
                "summary must promise the bare-metal entry is untouched");
        assert!(s.contains("No changes to the user's rootfs"),
                "summary must promise the user's rootfs is untouched");
        assert!(s.contains("/dev/mapper/ubuntu--vg-ubuntu--lv"),
                "summary must name the actual root device");
        assert!(s.contains("rotten-apple ThinDom0"),
                "summary must show the GRUB entry name");
    }

    #[test]
    fn plan_summary_includes_grub_script_preview() {
        // After the GRUB renderer landed, plan-thindom0 should show the
        // user the actual script that would be written. Pin presence of
        // the menuentry header and the search line so the preview can't
        // silently regress to "see /etc/grub.d/..." style placeholders.
        let s = format!("{}", sample_plan());
        assert!(s.contains("Preview — /etc/grub.d/41_rotten_apple_thindom0"),
                "summary must announce the GRUB preview");
        assert!(s.contains("menuentry 'rotten-apple ThinDom0'"),
                "preview must include the actual menuentry header");
        // ESP host → chainload entries search for the ESP's fs UUID
        // (the multiboot2 fallback that searched the boot fs is gone).
        assert!(s.contains("search --no-floppy --fs-uuid --set=root B6D5-2FF2"),
                "preview must search for the ESP fs UUID: {s}");
    }

    #[test]
    fn grub_inputs_strip_boot_prefix_when_separate() {
        // /boot is a separate fs → GRUB sees files at "/rotten-apple/..."
        // not "/boot/rotten-apple/..." because GRUB's path is partition-
        // relative after `search --set=root`.
        let p = sample_plan(); // has_separate_boot = true
        let g = p.grub_entry_inputs();
        assert_eq!(g.dom0_kernel, PathBuf::from("rotten-apple/vmlinuz"));
        assert_eq!(g.dom0_initrd, PathBuf::from("rotten-apple/thin-dom0.cpio.gz"));
        assert_eq!(g.xen_image,   PathBuf::from("xen-4.20-amd64.gz"));
        assert_eq!(g.boot_fs_uuid, "boot-uuid-1111");
    }

    #[test]
    fn wifi_networks_parse_nm_keyfiles() {
        // Real NM keyfile shapes: a valid wpa-psk network, an 802.1x
        // network with no psk, a WPA3/sae network (skipped for v1), a
        // non-wifi connection, and a non-UTF8 (`;`-separated byte-list)
        // ssid. Only the two valid wpa-psk networks should survive, sorted
        // by ssid.
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("etc/NetworkManager/system-connections");
        std::fs::create_dir_all(&dir).unwrap();

        std::fs::write(dir.join("Home.nmconnection"), "\
[connection]
id=Home
type=wifi

[wifi]
mode=infrastructure
ssid=HomeWifi

[wifi-security]
key-mgmt=wpa-psk
psk=fixture-not-a-secret
").unwrap();

        std::fs::write(dir.join("Work.nmconnection"), "\
[connection]
id=Work
type=wifi

[wifi]
ssid=WorkWifi

[wifi-security]
key-mgmt=wpa-eap
").unwrap();

        std::fs::write(dir.join("Wpa3.nmconnection"), "\
[connection]
id=Wpa3
type=wifi

[wifi]
ssid=Wpa3Net

[wifi-security]
key-mgmt=sae
psk=fixture-not-a-secret
").unwrap();

        std::fs::write(dir.join("Wired.nmconnection"), "\
[connection]
id=Wired
type=ethernet
").unwrap();

        std::fs::write(dir.join("Exotic.nmconnection"), "\
[connection]
id=Exotic
type=wifi

[wifi]
ssid=72;101;108;108;111

[wifi-security]
key-mgmt=wpa-psk
psk=fixture-not-a-secret
").unwrap();

        std::fs::write(dir.join("Abc.nmconnection"), "\
[connection]
id=Abc
type=wifi

[wifi]
ssid=AbcNet

[wifi-security]
key-mgmt=wpa-psk
psk=fixture-not-a-secret
").unwrap();

        let nets = wifi_networks_from_networkmanager(tmp.path());
        assert_eq!(nets.len(), 2,
                   "only the two valid wpa-psk networks should survive: {nets:?}");
        assert_eq!(nets[0].ssid, "AbcNet", "sorted by ssid: {nets:?}");
        assert_eq!(nets[1].ssid, "HomeWifi");
        assert_eq!(nets[1].psk, "fixture-not-a-secret");
    }

    #[test]
    fn wifi_networks_missing_dir_is_empty_not_error() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(wifi_networks_from_networkmanager(tmp.path()).is_empty());
    }

    #[test]
    fn nmcli_connection_list_keeps_only_wireless_and_unescapes_name() {
        // Real `nmcli -t -f NAME,TYPE connection show` shape: wifi,
        // ethernet, and vpn profiles side by side, plus a connection name
        // that itself contains a literal colon (nmcli escapes it `\:`).
        // Only the two wireless NAMEs should survive, colon unescaped.
        let out = "\
HomeWifi:802-11-wireless
Cafe\\: Guest:802-11-wireless
Wired:802-3-ethernet
CorpVPN:vpn
";
        let names = parse_nmcli_connection_list(out);
        assert_eq!(names, vec!["HomeWifi".to_string(), "Cafe: Guest".to_string()],
                   "unexpected names: {names:?}");
    }

    #[test]
    fn nmcli_connection_detail_extracts_valid_wpa_psk() {
        let out = "\
connection.id:HomeWifi
connection.type:802-11-wireless
802-11-wireless.ssid:HomeWifi
802-11-wireless-security.key-mgmt:wpa-psk
802-11-wireless-security.psk:fixture-not-a-secret
";
        let net = parse_nmcli_connection_detail(out).unwrap();
        assert_eq!(net.ssid, "HomeWifi");
        assert_eq!(net.psk, "fixture-not-a-secret");
    }

    #[test]
    fn nmcli_connection_detail_skips_sae() {
        // WPA3-personal — same v1 scope-cut as the keyfile parser.
        let out = "\
802-11-wireless.ssid:Wpa3Net
802-11-wireless-security.key-mgmt:sae
802-11-wireless-security.psk:fixture-not-a-secret
";
        assert!(parse_nmcli_connection_detail(out).is_none());
    }

    #[test]
    fn nmcli_connection_detail_skips_missing_psk() {
        // 802.1x-style entries carry no psk — nothing to bake.
        let out = "\
802-11-wireless.ssid:WorkWifi
802-11-wireless-security.key-mgmt:wpa-eap
";
        assert!(parse_nmcli_connection_detail(out).is_none());
    }

    #[test]
    fn nmcli_connection_detail_unescapes_colon_in_ssid() {
        // The ssid itself carries an escaped colon; the line's only OTHER
        // unescaped colon is the true key/value separator, so the parser
        // must not be fooled into splitting inside the escaped one.
        let out = "\
802-11-wireless.ssid:Cafe\\: Guest
802-11-wireless-security.key-mgmt:wpa-psk
802-11-wireless-security.psk:fixture-not-a-secret
";
        let net = parse_nmcli_connection_detail(out).unwrap();
        assert_eq!(net.ssid, "Cafe: Guest");
        assert_eq!(net.psk, "fixture-not-a-secret");
    }

    #[test]
    fn wireless_driver_found_via_sysfs_wireless_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let net = tmp.path().join("sys/class/net");
        std::fs::create_dir_all(&net).unwrap();

        // A wired NIC — no `wireless` marker, must be skipped.
        let eth0 = net.join("eth0");
        std::fs::create_dir_all(eth0.join("device")).unwrap();
        std::os::unix::fs::symlink("../../../bus/pci/drivers/e1000e",
                                    eth0.join("device/driver")).unwrap();

        // The wireless NIC — marked by a `wireless` subdirectory.
        let wlan0 = net.join("wlan0");
        std::fs::create_dir_all(wlan0.join("wireless")).unwrap();
        std::fs::create_dir_all(wlan0.join("device")).unwrap();
        std::os::unix::fs::symlink("../../../bus/pci/drivers/iwlwifi",
                                    wlan0.join("device/driver")).unwrap();

        let driver = wireless_driver_from_sysfs(tmp.path());
        assert_eq!(driver.as_deref(), Some("iwlwifi"));
    }

    #[test]
    fn wireless_driver_none_when_no_wireless_netdev() {
        let tmp = tempfile::tempdir().unwrap();
        let net = tmp.path().join("sys/class/net");
        let eth0 = net.join("eth0");
        std::fs::create_dir_all(eth0.join("device")).unwrap();
        std::os::unix::fs::symlink("../../../bus/pci/drivers/e1000e",
                                    eth0.join("device/driver")).unwrap();
        assert_eq!(wireless_driver_from_sysfs(tmp.path()), None);
    }

    #[test]
    fn agent_owned_psk_detected_from_nmcli_detail() {
        // The exact shape root's `nmcli -s` returned for DaranKH (metal
        // 2026-07-18): ssid present, psk EMPTY, psk-flags 1 (keyring).
        let keyring = "802-11-wireless.ssid:DaranKH\n\
                       802-11-wireless-security.key-mgmt:wpa-psk\n\
                       802-11-wireless-security.psk:\n\
                       802-11-wireless-security.psk-flags:1\n";
        assert!(detail_agent_owned_psk(keyring));
        assert!(parse_nmcli_connection_detail(keyring).is_none(),
                "empty psk must still refuse the normal parse");
        let system = "802-11-wireless.ssid:Home\n\
                      802-11-wireless-security.key-mgmt:wpa-psk\n\
                      802-11-wireless-security.psk:hunter22\n\
                      802-11-wireless-security.psk-flags:0\n";
        assert!(!detail_agent_owned_psk(system));
        assert!(parse_nmcli_connection_detail(system).is_some());
    }

    #[test]
    fn module_holders_parse_from_proc_modules() {
        // Real shapes from the operator's host: iwlwifi is held by its
        // op-mode module iwlmvm — the module a driver-seeded dependency
        // closure never pulls, whose absence is a silent dead radio.
        let pm = "iwlmvm 1048576 0 - Live 0x0000000000000000\n\
                  iwlwifi 655360 1 iwlmvm, Live 0x0000000000000000\n\
                  cfg80211 1536000 3 iwlmvm,mac80211,iwlwifi, Live 0x0000000000000000\n";
        assert_eq!(parse_module_holders(pm, "iwlwifi"), vec!["iwlmvm"]);
        assert_eq!(parse_module_holders(pm, "cfg80211"),
                   vec!["iwlmvm", "mac80211", "iwlwifi"]);
        assert!(parse_module_holders(pm, "iwlmvm").is_empty(), "'-' = no holders");
        assert!(parse_module_holders(pm, "nosuch").is_empty());
    }

    #[test]
    fn wifi_network_debug_redacts_psk() {
        // The whole point of the manual Debug impl: a stray {:?} must
        // never leak the PSK.
        let net = WifiNetwork { ssid: "HomeWifi".to_string(), psk: "super-secret-passphrase".to_string() };
        let dbg = format!("{net:?}");
        assert!(!dbg.contains("super-secret-passphrase"),
                "Debug must redact the psk: {dbg}");
        assert!(dbg.contains("HomeWifi"), "Debug should still show the ssid: {dbg}");
    }

    #[test]
    fn grub_inputs_keep_boot_prefix_when_unified() {
        // /boot lives on / → GRUB sees files at "/boot/rotten-apple/..."
        // and the search uses the rootfs UUID.
        let mut p = sample_plan();
        p.has_separate_boot = false;
        p.boot_fs_uuid = p.user_root_uuid.clone();
        let g = p.grub_entry_inputs();
        assert_eq!(g.dom0_kernel, PathBuf::from("boot/rotten-apple/vmlinuz"));
        assert_eq!(g.dom0_initrd, PathBuf::from("boot/rotten-apple/thin-dom0.cpio.gz"));
        assert_eq!(g.xen_image,   PathBuf::from("boot/xen-4.20-amd64.gz"));
        assert_eq!(g.boot_fs_uuid, p.user_root_uuid);
    }
}

#[cfg(test)]
mod guest_pci_claim_tests {
    use super::*;
    use rotten_apple_manifest::Profile;

    fn profile(pci: &str) -> Profile {
        Profile::from_str(&format!(r#"
            [profile]
            name = "g"
            type = "appliance"
            [meta]
            [resources]
            memory_active = "1G"
            memory_idle = "1G"
            memory_minimum = "512M"
            vcpus_active = 1
            vcpus_idle = 1
            vcpus_minimum = 1
            [storage]
            root = {{ kind = "block", source = "/dev/nvme0n1" }}
            {pci}
        "#)).unwrap()
    }

    #[test]
    fn the_framebuffer_gpu_is_excluded_however_a_guest_asks_for_it() {
        // THE BLACK-SCREEN GUARD. In ParavirtOnly dom0 keeps the panel by
        // keeping the iGPU bound to i915. If a guest manifest naming the
        // iGPU could push it onto the hide list, the manifest would
        // silently override the display decision and the operator would
        // boot to a black screen with a working machine behind it — the
        // 2026-05-07 failure, re-entered through a new door.
        //
        // Both spellings, because the exclusion compares canonical form.
        let ps = vec![profile("[gpu]\nmode = \"passthrough\"\ndevice = \"0000:00:02.0\"")];
        assert!(guest_claimed_pci_bdfs(&ps, Some("0000:00:02.0")).is_empty());
        let ps = vec![profile("[[pci_passthrough]]\ndevice = \"00:02.0\"")];
        assert!(guest_claimed_pci_bdfs(&ps, Some("0000:00:02.0")).is_empty(),
                "short form must be excluded too");
    }

    #[test]
    fn a_guest_storage_controller_survives_the_filter() {
        let ps = vec![profile("[[pci_passthrough]]\ndevice = \"0000:03:00.0\"")];
        assert_eq!(guest_claimed_pci_bdfs(&ps, Some("0000:00:02.0")),
                   vec!["0000:03:00.0".to_string()]);
    }

    #[test]
    fn two_guests_naming_the_same_function_now_CONTEND_rather_than_dedupe() {
        // This asserted a silent dedupe until Ptah IX censused the claim
        // it rested on (59a660d0). Two distinct profiles claiming one
        // physical function is a CONFLICT: deduping produced one cmdline
        // entry and two guests each believing they owned the card.
        let ps = vec![profile("[[pci_passthrough]]\ndevice = \"0000:03:00.0\""),
                      profile("[[pci_passthrough]]\ndevice = \"03:00.0\"")];
        assert!(guest_claimed_pci_bdfs(&ps, None).is_empty(),
                "a contested function must reach no guest");
    }

    #[test]
    fn a_host_with_no_manifests_claims_nothing() {
        assert!(guest_claimed_pci_bdfs(&[], Some("0000:00:02.0")).is_empty());
        assert!(guest_pci_bdfs_from_dir(
            Path::new("/nonexistent/rotten-apple"), None, &[]).is_empty());
    }

    #[test]
    fn an_unparseable_file_in_the_config_dir_does_not_stop_the_boot() {
        // Refusing to boot over a stray file in /etc/rotten-apple is a
        // worse failure than ignoring it: the guest that needed the device
        // refuses to start on its own, with a message that names the file.
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("junk.toml"), "this is not a manifest {{{").unwrap();
        std::fs::write(d.path().join("notes.txt"), "ignored").unwrap();
        std::fs::write(d.path().join("win.toml"), format!(r#"
            [profile]
            name = "w"
            type = "appliance"
            [meta]
            [resources]
            memory_active = "1G"
            memory_idle = "1G"
            memory_minimum = "512M"
            vcpus_active = 1
            vcpus_idle = 1
            vcpus_minimum = 1
            [storage]
            root = {{ kind = "pci-passthrough" }}
            [[pci_passthrough]]
            device = "0000:03:00.0"
        "#)).unwrap();
        assert_eq!(guest_pci_bdfs_from_dir(d.path(), None, &[]),
                   vec!["0000:03:00.0".to_string()]);
    }
}

#[cfg(test)]
mod dom0_reserved_pci_tests {
    use super::*;
    use rotten_apple_manifest::Profile;

    fn claiming(bdf: &str) -> Profile {
        Profile::from_str(&format!(r#"
            [profile]
            name = "g"
            type = "appliance"
            [meta]
            [resources]
            memory_active = "1G"
            memory_idle = "1G"
            memory_minimum = "512M"
            vcpus_active = 1
            vcpus_idle = 1
            vcpus_minimum = 1
            [storage]
            root = {{ kind = "pci-passthrough" }}
            [[pci_passthrough]]
            device = "{bdf}"
        "#)).unwrap()
    }

    #[test]
    fn a_guest_may_not_claim_the_controller_dom0_boots_from() {
        // THE LOADED GUN. /init can now take a device away from a live
        // driver, which it must — nvme has already claimed every
        // controller by the time the bind runs. Unbinding nvme from
        // dom0's OWN controller removes its root, ESP and state volume
        // mid-boot. One wrong hex digit (02 for 03) is the entire
        // distance between a Windows guest and an unbootable dom0, and
        // nothing upstream catches it: claimed_pci_functions checks
        // syntax and double-claims, and the guest filter only knew about
        // the framebuffer GPU.
        let reserved = vec!["0000:02:00.0".to_string()];
        let ps = vec![claiming("0000:02:00.0")];
        assert!(guest_claimed_pci_bdfs_excluding(&ps, None, &reserved).is_empty(),
                "dom0's own storage controller must never reach the cmdline");

        // Short form must be caught too — the comparison is canonical.
        let ps = vec![claiming("02:00.0")];
        assert!(guest_claimed_pci_bdfs_excluding(&ps, None, &reserved).is_empty());
    }

    #[test]
    fn the_neighbouring_controller_is_still_allowed() {
        // The guard must not be so broad it blocks the actual use case:
        // on this machine dom0 boots off 0000:02:00.0 and Windows wants
        // 0000:03:00.0, one function apart.
        let reserved = vec!["0000:02:00.0".to_string()];
        let ps = vec![claiming("0000:03:00.0")];
        assert_eq!(guest_claimed_pci_bdfs_excluding(&ps, None, &reserved),
                   vec!["0000:03:00.0".to_string()]);
    }

    #[test]
    fn whole_disk_name_strips_partitions_both_spellings() {
        assert_eq!(whole_disk_name("nvme0n1p2").as_deref(), Some("nvme0n1"));
        assert_eq!(whole_disk_name("nvme0n1p13").as_deref(), Some("nvme0n1"));
        assert_eq!(whole_disk_name("sda3").as_deref(),       Some("sda"));
        assert_eq!(whole_disk_name("sda"),                   None);
        // nvme0n1 is a WHOLE DISK. A trailing-digit rule turns it into
        // "nvme0n", which is not a device — the bug this test caught.
        assert_eq!(whole_disk_name("nvme0n1"),               None);
        assert_eq!(whole_disk_name("mmcblk0p1").as_deref(),  Some("mmcblk0"));
        assert_eq!(whole_disk_name("mmcblk0"),               None);
        assert_eq!(whole_disk_name("vdb2").as_deref(),       Some("vdb"));
    }

    #[test]
    fn a_device_not_behind_pci_yields_none_not_a_guess() {
        // "couldn't tell" must stay distinguishable from "some other
        // BDF": the caller uses this to REFUSE, and a None silently read
        // as cleared is defect 60bc15db wearing a new hat.
        assert_eq!(pci_function_of_block_device(Path::new("/dev/loop0")), None);
        assert_eq!(pci_function_of_block_device(Path::new("/dev/does-not-exist")), None);
    }

    #[test]
    fn nothing_resolving_is_UNDETERMINED_not_an_empty_reserve_list() {
        // PTAH IX, 6d9c74f8, HIGH. The empty Vec meant BOTH "dom0 has no
        // PCI storage to protect" and "every input failed to resolve",
        // and the caller could not tell them apart — so it proceeded
        // unguarded. pci_function_of_block_device's own docstring warned
        // about exactly this and its only caller did it anyway.
        let r = dom0_reserved_pci_functions(&[None, Some(Path::new("/dev/nope"))]);
        assert!(r.is_undetermined(), "must refuse, not report an empty reserve: {r:?}");
        assert!(r.functions().is_empty());
    }

    #[test]
    fn no_inputs_at_all_is_known_empty_not_undetermined() {
        // A host genuinely without PCI storage to protect is a different
        // state from one we failed to inspect. Collapsing them is the bug.
        let r = dom0_reserved_pci_functions(&[None, None]);
        assert!(!r.is_undetermined(), "no inputs is not a failed inspection: {r:?}");
    }

    #[test]
    fn by_id_paths_resolve_the_same_as_kernel_names() {
        // THE DEFECT ITSELF. dom0_reserved_pci_functions is fed by-id
        // paths — stable_disk_path_for / stable_partition_path_for return
        // them correctly for their own purpose — but /sys/block/<name>
        // exists only for KERNEL names, so both storage inputs resolved to
        // None and the guard ran on the ESP input alone. That input is
        // filtered on xen_efi_present, which is FALSE on a first lift:
        // the guard went inert exactly when a fresh manifest is most
        // likely to carry a wrong BDF.
        //
        // Measured here rather than asserted: skipped on a host without
        // by-id, and it compares the two spellings rather than pinning a
        // BDF this machine happens to have.
        let Ok(rd) = std::fs::read_dir("/dev/disk/by-id") else { return };
        for e in rd.flatten() {
            let by_id = e.path();
            let Ok(kernel) = std::fs::canonicalize(&by_id) else { continue };
            if !kernel.to_string_lossy().contains("nvme") { continue }
            let via_kernel = pci_function_of_block_device(&kernel);
            if via_kernel.is_none() { continue }
            let via_by_id = pci_function_of_block_device(&by_id);
            assert_eq!(via_by_id, via_kernel,
                       "{} and {} name the same device and must resolve alike",
                       by_id.display(), kernel.display());
            return;
        }
    }
}

#[cfg(test)]
mod live_machine_derivation {
    use super::*;

    #[test]
    fn derives_this_machines_storage_controller_when_present() {
        // Not a unit test — a MEASUREMENT, and skipped rather than failed
        // on any other machine. The stranger audit's lesson is that this
        // machine's shape hides defects; the counter-lesson is that facts
        // the code cannot contain still have to be checked against it.
        if !Path::new("/sys/block/nvme0n1").exists() { return }
        let got = pci_function_of_block_device(Path::new("/dev/nvme0n1"));
        eprintln!("MEASURED: /dev/nvme0n1 -> {got:?}");
        assert!(got.is_some(), "sysfs walk found no PCI parent for nvme0n1");
        // Whatever it is, a partition of it must resolve identically.
        if Path::new("/sys/block/nvme0n1/nvme0n1p1").exists() {
            assert_eq!(pci_function_of_block_device(Path::new("/dev/nvme0n1p1")), got,
                       "a partition must resolve to the same controller as its disk");
        }
    }
}

#[cfg(test)]
mod cross_profile_claim_tests {
    use super::*;
    use rotten_apple_manifest::Profile;

    fn manifest_text(name: &str, bdf: &str) -> String {
        format!(r#"
            [profile]
            name = "{name}"
            type = "appliance"
            [meta]
            [resources]
            memory_active = "1G"
            memory_idle = "1G"
            memory_minimum = "512M"
            vcpus_active = 1
            vcpus_idle = 1
            vcpus_minimum = 1
            [storage]
            root = {{ kind = "pci-passthrough" }}
            [[pci_passthrough]]
            device = "{bdf}"
        "#)
    }

    fn named(name: &str, bdf: &str) -> Profile {
        Profile::from_str(&format!(r#"
            [profile]
            name = "{name}"
            type = "appliance"
            [meta]
            [resources]
            memory_active = "1G"
            memory_idle = "1G"
            memory_minimum = "512M"
            vcpus_active = 1
            vcpus_idle = 1
            vcpus_minimum = 1
            [storage]
            root = {{ kind = "pci-passthrough" }}
            [[pci_passthrough]]
            device = "{bdf}"
        "#)).unwrap()
    }

    #[test]
    fn two_profiles_claiming_one_card_is_a_conflict_not_a_duplicate() {
        // PTAH IX, babc02d7. Deduping produced ONE hide_pci entry and TWO
        // guests each believing they owned the card; the second to start
        // failed inside libxl with a message naming neither manifest.
        // The schema cannot catch this — it is a fact about a SET of
        // files, and load_examples.rs asserts it only for the two we ship.
        let ps = vec![named("win", "0000:03:00.0"), named("other", "03:00.0")];
        let got = guest_claimed_pci_bdfs_excluding(&ps, None, &[]);
        assert!(got.is_empty(),
                "a contested function must reach NO guest, got {got:?}");
    }

    #[test]
    fn a_conflict_does_not_poison_the_uncontested_devices() {
        // The refusal must be surgical. Dropping every device because two
        // profiles argued over one would take out working guests.
        let ps = vec![named("a", "0000:03:00.0"),
                      named("b", "0000:03:00.0"),
                      named("c", "0000:05:00.0")];
        assert_eq!(guest_claimed_pci_bdfs_excluding(&ps, None, &[]),
                   vec!["0000:05:00.0".to_string()]);
    }

    #[test]
    fn one_profile_claiming_one_card_still_works() {
        let ps = vec![named("win", "0000:03:00.0")];
        assert_eq!(guest_claimed_pci_bdfs_excluding(&ps, None, &[]),
                   vec!["0000:03:00.0".to_string()]);
    }

    #[test]
    fn two_manifests_sharing_a_name_still_contend() {
        // THE DEFECT PTAH FOUND. The previous version excluded same-NAME
        // claimants to forgive one manifest appearing twice — delegating
        // to a name-uniqueness rule that DOES NOT EXIST anywhere in this
        // workspace (censused, 59a660d0). So two different manifests both
        // called "windows", both claiming one BDF, passed as not-a-
        // conflict: the dedup added to forgive a filesystem accident
        // reopened exactly the failure the check exists to prevent.
        //
        // Name is now absent from the decision entirely. Sameness is
        // decided by FILE IDENTITY in guest_pci_bdfs_from_dir, before
        // these ever reach here — see the test below.
        let ps = vec![named("windows", "0000:03:00.0"),
                      named("windows", "0000:03:00.0")];
        assert!(guest_claimed_pci_bdfs_excluding(&ps, None, &[]).is_empty(),
                "same name is not proof of same manifest");
    }

    #[test]
    fn one_manifest_symlinked_twice_is_one_claimant() {
        // The accident the name check was TRYING to forgive, handled by
        // the correct discriminator. read_dir cannot return an entry
        // twice, so the only way one manifest appears twice is a symlink,
        // a hardlink or a copy — and (dev, ino) is the exact test for the
        // first two. A copy is genuinely a separate file and SHOULD
        // contend.
        let d = tempfile::tempdir().unwrap();
        let real = d.path().join("windows.toml");
        std::fs::write(&real, manifest_text("windows", "0000:03:00.0")).unwrap();
        std::os::unix::fs::symlink(&real, d.path().join("also-windows.toml")).unwrap();
        std::fs::hard_link(&real, d.path().join("linked.toml")).unwrap();

        assert_eq!(guest_pci_bdfs_from_dir(d.path(), None, &[]),
                   vec!["0000:03:00.0".to_string()],
                   "a symlink and a hardlink to one manifest are one claimant");
    }

    #[test]
    fn a_copied_manifest_is_a_separate_file_and_does_contend() {
        // The other side of the same rule, and the one a path-string
        // dedup would get wrong.
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("a.toml"),
                       manifest_text("win-a", "0000:03:00.0")).unwrap();
        std::fs::write(d.path().join("b.toml"),
                       manifest_text("win-b", "0000:03:00.0")).unwrap();
        assert!(guest_pci_bdfs_from_dir(d.path(), None, &[]).is_empty(),
                "two real files claiming one card is a conflict");
    }
}

#[cfg(test)]
mod preserve_staged_tests {
    use super::*;

    /// A minimal bzImage header carrying `release` where the kernel puts
    /// its version string, so preserve naming can be tested without a
    /// 17 MB kernel.
    fn fake_bzimage(release: &str) -> Vec<u8> {
        let mut b = vec![0u8; 0x1000];
        b[0x1fe] = 0x55; b[0x1ff] = 0xaa;
        b[0x202..0x206].copy_from_slice(b"HdrS");
        let off: u16 = 0x400 - 0x200;
        b[0x20e..0x210].copy_from_slice(&off.to_le_bytes());
        b[0x400..0x400 + release.len()].copy_from_slice(release.as_bytes());
        b
    }

    #[test]
    fn a_first_lift_has_nothing_to_preserve() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(preserve_staged_assets(d.path(), false).unwrap(),
                   Preserved::NothingStaged);
    }

    #[test]
    fn the_staged_kernel_and_initrd_are_kept_under_their_release() {
        // THE DEFECT THIS CLOSES: copy_kernel was a plain fs::copy and the
        // rootfs builder writes straight over the cpio, so a re-lift
        // destroyed the only image that has ever booted this machine AND
        // the last surviving copy of its kernel — apt garbage-collected
        // vmlinuz-7.0.0-27-generic long ago.
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("vmlinuz"), fake_bzimage("7.0.0-27-generic")).unwrap();
        std::fs::write(d.path().join("thin-dom0.cpio.gz"), b"old image").unwrap();

        let kept = match preserve_staged_assets(d.path(), false).unwrap() {
            Preserved::Kept(k) => k,
            other => panic!("expected Kept, got {other:?}"),
        };
        assert_eq!(kept.len(), 2);
        // Named for what they ARE, not a generation number — the name is
        // the last record of which kernel they belong to.
        assert!(d.path().join("vmlinuz.7.0.0-27-generic").exists());
        assert!(d.path().join("thin-dom0.cpio.gz.7.0.0-27-generic").exists());
        assert_eq!(std::fs::read(d.path().join("thin-dom0.cpio.gz.7.0.0-27-generic"))
                       .unwrap(), b"old image");
        // The originals are untouched — this preserves, it does not move.
        assert!(d.path().join("vmlinuz").exists());
    }

    #[test]
    fn a_second_lift_does_not_clobber_the_older_copy() {
        // The subtle one. On the second re-lift the staged assets are
        // whatever the FIRST re-lift wrote — newer, and not the ones worth
        // keeping. Overwriting the existing preserve with them would
        // defeat the whole mechanism on exactly the run where it matters.
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("vmlinuz"), fake_bzimage("7.0.0-27-generic")).unwrap();
        std::fs::write(d.path().join("thin-dom0.cpio.gz"), b"NEWER image").unwrap();
        std::fs::write(d.path().join("thin-dom0.cpio.gz.7.0.0-27-generic"),
                       b"the original").unwrap();

        preserve_staged_assets(d.path(), false).unwrap();
        assert_eq!(std::fs::read(d.path().join("thin-dom0.cpio.gz.7.0.0-27-generic"))
                       .unwrap(), b"the original",
                   "the older preserved copy must survive a later lift");
    }

    #[test]
    fn an_unreadable_kernel_still_preserves_under_a_named_suffix() {
        // Never silently skip. A vmlinuz we cannot parse is still the only
        // copy of something; it gets kept under a suffix that says so
        // rather than being dropped for lack of a version string.
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("vmlinuz"), b"not a bzImage").unwrap();
        preserve_staged_assets(d.path(), false).unwrap();
        assert!(d.path().join("vmlinuz.unknown-release").exists());
    }

    #[test]
    fn preserving_a_cpio_that_was_already_overwritten_keeps_the_wrong_bytes() {
        // THE ORDERING BUG, pinned as a property rather than a comment.
        //
        // The rootfs build packs STRAIGHT ONTO thin-dom0.cpio.gz. My first
        // version ran the preserve next to the kernel copy, which is AFTER
        // that pack — so it copied the NEW image aside and reported
        // success while the old one was already gone. A preservation that
        // runs after the overwrite is worse than none: it claims a safety
        // it does not provide.
        //
        // This test does not exercise `execute` (that needs root and a
        // mirror); it demonstrates the property that makes the ordering
        // load-bearing — preserve reads whatever is on disk AT THE TIME.
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("vmlinuz"), fake_bzimage("7.0.0-27-generic")).unwrap();
        std::fs::write(d.path().join("thin-dom0.cpio.gz"), b"THE OLD IMAGE").unwrap();

        // Simulate the build having already run: the file is now the new one.
        std::fs::write(d.path().join("thin-dom0.cpio.gz"), b"the new image").unwrap();
        preserve_staged_assets(d.path(), false).unwrap();

        let kept = std::fs::read(
            d.path().join("thin-dom0.cpio.gz.7.0.0-27-generic")).unwrap();
        assert_eq!(kept, b"the new image",
                   "preserve copies what is on disk NOW — which is exactly why it must \
                    run before the build, not after it");
        assert_ne!(kept, b"THE OLD IMAGE",
                   "and this is what is lost when the ordering is wrong");
    }

    #[test]
    fn a_dry_run_reports_without_writing() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("vmlinuz"), fake_bzimage("7.0.0-27-generic")).unwrap();
        let kept = match preserve_staged_assets(d.path(), true).unwrap() {
            Preserved::Kept(k) => k,
            other => panic!("{other:?}"),
        };
        assert_eq!(kept.len(), 1);
        assert!(!d.path().join("vmlinuz.7.0.0-27-generic").exists(),
                "a dry run must not write");
    }
}

#[cfg(test)]
mod pci_seam_census {
    use super::*;

    /// PTAH'S CENSUS, RERUN AGAINST THE MOVED SEAM (3dbd01d0).
    ///
    /// Under the first seam this host produced Function 3 / Undetermined
    /// 43 / NotBehindPci 0 — every loop and dm device, the canonical
    /// not-behind-PCI cases, landed in the INABILITY state, and the state
    /// added to hold them was never reached. A classification whose whole
    /// point is a distinction must actually make it.
    #[test]
    fn every_block_device_on_this_host_classifies_sensibly() {
        let Ok(rd) = std::fs::read_dir("/sys/block") else { return };
        let (mut func, mut virt, mut unknown) = (0u32, 0u32, 0u32);
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let dev = PathBuf::from(format!("/dev/{name}"));
            match pci_function_of(&dev) {
                PciFunctionOf::Function(_) => func += 1,
                PciFunctionOf::NotBehindPci => {
                    virt += 1;
                    // loop/dm/zram are virtual BY CONSTRUCTION, and so is
                    // xvd* (Xen blkfront) when the suite runs inside a Xen
                    // guest -- as it now does on the lifted laptop. If any
                    // other device lands here the seam has moved wrong.
                    assert!(name.starts_with("loop") || name.starts_with("dm-")
                            || name.starts_with("zram") || name.starts_with("md")
                            || name.starts_with("xvd"),
                            "{name} classified not-behind-PCI — is that right?");
                }
                PciFunctionOf::Undetermined => unknown += 1,
            }
        }
        eprintln!("CENSUS  Function={func}  NotBehindPci={virt}  Undetermined={unknown}");
        // The point of the fix: virtual devices are DETERMINED now.
        assert!(virt > 0, "not one device reached NotBehindPci — the seam is still wrong");
        // And a device sysfs lists is never an inability: we can always
        // tell, because sysfs is the thing that knows.
        assert_eq!(unknown, 0,
                   "sysfs lists these; none of them should be an inability");
    }

    #[test]
    fn a_device_sysfs_does_not_know_is_the_genuine_inability() {
        // The USB stick unplugged mid-session and /sys/block/sdb vanished
        // — which is exactly this case, and the right answer. "I cannot
        // see it" is not "it is not behind PCI".
        assert_eq!(pci_function_of(Path::new("/dev/definitely-not-a-disk")),
                   PciFunctionOf::Undetermined);
    }

    #[test]
    fn a_loop_device_is_determined_not_unknown() {
        // The one case that was genuinely over-refused, and the one the
        // previous fix did not reach.
        if !Path::new("/sys/block/loop0").exists() { return }
        assert_eq!(pci_function_of(Path::new("/dev/loop0")),
                   PciFunctionOf::NotBehindPci,
                   "a loop device is not behind PCI — that is an answer, not a failure");
    }

    #[test]
    fn a_real_nvme_still_resolves_to_its_controller() {
        // The regression guard: moving the seam must not lose the case
        // the whole guard exists for.
        if !Path::new("/sys/block/nvme0n1").exists() { return }
        assert!(matches!(pci_function_of(Path::new("/dev/nvme0n1")),
                         PciFunctionOf::Function(_)));
        assert_eq!(pci_function_of(Path::new("/dev/nvme0n1")),
                   pci_function_of(Path::new("/dev/nvme0n1p1")),
                   "a partition and its disk name the same controller");
    }
}
