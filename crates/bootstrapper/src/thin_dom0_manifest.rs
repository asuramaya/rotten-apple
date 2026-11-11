//! User-desktop guest manifest generator.
//!
//! When ThinDom0 boots, its cockpit auto-starts a guest from the
//! manifest at `/etc/rotten-apple/user-desktop.toml`. That guest IS
//! the user's daily-driver Ubuntu desktop, now living as a domU rather
//! than as dom0 itself.
//!
//! The manifest mirrors `manifests/this-machine-ubuntu-domu.toml`
//! (which the v0.0.1 lift was the conceptual ancestor of) but with
//! values derived from the host at install time, not hand-edited.
//!
//! Disk passthrough strategy:
//!   `kind = "block"` with source = the parent physical disk
//!   (`plan.user_root_disk`, e.g. `/dev/nvme1n1`). The guest sees the
//!   whole disk; pygrub reads /boot from its own partition; the
//!   guest's existing kernel + initramfs + LUKS + GRUB config all
//!   work unmodified. Same shape as `manifests/this-machine-ubuntu-domu.toml`
//!   from the v0.0.1 lift.
//!
//! This means dom0 cannot mount any partition on that disk at runtime
//! (concurrent RW would corrupt the guest's filesystems). dom0 keeps
//! ephemeral state in tmpfs and reconstructs structural state at boot
//! from /sys/kernel/iommu_groups + xenstore. Persistent dom0 state is
//! a Phase 6 concern (likely a small dedicated rotten-apple partition
//! carved at install time, or PV-USB to a host-side state file).

use std::path::{Path, PathBuf};

use rotten_apple_manifest::TpmMode;

use crate::thin_dom0::ThinDom0Plan;

/// User-desktop guest sizing — hard-capped, not host-dependent.
///
/// 4 vcpus = 2 P-threads + 2 E-threads (a hyperthreaded P-core plus
/// 2 E-cores). 4 GB per thread = 16 GB total. iGPU passthrough as the
/// default visual experience. Leaves the rest of the host (more
/// P/E-cores, dGPU, remaining RAM) free for other compute guests
/// (SteamOS, LLM containers, etc.).
///
/// DERIVED machine-state, not a user-editable file (ruling 2103335a):
/// user-desktop.toml is regenerated from these constants + the persisted
/// host facts on every `build-dom0` repack, same cadence as code. A hand
/// edit survives only until the next repack — see the "do not hand-edit"
/// header this module renders into the file itself. To change sizing,
/// change these constants (or, once a declared-intent override layer
/// exists, the inputs it reads — not yet built).
pub const THINDOM0_USER_DESKTOP_VCPUS: u32 = 4;
pub const THINDOM0_USER_DESKTOP_MEM_MB: u64 = 16 * 1024;
pub const USER_DESKTOP_MANIFEST_FILENAME: &str = "user-desktop.toml";
pub const USER_DESKTOP_VISIBLE_MANIFEST_FILENAME: &str = "user-desktop-visible.toml";
pub const USER_DESKTOP_MANIFEST_PATH: &str = "/etc/rotten-apple/user-desktop.toml";
pub const USER_DESKTOP_VISIBLE_MANIFEST_PATH: &str =
    "/etc/rotten-apple/user-desktop-visible.toml";

/// Where dom0's /init stages the guest's kernel + initrd (copied off the
/// host /boot partition before that disk is released to the guest, see
/// `thin_dom0_rootfs::render_init_script`). tmpfs paths: libxl only reads
/// them during domain build, so they never need to survive a reboot.
pub const GUEST_KERNEL_STAGE_DIR: &str = "/run/rotten-apple/guest";
pub const GUEST_KERNEL_STAGED_PATH: &str = "/run/rotten-apple/guest/vmlinuz";
pub const GUEST_INITRD_STAGED_PATH: &str = "/run/rotten-apple/guest/initrd.img";

/// The per-machine facts `render_user_desktop_manifest` actually consumes
/// — deliberately NOT `ThinDom0Plan` (~20 fields, mostly dom0's own
/// kernel/sizing facts with no meaning to the guest manifest). Scoping to
/// exactly these lets a `build-dom0` repack (which has no `ThinDom0Plan` —
/// that comes only from `ThinDom0Plan::for_this_host()`, bare-metal-only,
/// see thread 94e6c9b8) regenerate the manifest from persisted state
/// instead of full host re-detection.
#[derive(Debug, Clone)]
pub struct UserDesktopHostFacts {
    /// The root device on the guest's `[boot] cmdline` (`root=...`) — the
    /// LV/mapper path, distinct from `user_root_partition` below.
    pub user_root_device: PathBuf,
    /// The LUKS container partition passed through as `[storage] root`.
    pub user_root_partition: PathBuf,
    /// The separate /boot partition, when the host has one.
    pub boot_partition: Option<PathBuf>,
    /// TPM auto-unlock of the guest's LUKS (`None` = feature OFF). When ON
    /// the guest gets the RAKEY key disk and four `rd.luks.*` cmdline tokens.
    pub guest_unlock: Option<GuestUnlock>,
}

/// The guest LUKS identity the auto-unlock cmdline names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestUnlock {
    /// LUKS container UUID (as in crypttab `UUID=...`).
    pub uuid: String,
    /// Mapper name — MUST equal the guest's own /etc/crypttab name, or the
    /// installed system reopens the disk under a different mapper.
    pub name: String,
}

impl GuestUnlock {
    /// The four kernel cmdline tokens. `rd.luks.crypttab=no` is load-bearing:
    /// the initramfs crypttab wins over a plain `rd.luks.key`. The per-UUID
    /// options REPLACE the global `rd.luks.options=timeout=0` for this disk,
    /// so `timeout=0` is repeated here — without it the passphrase fallback
    /// would die at systemd's default prompt timeout (desk-verified with both
    /// present, 2026-11-11).
    pub fn cmdline_tokens(&self) -> String {
        format!(
            "rd.luks.crypttab=no rd.luks.name={u}={n} \
             rd.luks.key={u}=/luks.key:LABEL=RAKEY \
             rd.luks.options={u}=keyfile-timeout=10s,timeout=0",
            u = self.uuid, n = self.name)
    }

    /// Inverse of `cmdline_tokens`, for regenerating from a deployed manifest.
    pub fn from_cmdline(cmdline: &str) -> Option<GuestUnlock> {
        if !cmdline.split_whitespace().any(|t| t == "rd.luks.crypttab=no") { return None }
        let (uuid, name) = cmdline.split_whitespace()
            .find_map(|t| t.strip_prefix("rd.luks.name="))?
            .split_once('=')?;
        Some(GuestUnlock { uuid: uuid.to_string(), name: name.to_string() })
    }
}

/// Outcome of deriving the guest LUKS identity from the host crypttab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnlockDerivation {
    On(GuestUnlock),
    /// Feature OFF; the string is the one-line reason the lift prints.
    Off(String),
}

/// Pure: pick the LUKS entry of the host's /etc/crypttab that backs the root
/// filesystem. Exactly one luks entry → it. Several → the one whose UUID
/// equals `root_luks_uuid` (the LUKS UUID under the root, when the caller
/// could resolve it). Zero or still ambiguous → OFF. Entries that are not
/// UUID-addressed (`/dev/sda3`, `PARTUUID=`) cannot name the guest's
/// `rd.luks.name=` and count as ambiguity, never guesses.
pub fn derive_guest_unlock(crypttab: &str, root_luks_uuid: Option<&str>) -> UnlockDerivation {
    let mut luks: Vec<(String, Option<String>)> = Vec::new(); // (name, uuid)
    for line in crypttab.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') { continue }
        let mut f = line.split_whitespace();
        let (Some(name), Some(src)) = (f.next(), f.next()) else { continue };
        let _key = f.next();
        let opts = f.next().unwrap_or("");
        if opts.split(',').any(|o| matches!(o, "swap" | "plain" | "tcrypt" | "bitlk")
                                  || o.starts_with("tmp=")) { continue }
        let uuid = src.strip_prefix("UUID=")
            .or_else(|| src.strip_prefix("/dev/disk/by-uuid/"))
            .map(|u| u.to_ascii_lowercase());
        luks.push((name.to_string(), uuid));
    }
    let pick = |e: &(String, Option<String>)| match &e.1 {
        Some(u) => UnlockDerivation::On(GuestUnlock { uuid: u.clone(), name: e.0.clone() }),
        None => UnlockDerivation::Off(format!(
            "guest auto-unlock OFF: crypttab entry {} is not addressed by UUID", e.0)),
    };
    match luks.len() {
        0 => UnlockDerivation::Off("guest auto-unlock OFF: no luks entry in /etc/crypttab".into()),
        1 => pick(&luks[0]),
        n => {
            let want = root_luks_uuid.map(|u| u.to_ascii_lowercase());
            let hits: Vec<_> = luks.iter()
                .filter(|e| want.is_some() && e.1 == want).collect();
            if hits.len() == 1 { pick(hits[0]) } else {
                UnlockDerivation::Off(format!(
                    "guest auto-unlock OFF: {n} luks entries in /etc/crypttab, \
                     none uniquely backs the root"))
            }
        }
    }
}

/// Impure wrapper for the lift: read /etc/crypttab, resolve the root LUKS
/// UUID from the root partition, derive, and say the outcome in one line.
pub fn guest_unlock_for_this_host(root_partition: &Path) -> Option<GuestUnlock> {
    let text = match std::fs::read_to_string("/etc/crypttab") {
        Ok(t) => t,
        Err(e) => {
            eprintln!("    [unlock] guest auto-unlock OFF: cannot read /etc/crypttab: {e}");
            return None;
        }
    };
    let root_uuid = crate::thin_dom0::uuid_for_device_pub(root_partition);
    match derive_guest_unlock(&text, root_uuid.as_deref()) {
        UnlockDerivation::On(g) => {
            eprintln!("    [unlock] guest auto-unlock ON: LUKS {} as {}", g.uuid, g.name);
            Some(g)
        }
        UnlockDerivation::Off(why) => { eprintln!("    [unlock] {why}"); None }
    }
}

impl From<&ThinDom0Plan> for UserDesktopHostFacts {
    fn from(plan: &ThinDom0Plan) -> Self {
        UserDesktopHostFacts {
            user_root_device: plan.user_root_device.clone(),
            user_root_partition: plan.user_root_partition.clone(),
            boot_partition: plan.boot_partition.clone(),
            guest_unlock: plan.guest_unlock.clone(),
        }
    }
}

/// Inputs needed beyond the plan itself — chiefly which GPU (if any)
/// to lease to the user-desktop guest. On a laptop with an iGPU + dGPU,
/// the iGPU is the sacred framebuffer and the right default for the
/// daily desktop. Pass `None` to fall back to PV framebuffer (no 3D,
/// laggy — for bring-up only).
#[derive(Debug, Clone)]
pub struct UserDesktopInputs {
    /// PCI BDF of the GPU to pass through, e.g. "0000:00:02.0" for
    /// the Intel iGPU. None = generate a PV framebuffer entry instead.
    pub gpu_bdf: Option<String>,
    /// Whether this manifest should prefer native framebuffer ownership
    /// (daily-driver path) or force a visible paravirtual debug surface
    /// (passphrase / LUKS bring-up path).
    pub display_mode: UserDesktopDisplayMode,
    /// TPM exposure policy for the guest.
    pub tpm_mode: TpmMode,
    /// Whether cockpit should autostart this manifest after boot.
    pub autostart_enabled: bool,
    /// Whether this guest should ALSO take dom0's panel as soon as it's up
    /// ("this machine boots to ITS desktop"), not just autostart headless.
    /// Mirrors `rotten_apple_manifest::Autostart::present_on_panel` — see
    /// that field's doc for the full rationale. Only rendered when
    /// `autostart_enabled` is also true: a guest that doesn't even
    /// autostart has nothing to present.
    pub present_on_panel: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserDesktopDisplayMode {
    PassthroughIfAvailable,
    ParavirtOnly,
}

/// Produce the manifest TOML string. Pure: takes the host facts + inputs
/// and renders text. No I/O.
pub fn render_user_desktop_manifest(facts: &UserDesktopHostFacts, inputs: &UserDesktopInputs) -> String {
    // Sizing is hard-capped, not host-derived. See module-level
    // constants for the reasoning. The user-desktop is the *primary*
    // workload but not the *only* one — leaving headroom on a
    // 64 GB / 20-thread host means SteamOS, LLM containers, etc. can
    // co-exist without the daily driver hogging everything.
    let mem_active   = THINDOM0_USER_DESKTOP_MEM_MB;
    let mem_idle     = mem_active / 2;
    let mem_min      = mem_active / 4;
    let vcpus_active = THINDOM0_USER_DESKTOP_VCPUS;

    let storage = render_storage_section(facts);
    let display_gpu = match inputs.display_mode {
        UserDesktopDisplayMode::PassthroughIfAvailable => inputs.gpu_bdf.as_deref(),
        UserDesktopDisplayMode::ParavirtOnly => None,
    };
    let (gpu, audio) = render_gpu_and_audio(display_gpu);
    let description = match inputs.display_mode {
        UserDesktopDisplayMode::PassthroughIfAvailable =>
            "User's existing Ubuntu install, lifted onto ThinDom0 as the primary domU.",
        UserDesktopDisplayMode::ParavirtOnly =>
            "Visible-debug view of the user's Ubuntu install for ThinDom0 passphrase bring-up.",
    };
    let tpm = render_tpm_section(&inputs.tpm_mode);
    let autostart = render_autostart_section(inputs.autostart_enabled, inputs.present_on_panel);

    let root_device = facts.user_root_device.display();
    let unlock_tokens = facts.guest_unlock.as_ref()
        .map(|g| format!(" {}", g.cmdline_tokens()))
        .unwrap_or_default();
    let guest_kernel = GUEST_KERNEL_STAGED_PATH;
    let guest_initrd = GUEST_INITRD_STAGED_PATH;

    format!(
r#"# GENERATED by rotten-apple — do not hand-edit; regenerated on every
# build. To change it, change the inputs (see thin_dom0_manifest.rs).
#
# This is the user-desktop guest manifest — the user's existing Ubuntu
# install, presented as a domU on top of ThinDom0.
#
# PARTITION passthrough, not whole-disk. The guest gets exactly the
# partitions it needs and nothing more; dom0 keeps the ESP. Whole-disk
# passthrough handed the guest the ESP too — and the ESP is the
# firmware's COMMONS (\EFI\ubuntu\, \EFI\Dell\, \EFI\xen\ live there side
# by side, as the UEFI spec intends), not the guest's property. Giving it
# away left dom0 with nowhere on the machine to persist anything, and let
# a routine `grub-install` inside the guest overwrite the bootloader that
# starts rotten-apple. Ruling f37f1318, 2026-07-12.
#
# The guest never needed the disk: it direct-boots a kernel dom0 staged
# for it, finds LUKS on its root partition, unlocks, activates LVM, and
# mounts everything else by UUID — exactly as on bare metal.
#
# dom0 must NOT mount any filesystem it has handed to the guest. It
# stages the guest's kernel off /boot and releases it BEFORE the guest
# starts. The invariant is per-FILESYSTEM, not per-disk: dom0 and the
# guest may share a disk, never a filesystem.

[profile]
name = "user-desktop"
schema_version = "1"
description = "{description}"
type = "desktop"

[meta]
license = "personal"
attestation_required = false

# Sizing pulled from rotten_apple_detect::plan() — same numbers
# `rotten-apple plan-lift` prints. dom0 reserve already excluded.
[resources]
memory_active   = "{mem_active}M"
memory_idle     = "{mem_idle}M"
memory_minimum  = "{mem_min}M"
vcpus_active    = {vcpus_active}
vcpus_idle      = {vcpus_active}
vcpus_minimum   = 1
prefer_p_cores  = true
idle_on_e_cores = false

{storage}
# Direct kernel boot. pygrub would need python, which the slim dom0
# rootfs does not ship — instead /init copies the host's own
# vmlinuz/initrd.img symlink targets off the /boot partition into /run
# before releasing the disk to this guest. The cmdline mirrors the
# host's GRUB entry: same root mapper path, console on the Xen PV
# console (hvc0) where cockpit's [t] attach can reach the LUKS prompt.
# rd.luks.options=timeout=0: the passphrase prompt must WAIT FOREVER —
# systemd's default gives up after ~90s and drops to emergency, which is
# less time than a human needs to find the console the first time
# (metal boot #6: the operator was still fighting the attach when the
# prompt expired).
[boot]
mode    = "direct"
kernel  = "{guest_kernel}"
initrd  = "{guest_initrd}"
cmdline = "root={root_device} ro console=hvc0 plymouth.enable=0 rd.luks.options=timeout=0{unlock_tokens}"

[network]
mode = "bridge"

[[network.interfaces]]
name   = "primary"
mac    = "auto"
egress = "any"

{gpu}
[input]
keyboard = "follow_focus"
mouse    = "follow_focus"

{audio}
[usb]
mode          = "policy"
default_route = "follow_focus"

{tpm}

{autostart}

[orchestration]
priority = "primary"
"#)
}

/// Render `[storage]` — the guest's disks.
///
/// * **root** = the LUKS container partition (…-part3). The guest's initrd
///   finds LUKS on it, unlocks, activates LVM, mounts `root=`. This, not
///   the whole disk, is all it ever needed.
/// * **/boot** = the separate boot partition (…-part2) when one exists.
///   The guest's fstab mounts it by UUID, and kernel upgrades inside the
///   guest land somewhere real — which dom0 then stages from on the next
///   boot, so guest kernel updates keep working.
/// * **ESP** = a *synthetic* image (`\rotten-apple\guest-esp.img` on the
///   real ESP, loop-bound by /init), carrying the real ESP's volume UUID.
///   Not cosmetic: the guest's fstab mounts /boot/efi with `defaults 0 1`
///   and NO `nofail`, so an absent ESP fails local-fs.target and drops it
///   into an emergency shell. It also isolates: a `grub-install` inside
///   the guest writes to this fake and can never reach `\EFI\xen\`.
///
/// dom0 keeps the real ESP — its only persistent home on a machine whose
/// disks are otherwise entirely spoken for.
fn render_storage_section(facts: &UserDesktopHostFacts) -> String {
    let mut s = String::from(
"# Partition passthrough. dom0 keeps the real ESP (its only persistent
# home — see thin_dom0_esp_state); the guest gets its own partitions plus
# a synthetic ESP carrying the same volume UUID its fstab looks for.
[storage]
");
    s.push_str(&format!(
"root = {{ kind = \"block\", source = \"{}\", mode = \"rw-exclusive\" }}\n",
        facts.user_root_partition.display()));

    if let Some(boot) = &facts.boot_partition {
        s.push_str(&format!(
"\n# The guest's /boot — mounted by UUID from its fstab. Kernel upgrades
# inside the guest land here, and dom0 stages the newest one from it at
# the next boot, so `apt upgrade` keeps working one ring down.
[[storage.extra_disks]]
kind   = \"block\"
source = \"{}\"
mode   = \"rw-exclusive\"
\n", boot.display()));
    }

    s.push_str(&format!(
"# The guest's SYNTHETIC ESP. /init loop-binds
# <esp>/{}/{} to {} before the guest starts.
# Required, not cosmetic: fstab mounts /boot/efi with `defaults 0 1` and no
# `nofail`, so an absent ESP fails local-fs.target → emergency shell.
[[storage.extra_disks]]
kind   = \"block\"
source = \"{}\"
mode   = \"rw-exclusive\"
",
        crate::thin_dom0_esp_state::ESP_RA_DIR,
        crate::thin_dom0_esp_state::GUEST_ESP_IMG_NAME,
        crate::thin_dom0_esp_state::GUEST_ESP_LOOP_DEV,
        crate::thin_dom0_esp_state::GUEST_ESP_LOOP_DEV));

    if facts.guest_unlock.is_some() {
        // In the CREATE plan, not hotplug: hotplug races the guest's
        // initramfs, which reads this disk once, early. backend-xen pins
        // this loop device to vdev xvdz.
        s.push_str(&format!(
"\n# TPM auto-unlock key disk (RAKEY): 8M vfat, read-only to the guest.
# `guest-unlock prepare` binds {dev} at boot (empty when no key); the
# cockpit runs `guest-unlock release` after create to zero it.
[[storage.extra_disks]]
kind   = \"block\"
source = \"{dev}\"
mode   = \"ro\"
", dev = crate::thin_dom0_esp_state::RAKEY_LOOP_DEV));
    }
    s
}

/// Audio always rides with the GPU mode — passthrough HDA when the
/// GPU is being passed (HDA typically shares the iGPU's IOMMU group),
/// PV audio when the GPU is PV. Returning both together prevents the
/// two sections from drifting (e.g. PV gpu + passthrough audio, which
/// the manifest validator wouldn't catch but the guest would fail at).
fn render_gpu_and_audio(bdf: Option<&str>) -> (String, String) {
    match bdf {
        Some(bdf) => (
            format!(
"# iGPU passthrough — drives the laptop framebuffer directly. dom0 stays
# headless (cockpit on tty1 via the host's serial-over-VGA console).
[gpu]
mode   = \"passthrough\"
device = \"{bdf}\"
"
            ),
            String::from(
"# Audio rides with the GPU on Intel iGPU passthrough (HDA controller
# typically shares the IOMMU group with 0000:00:02.0).
[audio]
mode = \"passthrough\"
"
            ),
        ),
        None => (
            String::from(
"# No GPU lease yet — Looking Glass + dGPU passthrough is Phase 5.
# NOT \"paravirt\": a PV VNC framebuffer needs a qemu backend in dom0
# and the slim busybox rootfs ships none — libxl would fail the whole
# domain create. Console-first bring-up: the guest's LUKS prompt and
# login live on the Xen PV console (cockpit [t] attaches to it).
[gpu]
mode = \"none\"
"
            ),
            String::from(
"# Audio follows the GPU mode — nothing to wire while the guest is
# console-only. Passthrough HDA only works when the GPU it shares an
# IOMMU group with is also passed through.
[audio]
mode = \"none\"
"
            ),
        ),
    }
}

fn render_tpm_section(mode: &TpmMode) -> String {
    match mode {
        TpmMode::None => String::from(
r#"# Ubuntu doesn't require a TPM at boot; LUKS unlocks via passphrase
# inside the guest. PVH-friendly.
[tpm]
mode = "none"
"#),
        TpmMode::Swtpm => String::from(
r#"# Software TPM exposure for guests that want a TPM-visible boot path.
# Existing host-side LUKS TPM enrollment does NOT automatically carry
# over to a guest; re-enroll inside the guest if you want auto-unlock.
[tpm]
mode = "swtpm"
"#),
        TpmMode::HardwarePassthrough => String::from(
r#"# Hardware TPM passthrough is a high-trust / special-purpose path.
[tpm]
mode = "hardware-passthrough"
"#),
    }
}

fn render_autostart_section(enabled: bool, present_on_panel: bool) -> String {
    if !enabled {
        // A guest that doesn't autostart has nothing to present — omit the
        // field entirely rather than render a `present_on_panel = true`
        // that can never take effect.
        return String::from(
r#"[autostart]
enabled = false
"#);
    }
    let mut s = String::from(
r#"[autostart]
enabled            = true
delay_after_boot   = "5s"
"#);
    if present_on_panel {
        s.push_str("present_on_panel   = true\n");
    }
    s
}

/// Convenience: write the manifest to disk. Used by install-thindom0
/// (not by plan-thindom0 which only renders to stdout).
#[allow(dead_code)]
pub fn install_user_desktop_manifest(plan: &ThinDom0Plan, inputs: &UserDesktopInputs)
    -> std::io::Result<std::path::PathBuf>
{
    let dst = Path::new(USER_DESKTOP_MANIFEST_PATH);
    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let body = render_user_desktop_manifest(&UserDesktopHostFacts::from(plan), inputs);
    std::fs::write(dst, body)?;
    Ok(dst.to_path_buf())
}

// ---------------------------------------------------------------------------
// Tests

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn sample_plan() -> ThinDom0Plan {
        ThinDom0Plan {
            guest_pci_bdfs: Vec::new(),
            force_unsigned: false,
            kernel_path: PathBuf::from("/boot/rotten-apple/vmlinuz"),
            initrd_path: PathBuf::from("/boot/rotten-apple/thin-dom0.cpio.gz"),
            kernel_source: PathBuf::from("/boot/vmlinuz-6.17.0-23-generic"),
            dom0_mem_mb: crate::thin_dom0::THINDOM0_DOM0_MEM_MB,
            dom0_mem_max_mb: crate::thin_dom0::THINDOM0_DOM0_MEM_MAX_MB,
            dom0_vcpus: 1,
            dom0_pinned_cpu: Some(12),
            user_root_device: PathBuf::from("/dev/mapper/ubuntu--vg-ubuntu--lv"),
            user_root_uuid: "9881a7d1-66a6-463d-9433-a7117badbc35".to_string(),
            user_root_fstype: "ext4".to_string(),
            user_root_disk: PathBuf::from("/dev/nvme1n1"),
            user_root_partition: PathBuf::from(
                "/dev/disk/by-id/nvme-FakeBrand_SSD_FAKESERIAL0042-part3"),
            boot_partition: Some(PathBuf::from(
                "/dev/disk/by-id/nvme-FakeBrand_SSD_FAKESERIAL0042-part2")),
            guest_unlock: None,
            persistent_state_dir: PathBuf::from("/var/lib/rotten-apple"),
            grub_entry_name: "rotten-apple ThinDom0".to_string(),
            has_separate_boot: true,
            boot_fs_uuid: "2048f8be-403d-4cb7-b79a-c821a0daa609".to_string(),
            xen_image_basename: PathBuf::from("xen-4.20-amd64.gz"),
            framebuffer_gpu_bdf: Some("0000:00:02.0".to_string()),
            esp_device: Some(PathBuf::from("/dev/nvme0n1p1")),
            esp_fs_uuid: Some("B6D5-2FF2".to_string()),
            dry_run: true,
        }
    }

    #[test]
    fn manifest_parses_via_profile_load() {
        // Pin the cross-crate contract: the rendered TOML must validate
        // through the manifest crate's Profile::from_str. If we add a
        // required field to Profile and forget to render it here, this
        // test fails immediately rather than the install hitting it.
        let plan = sample_plan();
        let facts = UserDesktopHostFacts::from(&plan);
        let m = render_user_desktop_manifest(&facts, &UserDesktopInputs {
            gpu_bdf: Some("0000:00:02.0".into()),
            display_mode: UserDesktopDisplayMode::PassthroughIfAvailable,
            tpm_mode: TpmMode::None,
            autostart_enabled: true,
            present_on_panel: true,
        });
        let parsed = rotten_apple_manifest::Profile::from_str(&m)
            .expect("rendered manifest must parse via Profile::from_str");
        assert_eq!(parsed.name(), "user-desktop");
        assert_eq!(*parsed.kind(), rotten_apple_manifest::ProfileKind::Desktop);
    }

    #[test]
    fn manifest_passes_partitions_never_the_whole_disk() {
        // The load-bearing test for ruling f37f1318. Whole-disk passthrough
        // handed the guest the ESP — the firmware's COMMONS, where
        // \EFI\ubuntu\ and \EFI\xen\ coexist — which left dom0 with nowhere
        // on the machine to persist anything, and let a `grub-install`
        // inside the guest overwrite the bootloader that starts RA.
        //
        // If a future change re-introduces `source = "<whole disk>"` here,
        // dom0 silently loses its home and the guest silently gains the
        // power to unboot us. Fail loudly instead.
        let plan = sample_plan();
        let facts = UserDesktopHostFacts::from(&plan);
        let m = render_user_desktop_manifest(&facts, &UserDesktopInputs {
            gpu_bdf: None,
            display_mode: UserDesktopDisplayMode::ParavirtOnly,
            tpm_mode: TpmMode::None,
            autostart_enabled: true,
            present_on_panel: true,
        });
        let parsed = rotten_apple_manifest::Profile::from_str(&m).unwrap();

        let root_src = parsed.storage.root.source.as_deref().expect("root source");
        assert_eq!(root_src, plan.user_root_partition.to_string_lossy(),
                   "root must be the LUKS container PARTITION: {m}");
        assert!(root_src.ends_with("-part3"),
                "root must be a partition, not a disk: {root_src}");

        let whole_disk = plan.user_root_disk.to_string_lossy().to_string();
        assert!(!m.contains(&format!("source = \"{whole_disk}\"")),
                "manifest must NEVER hand the guest the whole disk — that \
                 gives away dom0's ESP (ruling f37f1318): {m}");
        assert!(!m.contains("source = \"/dev/mapper/"),
                "manifest must not pass the LV directly — the guest's initrd \
                 unlocks LUKS and activates LVM itself: {m}");
    }

    #[test]
    fn manifest_gives_the_guest_boot_and_a_synthetic_esp() {
        // The guest's fstab mounts /boot AND /boot/efi by UUID with
        // `defaults 0 1` — no `nofail`. A missing device there is not a
        // warning: local-fs.target fails and the guest lands in an
        // emergency shell. So both must be attached, and the ESP must be
        // the SYNTHETIC one (dom0 keeps the real one).
        let plan = sample_plan();
        let facts = UserDesktopHostFacts::from(&plan);
        let m = render_user_desktop_manifest(&facts, &UserDesktopInputs {
            gpu_bdf: None,
            display_mode: UserDesktopDisplayMode::ParavirtOnly,
            tpm_mode: TpmMode::None,
            autostart_enabled: true,
            present_on_panel: true,
        });
        let parsed = rotten_apple_manifest::Profile::from_str(&m).unwrap();
        let extras: Vec<String> = parsed.storage.extra_disks.iter()
            .filter_map(|d| d.source.clone())
            .collect();

        let boot = plan.boot_partition.as_ref().unwrap().to_string_lossy().to_string();
        assert!(extras.contains(&boot),
                "guest needs its /boot partition or fstab fails: {extras:?}");
        assert_eq!(extras.last().map(String::as_str),
                   Some(crate::thin_dom0_esp_state::GUEST_ESP_LOOP_DEV),
                   "the synthetic ESP loop device must be present and LAST (the \
                    outbox that used to follow it is retired, ruling 4f6f4ab1): \
                    {extras:?}");
    }

    #[test]
    fn manifest_omits_boot_disk_when_boot_is_on_root() {
        // /boot-on-root hosts have no separate boot partition to hand over.
        // Attaching a phantom device would fail the whole domain create.
        let mut plan = sample_plan();
        plan.boot_partition = None;
        let facts = UserDesktopHostFacts::from(&plan);
        let m = render_user_desktop_manifest(&facts, &UserDesktopInputs {
            gpu_bdf: None,
            display_mode: UserDesktopDisplayMode::ParavirtOnly,
            tpm_mode: TpmMode::None,
            autostart_enabled: true,
            present_on_panel: true,
        });
        let parsed = rotten_apple_manifest::Profile::from_str(&m).unwrap();
        let extras: Vec<String> = parsed.storage.extra_disks.iter()
            .filter_map(|d| d.source.clone())
            .collect();
        assert_eq!(extras,
                   vec![crate::thin_dom0_esp_state::GUEST_ESP_LOOP_DEV.to_string()],
                   "only the synthetic ESP when /boot is on root: {extras:?}");
    }

    #[test]
    fn manifest_with_gpu_bdf_emits_passthrough() {
        let plan = sample_plan();
        let facts = UserDesktopHostFacts::from(&plan);
        let m = render_user_desktop_manifest(&facts, &UserDesktopInputs {
            gpu_bdf: Some("0000:00:02.0".into()),
            display_mode: UserDesktopDisplayMode::PassthroughIfAvailable,
            tpm_mode: TpmMode::None,
            autostart_enabled: true,
            present_on_panel: true,
        });
        assert!(m.contains("mode   = \"passthrough\""),
                "gpu mode must be passthrough when BDF supplied: {m}");
        assert!(m.contains("device = \"0000:00:02.0\""),
                "gpu device must be the BDF supplied: {m}");
    }

    #[test]
    fn manifest_without_gpu_bdf_emits_no_gpu_lease() {
        // NOT "paravirt": a PV VNC framebuffer needs a qemu backend in
        // dom0 and the slim rootfs ships none — libxl would fail the
        // whole domain create (the 2026-07-11 rc=-6 family). Console-only.
        let plan = sample_plan();
        let facts = UserDesktopHostFacts::from(&plan);
        let m = render_user_desktop_manifest(&facts, &UserDesktopInputs {
            gpu_bdf: None,
            display_mode: UserDesktopDisplayMode::ParavirtOnly,
            tpm_mode: TpmMode::None,
            autostart_enabled: true,
            present_on_panel: true,
        });
        assert!(m.contains("mode = \"none\""),
                "gpu mode must be none (console-only) when no BDF: {m}");
        assert!(!m.contains("mode = \"paravirt\""),
                "paravirt display needs qemu that dom0 doesn't ship: {m}");
        assert!(!m.contains("mode   = \"passthrough\""),
                "passthrough section must be absent when no BDF: {m}");
    }

    #[test]
    fn audio_follows_gpu_mode() {
        // Pin the contract that audio and gpu mode never drift apart.
        // Earlier rev had audio hardcoded to passthrough, which produced
        // an incoherent manifest when gpu was paravirt — guest would
        // try to claim the HDA controller dom0 still owned.
        let plan = sample_plan();
        let facts = UserDesktopHostFacts::from(&plan);

        let pv = render_user_desktop_manifest(&facts, &UserDesktopInputs {
            gpu_bdf: None,
            display_mode: UserDesktopDisplayMode::ParavirtOnly,
            tpm_mode: TpmMode::None,
            autostart_enabled: true,
            present_on_panel: true,
        });
        let pv_audio = pv.split("[audio]").nth(1).expect("audio section");
        assert!(pv_audio.contains("mode = \"none\""),
                "audio must be none while the guest is console-only: {pv}");

        let pt = render_user_desktop_manifest(&facts, &UserDesktopInputs {
            gpu_bdf: Some("0000:00:02.0".into()),
            display_mode: UserDesktopDisplayMode::PassthroughIfAvailable,
            tpm_mode: TpmMode::None,
            autostart_enabled: true,
            present_on_panel: true,
        });
        let pt_audio = pt.split("[audio]").nth(1).expect("audio section");
        assert!(pt_audio.contains("mode = \"passthrough\""),
                "audio must be passthrough when GPU is passthrough: {pt}");
    }

    #[test]
    fn manifest_warns_dom0_must_not_mount_what_it_handed_over() {
        // The invariant is per-FILESYSTEM, not per-disk — and that precise
        // distinction is what gives dom0 a home at all. dom0 and the guest
        // DO share the physical disk (guest: /boot + LUKS root; dom0: the
        // ESP); sharing a disk is ordinary Xen, sharing a filesystem is
        // corruption. A future contributor adding a "convenience" mount of
        // a guest's filesystem must read this in the manifest itself.
        let plan = sample_plan();
        let facts = UserDesktopHostFacts::from(&plan);
        let m = render_user_desktop_manifest(&facts, &UserDesktopInputs {
            gpu_bdf: None,
            display_mode: UserDesktopDisplayMode::ParavirtOnly,
            tpm_mode: TpmMode::None,
            autostart_enabled: true,
            present_on_panel: true,
        });
        assert!(m.contains("dom0 must NOT mount any filesystem it has handed to the guest"),
                "manifest must warn against concurrent mounts: {m}");
        assert!(m.contains("never a filesystem"),
                "manifest must state the per-filesystem invariant: {m}");
    }

    #[test]
    fn manifest_resources_match_hard_caps() {
        // The user-desktop guest is hard-capped, not host-dependent.
        // Pin the literals so a future change to the planner doesn't
        // silently re-grow the daily driver to "all of host RAM."
        let plan = sample_plan();
        let facts = UserDesktopHostFacts::from(&plan);
        let m = render_user_desktop_manifest(&facts, &UserDesktopInputs {
            gpu_bdf: None,
            display_mode: UserDesktopDisplayMode::ParavirtOnly,
            tpm_mode: TpmMode::None,
            autostart_enabled: true,
            present_on_panel: true,
        });
        let parsed = rotten_apple_manifest::Profile::from_str(&m).unwrap();

        let active_mb = parsed.resources.memory_active_bytes / (1024 * 1024);
        assert_eq!(active_mb, THINDOM0_USER_DESKTOP_MEM_MB,
                   "memory_active must equal the hard-cap constant");
        assert_eq!(parsed.resources.vcpus_active, THINDOM0_USER_DESKTOP_VCPUS,
                   "vcpus_active must equal the hard-cap constant");
        // Memory floor: idle = half active, minimum = quarter active.
        let idle_mb = parsed.resources.memory_idle_bytes / (1024 * 1024);
        let min_mb  = parsed.resources.memory_minimum_bytes / (1024 * 1024);
        assert_eq!(idle_mb, THINDOM0_USER_DESKTOP_MEM_MB / 2);
        assert_eq!(min_mb,  THINDOM0_USER_DESKTOP_MEM_MB / 4);
    }

    #[test]
    fn visible_manifest_disables_autostart_and_withholds_gpu() {
        let plan = sample_plan();
        let facts = UserDesktopHostFacts::from(&plan);
        let m = render_user_desktop_manifest(&facts, &UserDesktopInputs {
            gpu_bdf: Some("0000:00:02.0".into()),
            display_mode: UserDesktopDisplayMode::ParavirtOnly,
            tpm_mode: TpmMode::None,
            autostart_enabled: false,
            present_on_panel: false,
        });
        assert!(m.contains("enabled = false"),
                "visible-debug manifest must not autostart: {m}");
        assert!(!m.contains("present_on_panel"),
                "a non-autostarting manifest must never emit present_on_panel: {m}");
        assert!(m.contains("mode = \"none\""),
                "visible-debug manifest must stay console-only: {m}");
        assert!(!m.contains("mode   = \"passthrough\""),
                "visible-debug manifest must not lease the framebuffer GPU: {m}");
    }

    #[test]
    fn manifest_direct_boots_staged_host_kernel() {
        // The whole magic trick: no pygrub in the python-less dom0, so
        // the manifest must direct-boot the kernel /init staged into
        // /run, with the host's own root mapper path on the cmdline and
        // the console on hvc0 (where cockpit [t] can reach the LUKS
        // prompt). Parse it back to prove the schema round-trips.
        let plan = sample_plan();
        let facts = UserDesktopHostFacts::from(&plan);
        let m = render_user_desktop_manifest(&facts, &UserDesktopInputs {
            gpu_bdf: None,
            display_mode: UserDesktopDisplayMode::ParavirtOnly,
            tpm_mode: TpmMode::None,
            autostart_enabled: true,
            present_on_panel: true,
        });
        let parsed = rotten_apple_manifest::Profile::from_str(&m).unwrap();
        assert_eq!(parsed.boot.mode, "direct");
        assert_eq!(parsed.boot.kernel.as_deref(), Some(GUEST_KERNEL_STAGED_PATH));
        assert_eq!(parsed.boot.initrd.as_deref(), Some(GUEST_INITRD_STAGED_PATH));
        let cmdline = parsed.boot.cmdline.expect("cmdline");
        let root_arg = format!("root={}", plan.user_root_device.display());
        assert!(cmdline.contains(&root_arg),
                "cmdline must name the host's root device: {cmdline}");
        assert!(cmdline.contains("console=hvc0"),
                "cmdline must route the console to hvc0: {cmdline}");
    }

    #[test]
    fn manifest_can_request_swtpm() {
        let plan = sample_plan();
        let facts = UserDesktopHostFacts::from(&plan);
        let m = render_user_desktop_manifest(&facts, &UserDesktopInputs {
            gpu_bdf: None,
            display_mode: UserDesktopDisplayMode::ParavirtOnly,
            tpm_mode: TpmMode::Swtpm,
            autostart_enabled: false,
            present_on_panel: false,
        });
        assert!(m.contains("mode = \"swtpm\""),
                "TPM-enabled manifest must render swtpm mode: {m}");
    }

    #[test]
    fn present_on_panel_renders_when_autostart_enabled() {
        let plan = sample_plan();
        let facts = UserDesktopHostFacts::from(&plan);
        let m = render_user_desktop_manifest(&facts, &UserDesktopInputs {
            gpu_bdf: None,
            display_mode: UserDesktopDisplayMode::ParavirtOnly,
            tpm_mode: TpmMode::None,
            autostart_enabled: true,
            present_on_panel: true,
        });
        assert!(m.contains("present_on_panel   = true"),
                "present_on_panel must render when both autostart and the \
                 flag are true: {m}");
    }

    #[test]
    fn present_on_panel_omitted_when_false_even_with_autostart() {
        // Independent of `enabled` per the schema's doc (a headless/fleet
        // guest can autostart without grabbing the panel) — the primary
        // desktop manifest just always wants both true together.
        let plan = sample_plan();
        let facts = UserDesktopHostFacts::from(&plan);
        let m = render_user_desktop_manifest(&facts, &UserDesktopInputs {
            gpu_bdf: None,
            display_mode: UserDesktopDisplayMode::ParavirtOnly,
            tpm_mode: TpmMode::None,
            autostart_enabled: true,
            present_on_panel: false,
        });
        assert!(m.contains("enabled            = true"),
                "autostart itself must still render: {m}");
        assert!(!m.contains("present_on_panel"),
                "present_on_panel must be omitted, not rendered false: {m}");
    }

    // ---- TPM guest auto-unlock ----------------------------------------

    const U1: &str = "1b2c3d4e-0000-4000-8000-aaaaaaaaaaaa";
    const U2: &str = "9f8e7d6c-0000-4000-8000-bbbbbbbbbbbb";

    fn on(u: &str, n: &str) -> UnlockDerivation {
        UnlockDerivation::On(GuestUnlock { uuid: u.into(), name: n.into() })
    }

    #[test]
    fn crypttab_single_entry_uuid_form() {
        let t = format!("# comment\n\ndm_crypt-0 UUID={U1} none luks,discard\n");
        assert_eq!(derive_guest_unlock(&t, None), on(U1, "dm_crypt-0"));
    }

    #[test]
    fn crypttab_single_entry_by_uuid_path_form() {
        let t = format!("dm_crypt-0 /dev/disk/by-uuid/{U1} none luks\n");
        assert_eq!(derive_guest_unlock(&t, None), on(U1, "dm_crypt-0"));
    }

    #[test]
    fn crypttab_none_is_off() {
        for t in ["", "# nothing here\n", "   \n"] {
            assert!(matches!(derive_guest_unlock(t, None), UnlockDerivation::Off(_)));
        }
        // swap-on-random is not a luks entry
        let t = "cryptswap /dev/sda5 /dev/urandom swap,cipher=aes-xts-plain64\n";
        assert!(matches!(derive_guest_unlock(t, None), UnlockDerivation::Off(_)));
    }

    #[test]
    fn crypttab_two_entries_is_ambiguous_without_a_root_hint() {
        let t = format!("a UUID={U1} none luks\nb UUID={U2} none luks\n");
        assert!(matches!(derive_guest_unlock(&t, None), UnlockDerivation::Off(_)));
        // a hint that matches neither stays OFF
        assert!(matches!(derive_guest_unlock(&t, Some("deadbeef")), UnlockDerivation::Off(_)));
    }

    #[test]
    fn crypttab_two_entries_root_hint_picks_one() {
        let t = format!("# c\na UUID={U1} none luks\nb /dev/disk/by-uuid/{U2} none luks\n");
        assert_eq!(derive_guest_unlock(&t, Some(U2)), on(U2, "b"));
        assert_eq!(derive_guest_unlock(&t, Some(&U1.to_uppercase())), on(U1, "a"));
    }

    #[test]
    fn crypttab_device_node_source_is_off_not_guessed() {
        let t = "dm_crypt-0 /dev/nvme0n1p3 none luks\n";
        assert!(matches!(derive_guest_unlock(t, None), UnlockDerivation::Off(_)));
    }

    fn unlock_facts(g: Option<GuestUnlock>) -> UserDesktopHostFacts {
        let mut f = UserDesktopHostFacts::from(&sample_plan());
        f.guest_unlock = g;
        f
    }

    fn render_with(g: Option<GuestUnlock>) -> String {
        render_user_desktop_manifest(&unlock_facts(g), &UserDesktopInputs {
            gpu_bdf: None,
            display_mode: UserDesktopDisplayMode::ParavirtOnly,
            tpm_mode: TpmMode::None,
            autostart_enabled: true,
            present_on_panel: false,
        })
    }

    #[test]
    fn cmdline_has_exactly_the_four_unlock_tokens_when_on() {
        let m = render_with(Some(GuestUnlock { uuid: U1.into(), name: "dm_crypt-0".into() }));
        let parsed = rotten_apple_manifest::Profile::from_str(&m).expect("parses");
        let cmdline = parsed.boot.cmdline.expect("cmdline");
        let toks: Vec<&str> = cmdline.split_whitespace()
            .filter(|t| t.starts_with("rd.luks.") && !t.starts_with("rd.luks.options=timeout"))
            .collect();
        assert_eq!(toks, vec![
            "rd.luks.crypttab=no".to_string(),
            format!("rd.luks.name={U1}=dm_crypt-0"),
            format!("rd.luks.key={U1}=/luks.key:LABEL=RAKEY"),
            format!("rd.luks.options={U1}=keyfile-timeout=10s,timeout=0"),
        ]);
        assert!(cmdline.contains("rd.luks.options=timeout=0"), "passphrase fallback kept");
        assert_eq!(GuestUnlock::from_cmdline(&cmdline),
                   Some(GuestUnlock { uuid: U1.into(), name: "dm_crypt-0".into() }));
    }

    #[test]
    fn cmdline_has_no_unlock_tokens_when_off() {
        let m = render_with(None);
        let parsed = rotten_apple_manifest::Profile::from_str(&m).expect("parses");
        let cmdline = parsed.boot.cmdline.expect("cmdline");
        assert!(!cmdline.contains("rd.luks.crypttab"), "{cmdline}");
        assert!(!cmdline.contains("RAKEY"), "{cmdline}");
        assert_eq!(cmdline.matches("rd.luks.").count(), 1, "only timeout=0 remains: {cmdline}");
        assert_eq!(GuestUnlock::from_cmdline(&cmdline), None);
    }

    #[test]
    fn rakey_disk_is_in_the_create_plan_read_only_only_when_on() {
        let dev = crate::thin_dom0_esp_state::RAKEY_LOOP_DEV;
        let off = rotten_apple_manifest::Profile::from_str(&render_with(None)).unwrap();
        assert!(!off.storage.extra_disks.iter().any(|d| d.source.as_deref() == Some(dev)));
        let m = render_with(Some(GuestUnlock { uuid: U1.into(), name: "n".into() }));
        let on = rotten_apple_manifest::Profile::from_str(&m).unwrap();
        let d = on.storage.extra_disks.iter()
            .find(|d| d.source.as_deref() == Some(dev)).expect("RAKEY disk in storage");
        assert_eq!(d.mode, "ro");
        assert_eq!(on.storage.extra_disks.len(), off.storage.extra_disks.len() + 1);
    }
}
