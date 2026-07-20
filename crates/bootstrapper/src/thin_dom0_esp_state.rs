//! dom0's home on the ESP — and the guest's synthetic ESP.
//!
//! ThinDom0 runs entirely from RAM: the initramfs *is* the root
//! filesystem, so dom0 forgets everything at every reboot. It therefore
//! needs one writable place on the machine that no guest owns — for the
//! init/cockpit logs today, and for the node's Ed25519 mesh key and each
//! guest's swtpm NVRAM tomorrow. Those last two are the only truly
//! irreplaceable bytes in the system (boot artifacts are build output;
//! logs are disposable), so where they live is an architectural question,
//! not a bookkeeping one.
//!
//! On this laptop — and on most — there is nowhere obvious to put them.
//! Both NVMe slots are populated, the Samsung has zero free bytes and its
//! volume group has zero free extents, and removable media is out (the
//! operator's ruling: anything not permanently attached is disposable and
//! dangerous, fit for debug and installer duty only).
//!
//! The answer was already on the disk. **The ESP is the firmware's
//! commons, not a guest's filesystem** — `\EFI\ubuntu\`, `\EFI\Dell\`,
//! `\EFI\BOOT\` and `\EFI\xen\` already sit there side by side, exactly as
//! the UEFI spec intends. The bug was never *where RA lives*; it was that
//! whole-disk passthrough handed that commons to a guest along with
//! everything else. Take the disk back, hand the guest its partitions, and
//! dom0 has a permanent home that costs no hardware, no repartitioning and
//! no surgery on the user's install. (Ruling f37f1318, 2026-07-12.)
//!
//! Two images get staged into `\rotten-apple\` on the ESP:
//!
//! * **`state.img`** — dom0's persistent state, a *preallocated*
//!   file-backed **ext4** image loop-mounted at `/var/lib/rotten-apple`.
//!   ext4-in-a-file rather than files-on-vfat for two reasons: vfat has no
//!   permissions (swtpm NVRAM must not be world-readable) and no journal.
//!   Preallocated matters — because the file's *size* never changes, the
//!   FAT is never rewritten after creation, so vfat's missing journal never
//!   bites; all the churn happens inside the image, on ext4's journal.
//!
//! * **`guest-esp.img`** — a *synthetic* ESP for the user-desktop guest,
//!   carrying the real ESP's volume UUID and a copy of `\EFI\ubuntu\`.
//!   Required, not cosmetic: the guest's `/etc/fstab` mounts `/boot/efi`
//!   by UUID with `defaults 0 1` — no `nofail` — so an absent ESP fails
//!   `local-fs.target` and drops the guest into an emergency shell. It also
//!   buys the isolation we wanted: a `grub-install` from a routine package
//!   upgrade *inside* the guest writes to this fake, and can never clobber
//!   the `\EFI\xen\` bootloader that starts RA.
//!
//! Both are **create-if-missing**. `state.img` will hold the node's
//! identity — re-creating it on every lift would throw the node's name away
//! — and `guest-esp.img` accumulates the guest's own kernel/bootloader
//! updates.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Directory on the ESP that holds dom0's images. Sibling of `\EFI\`, not
/// inside it: these are not EFI executables and the firmware must never
/// try to boot them.
pub const ESP_RA_DIR: &str = "rotten-apple";
pub const STATE_IMG_NAME: &str = "state.img";
pub const GUEST_ESP_IMG_NAME: &str = "guest-esp.img";
pub const OUTBOX_IMG_NAME: &str = "outbox.img";

/// dom0's persistent state image. 128 MiB: measured fill after 13 metal
/// boots was 3.5 MiB (logs + wpa conf; swtpm NVRAM is a few MiB per
/// guest, the node key is 32 bytes). The original 384 was sized when the
/// ESP had 911 MiB free; the initrd has since grown to ~161 MiB and the
/// promote's stage-then-rename needs that much FREE — the 2026-07-18 lift
/// ENOSPC'd mid-promote on a full ESP. The live image was rebuilt at this
/// size (contents byte-verified) on 2026-07-19; create-if-missing means
/// this constant only shapes fresh installs.
pub const STATE_IMG_MB: u64 = 128;
/// The guest's synthetic ESP. 128 MiB — FAT32 needs ~33 MiB minimum, and
/// the real ESP's `\EFI\ubuntu\` + `\EFI\BOOT\` are ~22 MiB together.
pub const GUEST_ESP_IMG_MB: u64 = 128;
/// The build-from-inside outbox (#20): the guest writes candidate boot
/// assets here; dom0 scans it read-only and stages committed candidates.
///
/// MUST hold one full dom0-core candidate, and THE INITRD GROWS: ~105 MB
/// when this was first sized at 192 MiB, 178 MB by 2026-07-20 (TPM
/// userspace + a widening module closure). At 192 MiB the ext4
/// filesystem offers only ~164 MiB usable, so the first real
/// dev-from-inside submit died with ENOSPC halfway through the copy and
/// left a partial candidate wedged in a 100%-full outbox.
///
/// 288 MiB gives ~275 MiB usable: today's 178 MB image plus real
/// headroom, while still leaving the ESP enough for promote's
/// temp+rename transient (an initrd-sized copy) — see the budget test.
pub const OUTBOX_IMG_MB: u64 = 288;

/// Marker file at the root of `state.img`. `/init` proves it mounted the
/// right filesystem by testing for this — the same contract the removable
/// debug volume uses, so one code path serves both.
pub const STATE_MARKER: &str = ".rotten-apple-state";
/// Marker at the root of `outbox.img` — same prove-the-mount contract, for
/// both the guest (before submitting) and dom0's scan.
pub const OUTBOX_MARKER: &str = ".rotten-apple-outbox";

/// Loop devices `/init` binds the two images to. Fixed numbers rather than
/// `losetup -f`: the guest manifest is rendered at *install* time and must
/// name a device that will exist at *boot* time, and ThinDom0 is a closed
/// world — dom0 creates every loop device on the system, so these can't
/// collide with anything. `loop0` for state (bound first, always), `loop7`
/// for the guest ESP (high, out of the way).
pub const STATE_LOOP_DEV: &str = "/dev/loop0";
pub const GUEST_ESP_LOOP_DEV: &str = "/dev/loop7";
/// `loop6` for the outbox — beside the guest ESP at the top of the range.
pub const OUTBOX_LOOP_DEV: &str = "/dev/loop6";

#[derive(Debug)]
pub struct EspStateError(pub String);

impl std::fmt::Display for EspStateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for EspStateError {}

type Result<T> = std::result::Result<T, EspStateError>;

#[derive(Debug, Clone)]
pub struct EspStateInputs {
    /// Mountpoint of the real ESP (normally /boot/efi).
    pub esp_mount: PathBuf,
    /// vfat volume UUID of the real ESP, e.g. "B6D5-2FF2". The synthetic
    /// guest ESP is created carrying THIS uuid, because that is what the
    /// guest's fstab looks for.
    pub esp_fs_uuid: String,
}

/// Path of dom0's state image on the ESP.
pub fn state_img_path(esp_mount: &Path) -> PathBuf {
    esp_mount.join(ESP_RA_DIR).join(STATE_IMG_NAME)
}

/// Path of the guest's synthetic ESP image on the ESP.
pub fn guest_esp_img_path(esp_mount: &Path) -> PathBuf {
    esp_mount.join(ESP_RA_DIR).join(GUEST_ESP_IMG_NAME)
}

/// Path of the build-from-inside outbox image on the ESP.
pub fn outbox_img_path(esp_mount: &Path) -> PathBuf {
    esp_mount.join(ESP_RA_DIR).join(OUTBOX_IMG_NAME)
}

/// vfat volume-id argument for `mkfs.vfat -i`: the fstab UUID with its
/// dash removed. blkid renders a vfat volume id `0xB6D52FF2` back as
/// "B6D5-2FF2", so this round-trips to the UUID the guest expects.
pub fn vfat_volume_id(fs_uuid: &str) -> String {
    fs_uuid.replace('-', "").to_ascii_uppercase()
}

/// Create both images on the ESP if they are not already there.
///
/// Create-if-missing, never clobber: `state.img` will hold the node's
/// identity and `guest-esp.img` accumulates the guest's own bootloader
/// updates. A lift must be re-runnable without amnesia.
pub fn stage_esp_state(inputs: &EspStateInputs, dry_run: bool) -> Result<()> {
    let dir = inputs.esp_mount.join(ESP_RA_DIR);
    let state = state_img_path(&inputs.esp_mount);
    let guest_esp = guest_esp_img_path(&inputs.esp_mount);
    let outbox = outbox_img_path(&inputs.esp_mount);

    if dry_run {
        println!("    [esp-state] mkdir {}", dir.display());
        if state.exists() {
            println!("    [esp-state] {} exists — KEPT (holds dom0 state)",
                     state.display());
        } else {
            println!("    [esp-state] create {} ({} MiB ext4, marker {})",
                     state.display(), STATE_IMG_MB, STATE_MARKER);
        }
        if guest_esp.exists() {
            println!("    [esp-state] {} exists — KEPT (guest's own ESP)",
                     guest_esp.display());
        } else {
            println!("    [esp-state] create {} ({} MiB vfat, uuid {})",
                     guest_esp.display(), GUEST_ESP_IMG_MB, inputs.esp_fs_uuid);
        }
        if outbox.exists() {
            println!("    [esp-state] {} exists — KEPT (guest submissions)",
                     outbox.display());
        } else {
            println!("    [esp-state] create {} ({} MiB ext4, marker {})",
                     outbox.display(), OUTBOX_IMG_MB, OUTBOX_MARKER);
        }
        return Ok(());
    }

    std::fs::create_dir_all(&dir).map_err(|e| EspStateError(format!(
        "create {}: {e}", dir.display())))?;

    if state.exists() {
        println!("    [esp-state] {} already present — kept", state.display());
    } else {
        create_state_img(&state)?;
        println!("    [esp-state] created {} ({} MiB ext4)",
                 state.display(), STATE_IMG_MB);
    }

    if guest_esp.exists() {
        println!("    [esp-state] {} already present — kept", guest_esp.display());
    } else {
        create_guest_esp_img(&guest_esp, inputs)?;
        println!("    [esp-state] created {} ({} MiB vfat, uuid {})",
                 guest_esp.display(), GUEST_ESP_IMG_MB, inputs.esp_fs_uuid);
    }

    // The outbox is KEPT if it already exists — but only when it is still
    // big enough. It holds no durable state (the guest owns its own
    // submissions and re-submits freely), and an UNDERSIZED outbox is a
    // silent trap: the submit copies until ENOSPC, then wedges a partial
    // candidate in a full filesystem. Since the initrd grows lift over
    // lift, an old too-small outbox must be replaced, not preserved.
    let outbox_too_small = outbox
        .metadata()
        .map(|m| m.len() < OUTBOX_IMG_MB * 1024 * 1024)
        .unwrap_or(false);
    if outbox.exists() && !outbox_too_small {
        println!("    [esp-state] {} already present — kept", outbox.display());
    } else {
        if outbox_too_small {
            println!("    [esp-state] {} is smaller than {} MiB — recreating \
                      (an undersized outbox ENOSPCs mid-submit)",
                     outbox.display(), OUTBOX_IMG_MB);
            std::fs::remove_file(&outbox).map_err(|e| EspStateError(
                format!("remove undersized outbox.img: {e}")))?;
        }
        create_outbox_img(&outbox)?;
        println!("    [esp-state] created {} ({} MiB ext4)",
                 outbox.display(), OUTBOX_IMG_MB);
    }
    Ok(())
}

/// Preallocate + mkfs.ext4 + seed the directory skeleton and the marker.
fn create_state_img(path: &Path) -> Result<()> {
    // Preallocate: the FAT entries for this file are written ONCE, here.
    // A sparse file would grow on demand and rewrite FAT metadata at
    // runtime on a filesystem with no journal — precisely the exposure we
    // are engineering around.
    run("fallocate", &["-l", &format!("{STATE_IMG_MB}M"),
                       &path.to_string_lossy()])
        .or_else(|_| run("dd", &["if=/dev/zero",
                                 &format!("of={}", path.display()),
                                 "bs=1M",
                                 &format!("count={STATE_IMG_MB}"),
                                 "status=none"]))?;
    run("mkfs.ext4", &["-q", "-F", "-L", "ra-state", &path.to_string_lossy()])?;

    let mnt = tempdir("ra-state")?;
    run("mount", &["-o", "loop", &path.to_string_lossy(),
                   &mnt.to_string_lossy()])?;
    let seed = || -> std::io::Result<()> {
        for d in ["log", "state", "vtpm"] {
            std::fs::create_dir_all(mnt.join(d))?;
        }
        std::fs::write(mnt.join(STATE_MARKER),
            "rotten-apple dom0 state volume\n\
             Created by the bootstrapper on the ESP (ruling f37f1318).\n\
             dom0 runs from RAM and owns no partition; this image is its\n\
             only persistent home. Holds init/cockpit logs, and later the\n\
             node's Ed25519 mesh identity and each guest's swtpm NVRAM.\n\
             Do not delete: losing it costs the node its name.\n")?;
        Ok(())
    };
    let seeded = seed();
    let umounted = run("umount", &[&mnt.to_string_lossy()]);
    let _ = std::fs::remove_dir(&mnt);
    seeded.map_err(|e| EspStateError(format!("seed state.img: {e}")))?;
    umounted?;
    Ok(())
}

/// Preallocate + mkfs.ext4 + seed `candidates/` and the marker. Same
/// preallocation rationale as `state.img`: the ESP's FAT entries for this
/// file are written once, at creation, never at runtime.
fn create_outbox_img(path: &Path) -> Result<()> {
    run("fallocate", &["-l", &format!("{OUTBOX_IMG_MB}M"),
                       &path.to_string_lossy()])
        .or_else(|_| run("dd", &["if=/dev/zero",
                                 &format!("of={}", path.display()),
                                 "bs=1M",
                                 &format!("count={OUTBOX_IMG_MB}"),
                                 "status=none"]))?;
    run("mkfs.ext4", &["-q", "-F", "-L", "ra-outbox", &path.to_string_lossy()])?;

    let mnt = tempdir("ra-outbox")?;
    run("mount", &["-o", "loop", &path.to_string_lossy(),
                   &mnt.to_string_lossy()])?;
    let seed = || -> std::io::Result<()> {
        std::fs::create_dir_all(mnt.join("candidates"))?;
        std::fs::write(mnt.join(OUTBOX_MARKER),
            "rotten-apple build-from-inside outbox (#20).\n\
             The guest writes candidate boot-asset sets under candidates/\n\
             (<label>/{assets, SHA256SUMS, KIND, COMMIT} — COMMIT last,\n\
             after fsync). dom0 scans read-only and stages committed\n\
             candidates; promotion to the live ESP requires the operator's\n\
             signature (rotten-apple-stage namespace). dom0 never writes\n\
             here; the guest cleans up its own submissions.\n")?;
        Ok(())
    };
    let seeded = seed();
    let umounted = run("umount", &[&mnt.to_string_lossy()]);
    let _ = std::fs::remove_dir(&mnt);
    seeded.map_err(|e| EspStateError(format!("seed outbox.img: {e}")))?;
    umounted?;
    Ok(())
}

/// Preallocate + mkfs.vfat with the REAL ESP's volume id + copy the
/// guest's own EFI vendor dirs into it.
fn create_guest_esp_img(path: &Path, inputs: &EspStateInputs) -> Result<()> {
    run("fallocate", &["-l", &format!("{GUEST_ESP_IMG_MB}M"),
                       &path.to_string_lossy()])
        .or_else(|_| run("dd", &["if=/dev/zero",
                                 &format!("of={}", path.display()),
                                 "bs=1M",
                                 &format!("count={GUEST_ESP_IMG_MB}"),
                                 "status=none"]))?;
    // -i takes the volume id as hex with no dash; blkid renders it back
    // as the dashed UUID the guest's fstab searches for.
    let vol_id = vfat_volume_id(&inputs.esp_fs_uuid);
    run("mkfs.vfat", &["-F", "32", "-i", &vol_id, "-n", "ESP",
                       &path.to_string_lossy()])?;

    let mnt = tempdir("ra-guest-esp")?;
    run("mount", &["-o", "loop", &path.to_string_lossy(),
                   &mnt.to_string_lossy()])?;
    // Copy the guest's OWN vendor dirs — everything except \EFI\xen\,
    // which is RA's and must stay exclusively on the real ESP. If the
    // guest ever runs grub-install it rewrites its copy here and RA's
    // bootloader is structurally out of reach.
    let copy = || -> std::io::Result<()> {
        let src_efi = inputs.esp_mount.join("EFI");
        let dst_efi = mnt.join("EFI");
        std::fs::create_dir_all(&dst_efi)?;
        for entry in std::fs::read_dir(&src_efi)? {
            let entry = entry?;
            let name = entry.file_name();
            if name.eq_ignore_ascii_case("xen") {
                continue;
            }
            if entry.file_type()?.is_dir() {
                copy_dir_all(&entry.path(), &dst_efi.join(&name))?;
            }
        }
        Ok(())
    };
    let copied = copy();
    let umounted = run("umount", &[&mnt.to_string_lossy()]);
    let _ = std::fs::remove_dir(&mnt);
    copied.map_err(|e| EspStateError(format!("populate guest-esp.img: {e}")))?;
    umounted?;
    Ok(())
}

fn copy_dir_all(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let to = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_all(&entry.path(), &to)?;
        } else if ty.is_file() {
            std::fs::copy(entry.path(), &to)?;
        }
    }
    Ok(())
}

fn tempdir(tag: &str) -> Result<PathBuf> {
    let p = std::env::temp_dir().join(format!("{tag}.{}", std::process::id()));
    std::fs::create_dir_all(&p).map_err(|e| EspStateError(format!(
        "create temp mountpoint {}: {e}", p.display())))?;
    Ok(p)
}

fn run(cmd: &str, args: &[&str]) -> Result<()> {
    let out = Command::new(cmd).args(args).output().map_err(|e| EspStateError(
        format!("spawn {cmd}: {e}")))?;
    if !out.status.success() {
        return Err(EspStateError(format!(
            "{cmd} {} failed ({}): {}",
            args.join(" "), out.status,
            String::from_utf8_lossy(&out.stderr).trim())));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vfat_volume_id_round_trips_the_fstab_uuid() {
        // The guest's fstab searches /dev/disk/by-uuid/B6D5-2FF2. blkid
        // derives that from the vfat volume id, which mkfs.vfat takes as
        // dash-less hex. Get this wrong and the guest's /boot/efi mount
        // never resolves — which, with `defaults 0 1` and no nofail, is an
        // emergency shell rather than a warning.
        assert_eq!(vfat_volume_id("B6D5-2FF2"), "B6D52FF2");
        assert_eq!(vfat_volume_id("b6d5-2ff2"), "B6D52FF2");
    }

    #[test]
    fn images_live_beside_efi_not_inside_it() {
        // \rotten-apple\ is a SIBLING of \EFI\. Inside \EFI\ the firmware
        // may try to enumerate them as boot entries; they are disk images,
        // not EFI executables.
        let esp = Path::new("/boot/efi");
        assert_eq!(state_img_path(esp),
                   Path::new("/boot/efi/rotten-apple/state.img"));
        assert_eq!(guest_esp_img_path(esp),
                   Path::new("/boot/efi/rotten-apple/guest-esp.img"));
        assert!(!state_img_path(esp).starts_with("/boot/efi/EFI"));
    }

    #[test]
    fn images_fit_the_esp_with_room_for_boot_artifacts() {
        // Spell the constraint out rather than pinning a magic total: the
        // initrd GROWS (161 MiB mid-July, 178 MiB by 2026-07-20), so a
        // bare number silently stops meaning what it meant. The ESP must
        // hold the images AND the boot artifacts AND still leave an
        // initrd-sized hole free for promote's stage-then-rename — the
        // 2026-07-18 lift ENOSPC'd mid-promote when the images ate it.
        const ESP_MB: u64 = 1075;           // measured partition size
        const INITRD_MB: u64 = 178;         // 2026-07-20; the growing term
        const KERNEL_PLUS_XEN_MB: u64 = 17;
        const VENDOR_EFI_MB: u64 = 27;      // \EFI\ubuntu, \EFI\Dell, …
        let budget = ESP_MB
            - INITRD_MB - KERNEL_PLUS_XEN_MB - VENDOR_EFI_MB
            - INITRD_MB;                    // the promote transient

        let total = STATE_IMG_MB + GUEST_ESP_IMG_MB + OUTBOX_IMG_MB;
        assert!(total <= budget,
                "state.img + guest-esp.img + outbox.img = {total} MiB but only \
                 {budget} MiB is free once the boot artifacts and the \
                 promote's initrd-sized transient are accounted for");
        // The outbox must fit a WHOLE dom0-core candidate after ext4
        // overhead (~5%), or a submit ENOSPCs halfway and wedges a partial
        // candidate in a 100%-full filesystem (metal 2026-07-20).
        assert!(OUTBOX_IMG_MB * 95 / 100 > INITRD_MB,
                "outbox {OUTBOX_IMG_MB} MiB cannot hold a {INITRD_MB} MiB \
                 candidate once ext4 overhead is taken");
        assert!(GUEST_ESP_IMG_MB >= 33,
                "FAT32 needs ~33 MiB minimum; mkfs.vfat -F 32 would refuse");
    }

    #[test]
    fn loop_devices_are_distinct_and_fixed() {
        // Fixed, not `losetup -f`: the guest manifest is rendered at
        // install time and must name a device that exists at boot time.
        assert_ne!(STATE_LOOP_DEV, GUEST_ESP_LOOP_DEV);
    }

    #[test]
    fn dry_run_creates_nothing() {
        let tmp = std::env::temp_dir().join(format!("ra-esp-dry.{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let inputs = EspStateInputs {
            esp_mount: tmp.clone(),
            esp_fs_uuid: "B6D5-2FF2".into(),
        };
        stage_esp_state(&inputs, true).expect("dry run must succeed");
        assert!(!tmp.join(ESP_RA_DIR).exists(),
                "dry run must not touch the ESP");
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
