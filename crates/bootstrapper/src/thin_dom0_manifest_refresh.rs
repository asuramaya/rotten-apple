//! Regenerate `user-desktop.toml` from persisted host facts + the CURRENT
//! generator — the doctrine fix for thread 94e6c9b8 ("config is derived
//! machine-state, not binary-owned").
//!
//! Lives in THIS crate, not `crates/cli/src/build_dom0.rs`, so it is
//! reachable via the `emit-user-desktop-manifest` subcommand on the
//! TARGET binary — the same shape as `write_binary_owned_artifacts` /
//! `emit-baked`. build-dom0 shells out to `--binary` for this, so config
//! always renders with the SAME binary as /init, never the running
//! build-dom0 process's own. Ra's ruling on thread 94e6c9b8 (2026-07-21):
//! calling the generator in-process from build_dom0.rs was itself a
//! version-skew hazard — the exact silent-stale-config class this whole
//! fix targeted, moved one layer over.
//!
//! Also fixes the JSON-null handling class of bug for free: this crate
//! (unlike the CLI crate's deliberately hand-rolled `read_lift_input`
//! scanner) already depends on `serde_json`, so reads/writes here go
//! through real parsing — a JSON `null` becomes `None` by construction,
//! never the literal string `"null"`.

use std::path::{Path, PathBuf};

use crate::thin_dom0_manifest::{
    render_user_desktop_manifest, UserDesktopDisplayMode, UserDesktopHostFacts,
    UserDesktopInputs, USER_DESKTOP_MANIFEST_FILENAME, USER_DESKTOP_VISIBLE_MANIFEST_FILENAME,
};

/// Regenerate both manifests in an unpacked dom0 rootfs tree rooted at
/// `root`. `log` receives progress/warning lines (mirrors
/// `write_binary_owned_artifacts`'s callback shape) — the caller decides
/// where they go (stdout for the CLI, a test's own capture, etc.).
pub fn refresh_user_desktop_manifest(root: &Path, log: &dyn Fn(&str)) -> Result<(), String> {
    let (facts, gpu_bdf, migrated) = match host_facts_from_lift_inputs(root) {
        Some(facts) => (facts, gpu_bdf_from_lift_inputs(root), false),
        None => match host_facts_from_existing_manifest(root) {
            Some((facts, gpu_bdf)) => (facts, gpu_bdf, true),
            None => {
                log(
                    "could not determine user-desktop host facts from \
                     lift-inputs.json OR the existing manifest — \
                     user-desktop.toml rides through UNCHANGED (present_on_panel \
                     and any other generator change will not take effect until \
                     the next bare-metal lift).",
                );
                return Ok(());
            }
        },
    };

    let primary = render_user_desktop_manifest(&facts, &UserDesktopInputs {
        gpu_bdf: gpu_bdf.clone(),
        display_mode: UserDesktopDisplayMode::ParavirtOnly,
        tpm_mode: rotten_apple_manifest::TpmMode::None,
        autostart_enabled: true,
        present_on_panel: true,
    });
    let visible = render_user_desktop_manifest(&facts, &UserDesktopInputs {
        gpu_bdf: gpu_bdf.clone(),
        display_mode: UserDesktopDisplayMode::ParavirtOnly,
        tpm_mode: rotten_apple_manifest::TpmMode::None,
        autostart_enabled: false,
        present_on_panel: false,
    });

    let etc_dir = root.join("etc/rotten-apple");
    std::fs::write(etc_dir.join(USER_DESKTOP_MANIFEST_FILENAME), &primary)
        .map_err(|e| format!("write user-desktop.toml: {e}"))?;
    std::fs::write(etc_dir.join(USER_DESKTOP_VISIBLE_MANIFEST_FILENAME), &visible)
        .map_err(|e| format!("write user-desktop-visible.toml: {e}"))?;

    if migrated {
        backfill_lift_inputs_v2(root, &facts, gpu_bdf.as_deref())?;
        log(
            "user-desktop.toml regenerated (migrated host facts from the \
             existing manifest into lift-inputs.json v2)",
        );
    } else {
        log("user-desktop.toml regenerated from lift-inputs.json");
    }
    Ok(())
}

fn lift_inputs_path(root: &Path) -> PathBuf {
    root.join("etc/rotten-apple/lift-inputs.json")
}

fn read_lift_inputs_json(root: &Path) -> Option<serde_json::Value> {
    let text = std::fs::read_to_string(lift_inputs_path(root)).ok()?;
    serde_json::from_str(&text).ok()
}

/// The 2 required + 2 optional facts from lift-inputs.json v2+. `None`
/// means "this image predates v2, or the file is missing/malformed" — not
/// "the host has no boot partition": that's still representable (required
/// keys present, `boot_partition` itself JSON `null`) and `Value::as_str`
/// turns a JSON null into `None` on its own, never the string `"null"`.
fn host_facts_from_lift_inputs(root: &Path) -> Option<UserDesktopHostFacts> {
    let value = read_lift_inputs_json(root)?;
    let user_root_device = value.get("user_root_device")?.as_str()?.to_string();
    let user_root_partition = value.get("user_root_partition")?.as_str()?.to_string();
    Some(UserDesktopHostFacts {
        user_root_device: PathBuf::from(user_root_device),
        user_root_partition: PathBuf::from(user_root_partition),
        boot_partition: value
            .get("boot_partition")
            .and_then(|v| v.as_str())
            .map(PathBuf::from),
        // lift-inputs.json carries no unlock keys; the deployed manifest's
        // own cmdline is the persisted truth (see guest_unlock_from_existing_manifest).
        guest_unlock: guest_unlock_from_existing_manifest(root),
    })
}

/// Recover the TPM auto-unlock identity from the image's currently-deployed
/// user-desktop.toml `[boot] cmdline` so a repack keeps the feature ON (and
/// OFF stays OFF). No cmdline tokens, or no manifest, means OFF.
fn guest_unlock_from_existing_manifest(root: &Path) -> Option<crate::thin_dom0_manifest::GuestUnlock> {
    let path = root.join("etc/rotten-apple").join(USER_DESKTOP_MANIFEST_FILENAME);
    let text = std::fs::read_to_string(path).ok()?;
    let profile = rotten_apple_manifest::Profile::from_str(&text).ok()?;
    crate::thin_dom0_manifest::GuestUnlock::from_cmdline(profile.boot.cmdline.as_deref()?)
}

/// `framebuffer_gpu_bdf` rides in lift-inputs.json alongside the 4 host
/// facts (same v2 addition) but isn't part of `UserDesktopHostFacts` — it's
/// a `UserDesktopInputs` field, not something the generator's storage/boot
/// sections read from the plan.
fn gpu_bdf_from_lift_inputs(root: &Path) -> Option<String> {
    read_lift_inputs_json(root)?
        .get("framebuffer_gpu_bdf")
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

/// MIGRATION: parse the 4 host facts + the GPU BDF back out of the image's
/// own currently-deployed user-desktop.toml, for an image lifted before v2
/// lift-inputs.json existed. That manifest was rendered from the true facts
/// at the original lift, so it's a faithful source — the guest itself
/// cannot re-derive them (see `ThinDom0Plan::for_this_host`'s docs: it
/// reads the running process's OWN `/proc/self/mountinfo`, which only
/// reflects the true host disk layout on bare metal).
fn host_facts_from_existing_manifest(
    root: &Path,
) -> Option<(UserDesktopHostFacts, Option<String>)> {
    let path = root.join("etc/rotten-apple").join(USER_DESKTOP_MANIFEST_FILENAME);
    let text = std::fs::read_to_string(path).ok()?;
    let profile = rotten_apple_manifest::Profile::from_str(&text).ok()?;

    let user_root_partition = PathBuf::from(profile.storage.root.source.clone()?);

    // `[boot] cmdline` carries "root=<device> ..." — the LV/mapper path,
    // distinct from `storage.root.source` (the partition holding the LUKS
    // container).
    let cmdline = profile.boot.cmdline.as_deref()?;
    let user_root_device = cmdline
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("root="))
        .map(PathBuf::from)?;

    // A CURRENT manifest's extra_disks holds [boot?, synthetic-ESP] (see
    // render_storage_section); a manifest from BEFORE the outbox's
    // retirement (ruling 4f6f4ab1) still carries a trailing outbox entry
    // too — [boot?, synthetic-ESP, outbox]. Either way, the boot partition
    // (when present) is the one entry whose source is neither fixed
    // loop-device constant. This is the ONE place OUTBOX_LOOP_DEV is still
    // read: deleting it would make a legacy manifest's outbox entry
    // indistinguishable from a real boot partition and misdetect it as one.
    let boot_partition = profile
        .storage
        .extra_disks
        .iter()
        .filter_map(|d| d.source.as_deref())
        .find(|s| {
            *s != crate::thin_dom0_esp_state::GUEST_ESP_LOOP_DEV
                && *s != crate::thin_dom0_esp_state::OUTBOX_LOOP_DEV
                && *s != crate::thin_dom0_esp_state::RAKEY_LOOP_DEV
        })
        .map(PathBuf::from);

    let framebuffer_gpu_bdf = (profile.gpu.mode == "passthrough")
        .then(|| profile.gpu.device.clone())
        .flatten();

    Some((
        UserDesktopHostFacts {
            user_root_device, user_root_partition, boot_partition,
            guest_unlock: crate::thin_dom0_manifest::GuestUnlock::from_cmdline(cmdline),
        },
        framebuffer_gpu_bdf,
    ))
}

/// Backfill the 4 host-fact keys + version bump into the tree's
/// lift-inputs.json. Real serde_json parse-mutate-reserialize — unlike the
/// CLI crate's hand-rolled scanner, no key/value can be mis-parsed and
/// every OTHER pre-existing key (including array-valued ones like
/// `wifi_module_holders`) survives untouched by construction, not by a
/// text-surgery invariant someone has to maintain by hand.
fn backfill_lift_inputs_v2(
    root: &Path,
    facts: &UserDesktopHostFacts,
    gpu_bdf: Option<&str>,
) -> Result<(), String> {
    let path = lift_inputs_path(root);
    let mut value = read_lift_inputs_json(root).unwrap_or_else(|| serde_json::json!({}));
    let obj = value
        .as_object_mut()
        .ok_or_else(|| "lift-inputs.json is not a JSON object".to_string())?;
    obj.insert("lift_inputs_version".into(), serde_json::json!(2));
    obj.insert(
        "user_root_device".into(),
        serde_json::json!(facts.user_root_device.to_string_lossy()),
    );
    obj.insert(
        "user_root_partition".into(),
        serde_json::json!(facts.user_root_partition.to_string_lossy()),
    );
    obj.insert(
        "boot_partition".into(),
        serde_json::json!(facts.boot_partition.as_ref().map(|p| p.to_string_lossy().to_string())),
    );
    obj.insert("framebuffer_gpu_bdf".into(), serde_json::json!(gpu_bdf));
    let text = serde_json::to_string_pretty(&value)
        .map_err(|e| format!("serialize lift-inputs.json: {e}"))?;
    std::fs::write(&path, text).map_err(|e| format!("write lift-inputs.json: {e}"))
}

// ---------------------------------------------------------------------------
// Tests

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, rel: &str, content: &str) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, content).unwrap();
    }

    fn sample_facts() -> UserDesktopHostFacts {
        UserDesktopHostFacts {
            user_root_device: PathBuf::from("/dev/mapper/ubuntu--vg-ubuntu--lv"),
            user_root_partition: PathBuf::from(
                "/dev/disk/by-id/nvme-FakeBrand_SSD_FAKESERIAL0042-part3"),
            boot_partition: Some(PathBuf::from(
                "/dev/disk/by-id/nvme-FakeBrand_SSD_FAKESERIAL0042-part2")),
            guest_unlock: None,
        }
    }

    fn render_current(facts: &UserDesktopHostFacts, present_on_panel: bool) -> String {
        render_user_desktop_manifest(facts, &UserDesktopInputs {
            gpu_bdf: Some("0000:00:02.0".into()),
            display_mode: UserDesktopDisplayMode::ParavirtOnly,
            tpm_mode: rotten_apple_manifest::TpmMode::None,
            autostart_enabled: true,
            present_on_panel,
        })
    }

    #[test]
    fn regenerate_from_lift_inputs_v2_changes_only_present_on_panel() {
        // The load-bearing diff-verify: regenerating from the SAME host
        // facts must change ONLY the intended field. A regenerate that
        // silently changes storage/network/anything else is a corruption,
        // not a refresh.
        let t = tempfile::tempdir().unwrap();
        let root = t.path();
        let facts = sample_facts();
        let current = render_current(&facts, false); // pre-fix shape
        write(root, "etc/rotten-apple/user-desktop.toml", &current);
        write(
            root,
            "etc/rotten-apple/lift-inputs.json",
            &serde_json::to_string_pretty(&serde_json::json!({
                "lift_inputs_version": 2,
                "suite": "noble",
                "user_root_device": "/dev/mapper/ubuntu--vg-ubuntu--lv",
                "user_root_partition": "/dev/disk/by-id/nvme-FakeBrand_SSD_FAKESERIAL0042-part3",
                "boot_partition": "/dev/disk/by-id/nvme-FakeBrand_SSD_FAKESERIAL0042-part2",
                "framebuffer_gpu_bdf": "0000:00:02.0",
            })).unwrap(),
        );

        let logs = std::cell::RefCell::new(Vec::new());
        refresh_user_desktop_manifest(root, &|m| logs.borrow_mut().push(m.to_string())).unwrap();

        let regenerated = std::fs::read_to_string(
            root.join("etc/rotten-apple/user-desktop.toml")).unwrap();
        let current_lines: Vec<&str> = current.lines().collect();
        let regenerated_lines: Vec<&str> = regenerated.lines().collect();
        let added: Vec<&&str> = regenerated_lines.iter()
            .filter(|l| !current_lines.contains(l))
            .collect();
        assert_eq!(added, vec![&"present_on_panel   = true"],
            "regenerate must add ONLY the present_on_panel line — current:\n{current}\nregenerated:\n{regenerated}");
        let removed: Vec<&&str> = current_lines.iter()
            .filter(|l| !regenerated_lines.contains(l))
            .collect();
        assert!(removed.is_empty(), "regenerate must never DROP a line: {removed:?}");
        assert!(!logs.borrow().iter().any(|l| l.contains("migrated")),
            "a v2 lift-inputs.json must not take the migration path: {:?}", logs.borrow());
    }

    #[test]
    fn regenerate_migrates_v1_lift_inputs_by_parsing_existing_manifest() {
        // Ra's "gap to close": this machine already lifted before v2
        // existed, so lift-inputs.json lacks the 4 facts. A naive refresh
        // reading absent keys would regenerate a BROKEN manifest (no root
        // device, wrong storage) — must fall back to the deployed
        // manifest, and backfill v2 so the NEXT refresh skips the fallback.
        let t = tempfile::tempdir().unwrap();
        let root = t.path();
        let facts = sample_facts();
        let current = render_current(&facts, false);
        write(root, "etc/rotten-apple/user-desktop.toml", &current);
        write(
            root,
            "etc/rotten-apple/lift-inputs.json",
            "{\n  \"lift_inputs_version\": 1,\n  \"suite\": \"noble\"\n}\n",
        );

        refresh_user_desktop_manifest(root, &|_| {}).unwrap();

        let regenerated = std::fs::read_to_string(
            root.join("etc/rotten-apple/user-desktop.toml")).unwrap();
        assert!(
            regenerated.contains(
                "source = \"/dev/disk/by-id/nvme-FakeBrand_SSD_FAKESERIAL0042-part3\""),
            "migrated regenerate must carry the REAL root partition: {regenerated}");
        assert!(regenerated.contains("present_on_panel   = true"),
            "migration must still apply the present_on_panel fix: {regenerated}");

        let backfilled: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(root.join("etc/rotten-apple/lift-inputs.json")).unwrap(),
        ).unwrap();
        assert_eq!(backfilled["lift_inputs_version"], 2);
        assert_eq!(backfilled["suite"], "noble",
            "backfill must PRESERVE pre-existing keys, not clobber them");
        assert_eq!(
            backfilled["user_root_partition"],
            "/dev/disk/by-id/nvme-FakeBrand_SSD_FAKESERIAL0042-part3"
        );
    }

    #[test]
    fn migrating_a_legacy_manifest_never_misdetects_its_outbox_entry_as_boot() {
        // Ra's coupling ask (msg 1010): a manifest from BEFORE the outbox's
        // retirement (ruling 4f6f4ab1) still carries a trailing
        // `[[storage.extra_disks]]` entry pointing at OUTBOX_LOOP_DEV — the
        // CURRENT generator never emits one, so this fixture splices it in
        // by hand to reproduce the pre-retirement shape exactly
        // ([boot, synthetic-ESP, outbox]). Migration must still find the
        // REAL boot partition and must NEVER treat the outbox entry as one.
        let t = tempfile::tempdir().unwrap();
        let root = t.path();
        let facts = sample_facts();
        let current = render_current(&facts, false);
        let legacy_shaped = current.replacen(
            "# Direct kernel boot.",
            &format!(
                "\n# The build-from-inside OUTBOX (#20, retired by ruling \
                 4f6f4ab1 — this fixture pins the SHAPE a manifest from \
                 before that ruling still has).\n\
                 [[storage.extra_disks]]\n\
                 kind   = \"block\"\n\
                 source = \"{}\"\n\
                 mode   = \"rw-exclusive\"\n\n# Direct kernel boot.",
                crate::thin_dom0_esp_state::OUTBOX_LOOP_DEV,
            ),
            1,
        );
        assert_ne!(legacy_shaped, current, "the fixture must actually splice in the outbox entry");
        write(root, "etc/rotten-apple/user-desktop.toml", &legacy_shaped);
        write(
            root,
            "etc/rotten-apple/lift-inputs.json",
            "{\n  \"lift_inputs_version\": 1,\n  \"suite\": \"noble\"\n}\n",
        );

        let facts_found = host_facts_from_existing_manifest(root)
            .expect("a legacy 3-extra-disk manifest must still parse");
        assert_eq!(
            facts_found.0.boot_partition,
            Some(PathBuf::from(
                "/dev/disk/by-id/nvme-FakeBrand_SSD_FAKESERIAL0042-part2")),
            "boot-partition detection must find the REAL boot partition, \
             never the outbox loop device: {:?}", facts_found.0.boot_partition
        );

        refresh_user_desktop_manifest(root, &|_| {}).unwrap();
        let regenerated = std::fs::read_to_string(
            root.join("etc/rotten-apple/user-desktop.toml")).unwrap();
        assert!(
            regenerated.contains(
                "source = \"/dev/disk/by-id/nvme-FakeBrand_SSD_FAKESERIAL0042-part2\""),
            "regenerated manifest must carry the REAL boot partition: {regenerated}");
        assert!(!regenerated.contains(crate::thin_dom0_esp_state::OUTBOX_LOOP_DEV),
            "regenerated manifest must NOT carry forward the retired outbox \
             entry — new manifests never emit it: {regenerated}");
    }

    #[test]
    fn boot_partition_null_in_lift_inputs_v2_yields_none_not_the_string_null() {
        // Ra's ask #2: a host with no separate /boot writes
        // `"boot_partition": null` (JSON null, not omitted). The old
        // hand-rolled-in-the-CLI reader risked handing back the STRING
        // "null" — PathBuf::from("null") would then read as a bogus boot
        // device. Real serde_json parsing makes this impossible by
        // construction: assert it directly, and end-to-end through the
        // regenerated manifest.
        let t = tempfile::tempdir().unwrap();
        let root = t.path();
        let mut facts = sample_facts();
        facts.boot_partition = None;
        let current = render_current(&facts, false);
        write(root, "etc/rotten-apple/user-desktop.toml", &current);
        write(
            root,
            "etc/rotten-apple/lift-inputs.json",
            &serde_json::to_string_pretty(&serde_json::json!({
                "lift_inputs_version": 2,
                "user_root_device": "/dev/mapper/ubuntu--vg-ubuntu--lv",
                "user_root_partition": "/dev/disk/by-id/nvme-FakeBrand_SSD_FAKESERIAL0042-part3",
                "boot_partition": null,
                "framebuffer_gpu_bdf": "0000:00:02.0",
            })).unwrap(),
        );

        let parsed_facts = host_facts_from_lift_inputs(root)
            .expect("required keys are present — must parse");
        assert_eq!(parsed_facts.boot_partition, None,
            "a JSON null boot_partition must parse to None, never Some(PathBuf(\"null\"))");

        refresh_user_desktop_manifest(root, &|_| {}).unwrap();
        let regenerated = std::fs::read_to_string(
            root.join("etc/rotten-apple/user-desktop.toml")).unwrap();
        assert!(!regenerated.contains("\"null\""),
            "regenerated manifest must never contain a literal \"null\" device path: {regenerated}");
        assert!(!regenerated.to_lowercase().contains("source = \"null\""),
            "regenerated manifest must not attach a bogus null boot disk: {regenerated}");
    }

    #[test]
    fn no_lift_inputs_and_no_existing_manifest_rides_through_unchanged_not_panicking() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path();
        std::fs::create_dir_all(root.join("etc/rotten-apple")).unwrap();
        let logs = std::cell::RefCell::new(Vec::new());
        let r = refresh_user_desktop_manifest(root, &|m| logs.borrow_mut().push(m.to_string()));
        assert!(r.is_ok(), "absence of both sources must be a soft no-op, not an error");
        assert!(logs.borrow().iter().any(|l| l.contains("could not determine")),
            "the no-op must be LOUD about why: {:?}", logs.borrow());
    }
}
