//! `rotten-apple build-dom0` — the in-guest dom0-image builder for
//! dev-from-inside (#20, architecture ruling 48060f6a).
//!
//! The dev loop this closes: edit Rust in the guest → `cargo build
//! --release` → **build-dom0** produces a new dom0 boot cpio carrying that
//! binary → `seal` → `submit` → cockpit authorize → reboot. No bare-metal
//! trip.
//!
//! Two builders, one command:
//!
//! - **repack** (default, fast): take the CURRENT dom0 cpio, unpack it,
//!   swap `/usr/local/bin/rotten-apple` for the freshly-built binary,
//!   refresh the binary-owned artifacts (/init + the baked RA scripts,
//!   emitted by the new binary itself — thread b93d0499), regenerate
//!   `user-desktop.toml` from the image's persisted host facts (thread
//!   94e6c9b8 — `refresh_user_desktop_manifest`; config is DERIVED
//!   machine-state, not binary-owned, so it refreshes on its own path
//!   rather than joining the binary-owned set), repack. Seconds, no
//!   mirror, no mmdebstrap — this is the loop you run fifty times a day.
//!   Machine truth that has no generator (module closure, wifi creds,
//!   census) rides through untouched. The source cpio comes from `--from`
//!   (fetch it once from dom0 over dropbear — see the command's help).
//!
//! - **full** (`--full`, slow): `build_rootfs` from scratch against
//!   `lift-inputs.json`. For changes the repack can't carry — a new suite,
//!   added kernel modules, changed packages. Not wired here yet; the
//!   scaffold points at it.
//!
//! The output is written where `submit` expects to find it, and the
//! command prints the exact seal+submit follow-up.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

/// The path inside the cpio that IS the rotten-apple binary.
const BINARY_IN_CPIO: &str = "usr/local/bin/rotten-apple";
/// Where build-dom0 drops its product by default. The basename is
/// LOAD-BEARING: submit uses it as the asset name, promote copies by
/// name to the live ESP dir, and the boot path loads exactly
/// `initrd.cpio.gz` — any other name ships a file nothing boots
/// (near-miss, 2026-07-20).
const DEFAULT_OUT: &str = "/run/rotten-apple/build/initrd.cpio.gz";

pub fn cmd_build_dom0(
    from: Option<PathBuf>,
    binary: Option<PathBuf>,
    out: Option<PathBuf>,
    full: bool,
) -> ExitCode {
    if full {
        eprintln!("build-dom0: --full (mmdebstrap from lift-inputs.json) is not");
        eprintln!("wired yet — use the bare-metal `lift` for suite/module changes.");
        eprintln!("The repack path (default) carries a new binary into the current");
        eprintln!("dom0 image, which is the dev-from-inside loop.");
        return ExitCode::from(2);
    }

    // The binary to bake: --binary, else the one running this command
    // (dev builds `cargo build --release` then runs target/release/rotten-apple).
    let binary = binary
        .or_else(|| std::env::current_exe().ok())
        .unwrap_or_else(|| PathBuf::from("target/release/rotten-apple"));
    if !binary.is_file() {
        eprintln!("build-dom0: binary not found: {}", binary.display());
        return ExitCode::from(2);
    }

    let from = match from {
        Some(p) => p,
        None => {
            eprintln!("build-dom0: need the current dom0 cpio as --from.");
            eprintln!("Fetch it once from dom0 over dropbear, e.g.:");
            eprintln!("  scp root@10.42.0.1:/boot/efi/EFI/xen/initrd.cpio.gz \\");
            eprintln!("      /run/rotten-apple/build/current.cpio.gz");
            eprintln!("then: rotten-apple build-dom0 --from /run/.../current.cpio.gz");
            return ExitCode::from(2);
        }
    };
    if !from.is_file() {
        eprintln!("build-dom0: source cpio not found: {}", from.display());
        return ExitCode::from(2);
    }
    // Absolute from here on: the unpack/repack shells run inside a temp
    // workdir, so a cwd-relative --from resolved THERE and died with
    // "No such file" pointing at a file that plainly exists (2026-07-20).
    let from = from
        .canonicalize()
        .map_err(|e| format!("canonicalize {}: {e}", from.display()));
    let from = match from {
        Ok(p) => p,
        Err(e) => {
            eprintln!("build-dom0: {e}");
            return ExitCode::from(2);
        }
    };

    // Same cwd hazard as --from: the repack shell redirects into --out
    // from inside the temp workdir, so a relative path must be anchored
    // to the invoker's cwd first.
    let out = out.unwrap_or_else(|| PathBuf::from(DEFAULT_OUT));
    let out = if out.is_absolute() {
        out
    } else {
        std::env::current_dir().unwrap_or_default().join(out)
    };
    match repack_with_binary(&from, &binary, &out) {
        Ok(()) => {}
        Err(e) => {
            eprintln!("build-dom0: {e}");
            return ExitCode::from(1);
        }
    }

    // Keep the guest's own CLI current: the binary that just went into the
    // candidate is also what `sudo rotten-apple seal` (and every other verb
    // run from a fresh shell) should resolve to. A stale /usr/local/bin
    // copy cost the operator a manual patch on 2026-07-20 — updates must
    // carry it themselves. Best-effort: a failed install never fails the
    // build, but it fails LOUDLY.
    match install_guest_cli(&binary) {
        Ok(dst) => println!("installed: {} (guest CLI now matches the candidate)", dst.display()),
        Err(e) => eprintln!("    WARNING: guest CLI not updated — {e}"),
    }

    println!();
    println!("built: {}", out.display());
    println!("  (repack of {} with {})", from.display(), binary.display());
    println!();
    println!("Next — seal and submit as a dom0-core candidate:");
    println!("  sudo rotten-apple submit {} --kind dom0-core --clean", out.display());
    println!("  # then seal the printed SHA256SUMS and resubmit --sig, or");
    println!("  # seal in-guest (usbip'd key) and courier the .sig to dom0.");
    ExitCode::SUCCESS
}

/// The repack itself, factored out so it is unit-testable against a real
/// (tiny) cpio built by the test. Unpack → swap the binary → repack as
/// gzip'd newc, preserving everything else byte-for-byte in content.
pub fn repack_with_binary(from: &Path, binary: &Path, out: &Path) -> Result<(), String> {
    for tool in ["gzip", "cpio"] {
        if which(tool).is_none() {
            return Err(format!("`{tool}` not on PATH (apt install cpio gzip)"));
        }
    }
    let is_root = unsafe { libc::geteuid() } == 0;
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let work = tempdir("ra-build-dom0")?;
    let root = work.join("root");
    std::fs::create_dir_all(&root).map_err(|e| e.to_string())?;

    // Unpack: gzip -dc <from> | (cd root && cpio -idm)
    let unpack = format!(
        "set -e; gzip -dc {} | cpio -idm --quiet",
        shq(from),
    );
    // A dom0 cpio carries device nodes (/dev/console, /dev/null, …) whose
    // recreation needs CAP_MKNOD, so the unpack fails for a normal user.
    // Say THAT rather than surfacing raw cpio noise — but only claim it
    // when root is actually the missing ingredient, so an image without
    // device nodes still repacks unprivileged (metal 2026-07-20).
    run_in("unpack cpio", &root, &unpack).map_err(|e| {
        if !is_root && e.contains("mknod") {
            "build-dom0 needs root for this image — it contains device nodes \
             (/dev/console, /dev/null, …) that only root can recreate, and a \
             repack without them boots to nothing. Re-run with sudo."
                .to_string()
        } else {
            e
        }
    })?;

    // Swap the binary. It MUST already be present in the image we're
    // repacking — a repack that silently ADDED it would mask an unpack
    // that landed the tree somewhere unexpected.
    let target = root.join(BINARY_IN_CPIO);
    if !target.is_file() {
        return Err(format!(
            "{BINARY_IN_CPIO} not found in the source cpio — is {} really a \
             dom0 image?",
            from.display()
        ));
    }
    std::fs::copy(binary, &target)
        .map_err(|e| format!("swap {BINARY_IN_CPIO}: {e}"))?;
    // Keep it executable (copy carried the mode, but be explicit).
    set_mode_755(&target)?;

    // Belt and braces: cpio can report a missing-mknod as a WARNING and
    // still exit 0, so verify the tree itself rather than trusting the
    // exit status. Only meaningful for a real dom0 image — one that
    // declares a /dev/console entry. An image without device nodes at
    // all (a test fixture) is legitimately fine to repack unprivileged.
    let declares_console = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!("gzip -dc {} | cpio -t --quiet 2>/dev/null", shq(from)))
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).lines().any(|l| {
            let l = l.trim_start_matches("./");
            l == "dev/console"
        }))
        .unwrap_or(false);
    if declares_console {
        use std::os::unix::fs::FileTypeExt;
        let have_console = std::fs::metadata(root.join("dev/console"))
            .map(|m| m.file_type().is_char_device())
            .unwrap_or(false);
        if !have_console {
            return Err(
                "the source image declares dev/console but the unpacked tree \
                 has no such character device — device nodes were dropped \
                 (needs root). Refusing to repack a dom0 image that cannot boot."
                    .into(),
            );
        }
    }

    // Refresh the BINARY-OWNED artifacts — /init and the RA scripts the
    // binary renders from its own compile-time constants — by asking the
    // BAKED binary to emit them (`emit-baked --into`). Before this, the
    // repack could only swap the binary: an /init fix rode the candidate's
    // binary while the /init that starts it stayed old (thread b93d0499,
    // caught staging candidate 7836b0b53b62 — the console-log cap was in
    // the binary and absent from the image). Because the artifacts come
    // from the baked binary itself, even a --binary that differs from the
    // running executable stays version-consistent.
    refresh_binary_owned(&root, binary)?;

    // Regenerate user-desktop.toml from the image's own persisted host
    // facts — the config-is-derived-not-baked fix (thread 94e6c9b8).
    // Renders with THIS process's own generator, not the target binary's
    // (unlike refresh_binary_owned's emit-baked shell-out) — version-
    // consistent in the common case (`--binary` defaults to the running
    // executable), a caveat when `--binary` names a different build.
    refresh_user_desktop_manifest(&root)?;

    // The seal transport's binaries: RAM-pushed usbip tools die on every
    // reboot (the operator re-bridged by hand twice on 2026-07-20). If the
    // image lacks them and this build host carries the kernel-matched pair
    // — the guest runs the same kernel as dom0, so it does — bake them
    // exactly as the lift would (ruling 77393fd: from linux-tools, never
    // apt). Kernel-gated derive-from-host, not a vendored blob.
    if !root.join("usr/local/sbin/usbipd").is_file()
        && let Some(kver) = read_lift_input(&root, "kernel_release")
    {
        rotten_apple_bootstrapper::thin_dom0_rootfs::bake_usbip_tools(
            &root,
            Path::new("/usr/lib/linux-tools"),
            &kver,
            &|step: &str, msg: String| println!("    [{step}] {msg}"),
        )
        .map_err(|e| format!("bake usbip tools: {e}"))?;
    }

    // Prune the installed-but-never-run trees (python, systemd units, udev
    // rules, and the GPU drivers dom0 does not paint with). Doing it here
    // means the dev loop carries the slimming without a full mmdebstrap
    // rebuild — the repack is the fast path, and a 178 MB image did not fit
    // the outbox while a pruned one does.
    //
    // The GPU decision is DERIVED from the image's own lift-inputs.json
    // rather than from the machine we happen to be running on: a guest
    // repacking a dom0 image has no business reading its own framebuffer.
    // That file records what the lift detected on the real host.
    let fb_driver = read_framebuffer_driver(&root);
    match &fb_driver {
        Some(d) => println!("    framebuffer driver (from lift-inputs.json): {d}"),
        None => println!(
            "    no framebuffer driver recorded — keeping ALL GPU drivers \
             (refusing to guess which one lights the panel)"
        ),
    }
    rotten_apple_bootstrapper::thin_dom0_rootfs::prune_dead_weight(
        &root,
        fb_driver.as_deref(),
        &|step: &str, msg: String| println!("    [{step}] {msg}"),
    )
    .map_err(|e| format!("prune: {e}"))?;

    // Repack: (cd root && find . | cpio -o -H newc --quiet | gzip) > out
    // `find .` from inside root yields the ./-prefixed member names the
    // kernel's initramfs unpacker expects.
    let repack = format!(
        "set -e; find . | cpio -o -H newc --quiet | gzip -9 > {}",
        shq(out),
    );
    run_in("repack cpio", &root, &repack)?;
    let _ = std::fs::remove_dir_all(&work);
    Ok(())
}

/// Pull one string value out of the image's own
/// `/etc/rotten-apple/lift-inputs.json`.
///
/// Hand-rolled rather than pulling serde into the CLI for a few strings:
/// the file is machine-written by the lift, one flat object, so a scan for
/// the key and the next quoted value is sufficient and cannot mis-parse
/// anything the lift actually writes. A missing file or a JSON `null`
/// yields None.
fn read_lift_input(root: &Path, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let text = std::fs::read_to_string(root.join("etc/rotten-apple/lift-inputs.json")).ok()?;
    let after = text.split_once(needle.as_str())?.1;
    let after = after.split_once(':')?.1;
    // Either `null` or `"value"` — take the first quoted token before the
    // next comma/brace so a null can never be read as a value.
    let end = after.find([',', '}'])?;
    let value = after[..end].trim();
    if value == "null" {
        return None;
    }
    let v = value.trim_matches('"').trim();
    (!v.is_empty()).then(|| v.to_string())
}

/// `framebuffer_gpu_driver` from the image's provenance. None = "keep
/// every GPU driver" (the prune's only safe answer).
fn read_framebuffer_driver(root: &Path) -> Option<String> {
    read_lift_input(root, "framebuffer_gpu_driver")
}

/// Regenerate `/etc/rotten-apple/user-desktop.toml` + the visible/debug
/// sibling from the image's own persisted host facts + the CURRENT
/// generator — the doctrine fix for thread 94e6c9b8 ("config is derived
/// machine-state, not binary-owned"; `render_user_desktop_manifest`
/// structurally cannot be a zero-arg baked artifact like /init, since it
/// needs per-machine facts a universal binary can't carry).
///
/// v2 lift-inputs.json carries those facts directly. An image lifted
/// before v2 existed has none — this machine already lifted once, so a
/// naive refresh reading absent keys would regenerate a BROKEN manifest
/// (no root device, wrong storage). Migration: fall back to parsing the
/// image's own currently-deployed user-desktop.toml (rendered at the
/// original lift, so it already carries the true facts) and backfill
/// lift-inputs.json to v2 so future repacks skip the fallback.
fn refresh_user_desktop_manifest(root: &Path) -> Result<(), String> {
    use rotten_apple_bootstrapper::thin_dom0_manifest::{
        render_user_desktop_manifest, UserDesktopDisplayMode, UserDesktopInputs,
        USER_DESKTOP_MANIFEST_FILENAME, USER_DESKTOP_VISIBLE_MANIFEST_FILENAME,
    };

    let (facts, gpu_bdf, migrated) = match host_facts_from_lift_inputs(root) {
        Some(facts) => (facts, gpu_bdf_from_lift_inputs(root), false),
        None => match host_facts_from_existing_manifest(root) {
            Some((facts, gpu_bdf)) => (facts, gpu_bdf, true),
            None => {
                eprintln!(
                    "    WARNING: could not determine user-desktop host facts from \
                     lift-inputs.json OR the existing manifest — user-desktop.toml \
                     rides through UNCHANGED (present_on_panel and any other \
                     generator change will not take effect until the next \
                     bare-metal lift)."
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
        println!(
            "    user-desktop.toml regenerated (migrated host facts from the \
             existing manifest into lift-inputs.json v2)"
        );
    } else {
        println!("    user-desktop.toml regenerated from lift-inputs.json");
    }
    Ok(())
}

/// The 2 required + 2 optional facts from lift-inputs.json v2+. `None`
/// means "this image predates v2" — not "the host has no boot partition"
/// (that's still representable: the required keys present, `boot_partition`
/// itself JSON `null`).
fn host_facts_from_lift_inputs(
    root: &Path,
) -> Option<rotten_apple_bootstrapper::thin_dom0_manifest::UserDesktopHostFacts> {
    let user_root_device = read_lift_input(root, "user_root_device")?;
    let user_root_partition = read_lift_input(root, "user_root_partition")?;
    Some(rotten_apple_bootstrapper::thin_dom0_manifest::UserDesktopHostFacts {
        user_root_device: PathBuf::from(user_root_device),
        user_root_partition: PathBuf::from(user_root_partition),
        boot_partition: read_lift_input(root, "boot_partition").map(PathBuf::from),
    })
}

/// `framebuffer_gpu_bdf` rides in lift-inputs.json alongside the 4 host
/// facts (same v2 addition) but isn't part of `UserDesktopHostFacts` — it's
/// a `UserDesktopInputs` field, not something the generator's storage/boot
/// sections read from the plan.
fn gpu_bdf_from_lift_inputs(root: &Path) -> Option<String> {
    read_lift_input(root, "framebuffer_gpu_bdf")
}

/// MIGRATION: parse the 4 host facts + the GPU BDF back out of the image's
/// own currently-deployed user-desktop.toml, for an image lifted before v2
/// lift-inputs.json existed. That manifest was rendered from the true facts
/// at the original lift, so it's a faithful source — the guest itself
/// cannot re-derive them (see module docs on `ThinDom0Plan::for_this_host`).
fn host_facts_from_existing_manifest(
    root: &Path,
) -> Option<(rotten_apple_bootstrapper::thin_dom0_manifest::UserDesktopHostFacts, Option<String>)> {
    let path = root.join("etc/rotten-apple").join(
        rotten_apple_bootstrapper::thin_dom0_manifest::USER_DESKTOP_MANIFEST_FILENAME,
    );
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

    // extra_disks holds [boot?, synthetic-ESP, outbox] in that order (see
    // render_storage_section) — the boot partition, when present, is the
    // one entry whose source is neither fixed loop-device constant.
    let boot_partition = profile.storage.extra_disks.iter()
        .filter_map(|d| d.source.as_deref())
        .find(|s| {
            *s != rotten_apple_bootstrapper::thin_dom0_esp_state::GUEST_ESP_LOOP_DEV
                && *s != rotten_apple_bootstrapper::thin_dom0_esp_state::OUTBOX_LOOP_DEV
        })
        .map(PathBuf::from);

    let framebuffer_gpu_bdf = (profile.gpu.mode == "passthrough")
        .then(|| profile.gpu.device.clone())
        .flatten();

    Some((
        rotten_apple_bootstrapper::thin_dom0_manifest::UserDesktopHostFacts {
            user_root_device,
            user_root_partition,
            boot_partition,
        },
        framebuffer_gpu_bdf,
    ))
}

/// Migration half of the transition: patch the 4 new host-fact keys +
/// version bump into the tree's lift-inputs.json by TEXT SURGERY, not full
/// JSON parsing — same hand-rolled philosophy as `read_lift_input` (this
/// crate deliberately has no serde_json dependency). Some existing keys
/// (`wifi_module_holders`, `host_loaded_modules`) are arrays `read_lift_input`
/// was never built to round-trip, so this only ever APPENDS scalar keys
/// before the object's closing brace and touches nothing else byte-for-byte.
fn backfill_lift_inputs_v2(
    root: &Path,
    facts: &rotten_apple_bootstrapper::thin_dom0_manifest::UserDesktopHostFacts,
    gpu_bdf: Option<&str>,
) -> Result<(), String> {
    let path = root.join("etc/rotten-apple/lift-inputs.json");
    let existing = std::fs::read_to_string(&path).ok();

    let boot_json = match &facts.boot_partition {
        Some(p) => format!("\"{}\"", json_escape(&p.to_string_lossy())),
        None => "null".to_string(),
    };
    let gpu_json = match gpu_bdf {
        Some(s) => format!("\"{}\"", json_escape(s)),
        None => "null".to_string(),
    };
    let new_keys = format!(
        "\"user_root_device\": \"{}\",\n  \"user_root_partition\": \"{}\",\n  \
         \"boot_partition\": {boot_json},\n  \"framebuffer_gpu_bdf\": {gpu_json}\n",
        json_escape(&facts.user_root_device.to_string_lossy()),
        json_escape(&facts.user_root_partition.to_string_lossy()),
    );

    let text = match existing {
        Some(text) if text.trim_start().starts_with('{') => {
            let last_brace = text.rfind('}')
                .ok_or_else(|| "lift-inputs.json has no closing brace".to_string())?;
            let has_content = !text[..last_brace].trim_end().ends_with('{');
            let mut patched = text[..last_brace].to_string();
            if has_content {
                patched.push_str(",\n  ");
            }
            patched.push_str(&new_keys);
            patched.push_str(&text[last_brace..]);
            if patched.contains("\"lift_inputs_version\": 1") {
                patched.replacen("\"lift_inputs_version\": 1", "\"lift_inputs_version\": 2", 1)
            } else {
                patched
            }
        }
        _ => format!("{{\n  \"lift_inputs_version\": 2,\n  {new_keys}}}\n"),
    };
    std::fs::write(&path, text).map_err(|e| format!("write lift-inputs.json: {e}"))
}

fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Install the baked binary as the guest's own CLI. Temp + rename in the
/// same directory: writing the destination in place would hit ETXTBSY
/// whenever the running `rotten-apple` IS the installed one, and rename
/// swaps a running binary safely.
fn install_guest_cli(binary: &Path) -> Result<PathBuf, String> {
    let dst = PathBuf::from("/usr/local/bin/rotten-apple");
    if unsafe { libc::geteuid() } != 0 {
        return Err(format!("needs root to write {}", dst.display()));
    }
    let tmp = PathBuf::from("/usr/local/bin/.rotten-apple.staging");
    std::fs::copy(binary, &tmp).map_err(|e| format!("copy to {}: {e}", tmp.display()))?;
    set_mode_755(&tmp)?;
    std::fs::rename(&tmp, &dst).map_err(|e| format!("rename into {}: {e}", dst.display()))?;
    Ok(dst)
}

/// Refresh the binary-owned artifacts in the unpacked tree from the baked
/// binary's own `emit-baked`. A binary that predates `emit-baked` gets a
/// LOUD ride-through (the repack still ships the binary swap exactly as it
/// did before the refresh existed) — never a silent one, because a silent
/// skew between binary and /init is the exact bug class this closes.
fn refresh_binary_owned(root: &Path, binary: &Path) -> Result<(), String> {
    let list = Command::new(binary).args(["emit-baked", "--list"]).output();
    let names: Vec<String> = match list {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
            .lines()
            .filter_map(|l| l.split('\t').next().map(str::to_string))
            .collect(),
        _ => {
            eprintln!(
                "    WARNING: {} does not implement emit-baked — /init and the \
                 baked RA scripts ride through UNCHANGED from the source image \
                 and may not match the new binary.",
                binary.display()
            );
            return Ok(());
        }
    };

    let emit = Command::new(binary)
        .args(["emit-baked", "--into"])
        .arg(root)
        .output()
        .map_err(|e| format!("spawn {} emit-baked: {e}", binary.display()))?;
    if !emit.status.success() {
        return Err(format!(
            "emit-baked --into failed: {}",
            String::from_utf8_lossy(&emit.stderr).trim()
        ));
    }
    println!("    refreshed from the new binary: {}", names.join(", "));

    probe_init_dependencies(root)
}

/// The compatibility gate thread b93d0499 demanded before any /init
/// refresh: every clean `/etc/rotten-apple/<file>` literal the fresh
/// /init references must exist in the tree, unless /init itself guards
/// the reference with an existence test (`[ -f <path>` and friends — an
/// /init that probes for a file is designed to tolerate its absence).
/// A new /init that depends on lift-baked machine truth this image never
/// carried is a FULL-LIFT change; repacking it would ship an image that
/// boots into a wedge. (The probe reads path references only: an /init
/// that grows a dependency on new rootfs CONTENT — a busybox applet, a
/// package — is invisible to it, and is likewise full-lift territory.)
fn probe_init_dependencies(root: &Path) -> Result<(), String> {
    let init = std::fs::read_to_string(root.join("init"))
        .map_err(|e| format!("read refreshed init: {e}"))?;
    let mut missing: Vec<String> = Vec::new();
    for line in init.lines() {
        if line.trim_start().starts_with('#') {
            continue;
        }
        for tok in ra_path_literals(line) {
            if root.join(tok.trim_start_matches('/')).exists() {
                continue;
            }
            if reference_is_guarded(&init, &tok) {
                continue;
            }
            missing.push(tok);
        }
    }
    missing.sort();
    missing.dedup();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "the new /init depends on {} — which the source image does not \
             carry and no existence guard excuses. That is a full-lift \
             change, not a repack: a repack can refresh what the binary \
             renders, never what the lift harvests.",
            missing.join(", ")
        ))
    }
}

/// Clean `/etc/rotten-apple/...` literals in one line of shell. Tokens the
/// shell resolves at runtime are skipped: a `$` substitution truncates the
/// literal (so it surfaces as a trailing-slash directory mention), a glob
/// resolves its own absence, and a bare directory reference proves nothing
/// about required files.
fn ra_path_literals(line: &str) -> Vec<String> {
    const PREFIX: &str = "/etc/rotten-apple/";
    let mut out = Vec::new();
    let mut rest = line;
    while let Some(i) = rest.find(PREFIX) {
        let tail = &rest[i..];
        let end = tail
            .char_indices()
            .find(|(_, c)| {
                !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))
            })
            .map(|(j, _)| j)
            .unwrap_or(tail.len());
        let tok = &tail[..end];
        let following = tail[end..].chars().next();
        if following != Some('*') && !tok.ends_with('/') {
            out.push(tok.to_string());
        }
        rest = &rest[i + PREFIX.len()..];
    }
    out
}

/// Does /init test for the file's existence anywhere? Both the bare and
/// the quoted spelling count, and the path must END at the guard (so a
/// guard on `.../wifi` never excuses `.../wifi-modules`).
fn reference_is_guarded(init: &str, path: &str) -> bool {
    for flag in ['f', 'x', 'e', 's', 'd', 'r'] {
        for needle in [
            format!("[ -{flag} {path}"),
            format!("[ -{flag} \"{path}\""),
        ] {
            let mut rest = init;
            while let Some(i) = rest.find(&needle) {
                let after = rest[i + needle.len()..].chars().next();
                let continues_path = matches!(
                    after,
                    Some(c) if c.is_ascii_alphanumeric()
                        || matches!(c, '.' | '_' | '-' | '/')
                );
                if !continues_path {
                    return true;
                }
                rest = &rest[i + needle.len()..];
            }
        }
    }
    false
}

// ---- small shell helpers (kept local; submit.rs has its own) ----------

fn run_in(step: &str, dir: &Path, script: &str) -> Result<(), String> {
    let out = Command::new("sh")
        .arg("-c")
        .arg(script)
        .current_dir(dir)
        .output()
        .map_err(|e| format!("{step}: spawn sh: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{step}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

/// Single-quote a path for `sh -c`.
fn shq(p: &Path) -> String {
    format!("'{}'", p.to_string_lossy().replace('\'', "'\\''"))
}

fn which(tool: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|d| d.join(tool)).find(|p| p.is_file())
}

fn tempdir(prefix: &str) -> Result<PathBuf, String> {
    let base = std::env::temp_dir();
    // No Date/rand in this crate's constraints? std is fine here — a pid +
    // a monotonic nanos suffix is unique enough for a build scratch dir.
    let uniq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = base.join(format!("{prefix}-{}-{uniq}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    Ok(dir)
}

fn set_mode_755(p: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("chmod 755 {}: {e}", p.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn have(tool: &str) -> bool {
        which(tool).is_some()
    }

    #[test]
    fn framebuffer_driver_is_read_from_the_images_own_provenance() {
        // A mis-parse here silently drops the WRONG GPU driver — on a
        // no-iGPU box that means a dom0 with no console. Pin the shapes.
        let t = tempdir("ra-liftinputs").unwrap();
        let dir = t.join("etc/rotten-apple");
        std::fs::create_dir_all(&dir).unwrap();

        std::fs::write(dir.join("lift-inputs.json"),
            r#"{"suite":"resolute","framebuffer_gpu_driver":"i915","wifi_driver":"iwlwifi"}"#).unwrap();
        assert_eq!(read_framebuffer_driver(&t).as_deref(), Some("i915"));

        // A headless host records null — must NOT be read as a driver name,
        // because "keep everything" is the only safe answer.
        std::fs::write(dir.join("lift-inputs.json"),
            r#"{"framebuffer_gpu_driver":null,"wifi_driver":"iwlwifi"}"#).unwrap();
        assert_eq!(read_framebuffer_driver(&t), None);

        // Last key in the object (closes with brace, not comma).
        std::fs::write(dir.join("lift-inputs.json"),
            r#"{"suite":"resolute","framebuffer_gpu_driver":"amdgpu"}"#).unwrap();
        assert_eq!(read_framebuffer_driver(&t).as_deref(), Some("amdgpu"));

        // No file at all → None.
        std::fs::remove_file(dir.join("lift-inputs.json")).unwrap();
        assert_eq!(read_framebuffer_driver(&t), None);
        let _ = std::fs::remove_dir_all(&t);
    }

    #[test]
    fn repack_swaps_the_binary_and_preserves_the_rest() {
        if !(have("cpio") && have("gzip")) {
            eprintln!("skipping: cpio/gzip not present");
            return;
        }
        let t = tempdir("ra-build-test").unwrap();
        // Build a tiny source cpio: the binary + a sibling file that must
        // survive untouched.
        let src_root = t.join("src");
        std::fs::create_dir_all(src_root.join("usr/local/bin")).unwrap();
        std::fs::create_dir_all(src_root.join("etc/rotten-apple")).unwrap();
        std::fs::write(src_root.join(BINARY_IN_CPIO), b"OLD BINARY").unwrap();
        std::fs::write(
            src_root.join("etc/rotten-apple/census.json"),
            b"{\"keep\":true}",
        )
        .unwrap();
        // A real dom0 image carries libudev.so.1 (usbip links it). The
        // prune refuses outright without it, by design — so the fixture
        // must look like a real image, not a bare skeleton.
        std::fs::create_dir_all(src_root.join("usr/lib/x86_64-linux-gnu")).unwrap();
        std::fs::write(
            src_root.join("usr/lib/x86_64-linux-gnu/libudev.so.1"),
            b"solib",
        )
        .unwrap();
        let src_cpio = t.join("src.cpio.gz");
        run_in(
            "make src",
            &src_root,
            &format!("find . | cpio -o -H newc --quiet | gzip > {}", shq(&src_cpio)),
        )
        .unwrap();

        // New binary + repack.
        let newbin = t.join("newbin");
        std::fs::write(&newbin, b"NEW BINARY CONTENT").unwrap();
        let out = t.join("out.cpio.gz");
        repack_with_binary(&src_cpio, &newbin, &out).unwrap();

        // Unpack the product and check both invariants.
        let check = t.join("check");
        std::fs::create_dir_all(&check).unwrap();
        run_in(
            "unpack out",
            &check,
            &format!("gzip -dc {} | cpio -idm --quiet", shq(&out)),
        )
        .unwrap();
        assert_eq!(
            std::fs::read(check.join(BINARY_IN_CPIO)).unwrap(),
            b"NEW BINARY CONTENT",
            "binary must be swapped"
        );
        assert_eq!(
            std::fs::read(check.join("etc/rotten-apple/census.json")).unwrap(),
            b"{\"keep\":true}",
            "sibling files must survive untouched"
        );
        let _ = std::fs::remove_dir_all(&t);
    }

    /// A fixture dom0 tree: old binary, old init, a machine-truth file
    /// that must survive, and the libudev the prune insists on.
    fn make_fixture(t: &Path) -> PathBuf {
        let src_root = t.join("src");
        std::fs::create_dir_all(src_root.join("usr/local/bin")).unwrap();
        std::fs::create_dir_all(src_root.join("etc/rotten-apple")).unwrap();
        std::fs::create_dir_all(src_root.join("usr/lib/x86_64-linux-gnu")).unwrap();
        std::fs::write(src_root.join(BINARY_IN_CPIO), b"OLD BINARY").unwrap();
        std::fs::write(src_root.join("init"), b"#!/bin/sh\n# OLD INIT\n").unwrap();
        std::fs::write(
            src_root.join("etc/rotten-apple/census.json"),
            b"{\"keep\":true}",
        )
        .unwrap();
        std::fs::write(
            src_root.join("usr/lib/x86_64-linux-gnu/libudev.so.1"),
            b"solib",
        )
        .unwrap();
        let src_cpio = t.join("src.cpio.gz");
        run_in(
            "make src",
            &src_root,
            &format!("find . | cpio -o -H newc --quiet | gzip > {}", shq(&src_cpio)),
        )
        .unwrap();
        src_cpio
    }

    /// A fake baked binary: a shell script speaking just enough
    /// `emit-baked` for the repack's refresh. `init_body` is what it
    /// emits as /init.
    fn make_emitting_binary(t: &Path, init_body: &str) -> PathBuf {
        let script = format!(
            "#!/bin/sh\n\
             [ \"$1\" = emit-baked ] || exit 9\n\
             case \"$2\" in\n\
             --list)\n\
                 printf 'init\\t/init\\t755\\n'\n\
                 printf 'console-log-cap.sh\\t/etc/rotten-apple/console-log-cap.sh\\t755\\n'\n\
                 ;;\n\
             --into)\n\
                 mkdir -p \"$3/etc/rotten-apple\"\n\
                 printf '{}' > \"$3/init\"\n\
                 chmod 755 \"$3/init\"\n\
                 printf 'NEW CAP\\n' > \"$3/etc/rotten-apple/console-log-cap.sh\"\n\
                 chmod 755 \"$3/etc/rotten-apple/console-log-cap.sh\"\n\
                 ;;\n\
             *) exit 9 ;;\n\
             esac\n",
            init_body.replace('\\', "\\\\").replace('%', "%%").replace('\'', "'\\''"),
        );
        let bin = t.join("fakebin");
        std::fs::write(&bin, script).unwrap();
        set_mode_755(&bin).unwrap();
        bin
    }

    #[test]
    fn repack_refreshes_init_and_scripts_from_the_baked_binarys_own_constants() {
        // Thread b93d0499: the repack used to swap only the binary, so the
        // console-log cap rode candidate 7836b0b53b62's binary while the
        // /init that starts it stayed old. The refresh must deliver the
        // NEW binary's /init and scripts, and machine truth must survive.
        if !(have("cpio") && have("gzip")) {
            return;
        }
        let t = tempdir("ra-refresh-test").unwrap();
        let src_cpio = make_fixture(&t);
        let newbin = make_emitting_binary(&t, "#!/bin/sh\n# NEW INIT\n");
        let out = t.join("out.cpio.gz");
        repack_with_binary(&src_cpio, &newbin, &out).unwrap();

        let check = t.join("check");
        std::fs::create_dir_all(&check).unwrap();
        run_in(
            "unpack out",
            &check,
            &format!("gzip -dc {} | cpio -idm --quiet", shq(&out)),
        )
        .unwrap();
        let init = std::fs::read_to_string(check.join("init")).unwrap();
        assert!(init.contains("NEW INIT"), "init must be the new binary's own");
        assert!(!init.contains("OLD INIT"), "the old init must be gone");
        assert_eq!(
            std::fs::read(check.join("etc/rotten-apple/console-log-cap.sh")).unwrap(),
            b"NEW CAP\n",
            "baked scripts must be refreshed with the init"
        );
        assert_eq!(
            std::fs::read(check.join("etc/rotten-apple/census.json")).unwrap(),
            b"{\"keep\":true}",
            "machine truth must ride through untouched"
        );
        let _ = std::fs::remove_dir_all(&t);
    }

    #[test]
    fn repack_refuses_a_new_init_that_needs_what_the_image_never_carried() {
        // The CARE REQUIRED clause of b93d0499: an /init that depends on
        // lift-baked machine truth this image lacks would boot to a wedge.
        // Refuse the repack outright — that change is a full lift.
        if !(have("cpio") && have("gzip")) {
            return;
        }
        let t = tempdir("ra-refuse-test").unwrap();
        let src_cpio = make_fixture(&t);
        let newbin = make_emitting_binary(
            &t,
            "#!/bin/sh\ncp /etc/rotten-apple/harvested-at-lift.json /run/x\n",
        );
        let out = t.join("out.cpio.gz");
        let r = repack_with_binary(&src_cpio, &newbin, &out);
        assert!(r.is_err(), "must refuse an init with an unmet dependency");
        assert!(
            r.unwrap_err().contains("full-lift"),
            "the refusal must say WHY: this is a full-lift change"
        );
        let _ = std::fs::remove_dir_all(&t);
    }

    #[test]
    fn guarded_and_glob_references_never_block_the_refresh() {
        // An /init that PROBES for a file is designed to tolerate its
        // absence — that is not a dependency, and treating it as one
        // would make every optional feature a false full-lift.
        if !(have("cpio") && have("gzip")) {
            return;
        }
        let t = tempdir("ra-guard-test").unwrap();
        let src_cpio = make_fixture(&t);
        let newbin = make_emitting_binary(
            &t,
            "#!/bin/sh\n\
             [ -f /etc/rotten-apple/wifi-modules ] && use_it\n\
             if [ -x \"/etc/rotten-apple/optional.sh\" ]; then run_it; fi\n\
             for e in /etc/rotten-apple/edid/*.bin; do care \"$e\"; done\n\
             cat /etc/rotten-apple/census.json\n",
        );
        let out = t.join("out.cpio.gz");
        repack_with_binary(&src_cpio, &newbin, &out)
            .expect("guards, globs, and present files must all pass the probe");
        let _ = std::fs::remove_dir_all(&t);
    }

    #[test]
    fn a_guard_on_a_prefix_does_not_excuse_the_longer_path() {
        let init = "#!/bin/sh\n[ -f /etc/rotten-apple/wifi ] && x\ncat /etc/rotten-apple/wifi-modules\n";
        assert!(reference_is_guarded(init, "/etc/rotten-apple/wifi"));
        assert!(
            !reference_is_guarded(init, "/etc/rotten-apple/wifi-modules"),
            "a guard must end exactly at the path it tests"
        );
    }

    #[test]
    fn repack_refuses_an_image_without_the_binary() {
        if !(have("cpio") && have("gzip")) {
            return;
        }
        let t = tempdir("ra-build-test2").unwrap();
        let src_root = t.join("src");
        std::fs::create_dir_all(src_root.join("etc")).unwrap();
        std::fs::write(src_root.join("etc/hostname"), b"dom0").unwrap();
        let src_cpio = t.join("src.cpio.gz");
        run_in(
            "make src",
            &src_root,
            &format!("find . | cpio -o -H newc --quiet | gzip > {}", shq(&src_cpio)),
        )
        .unwrap();
        let newbin = t.join("newbin");
        std::fs::write(&newbin, b"x").unwrap();
        let out = t.join("out.cpio.gz");
        let r = repack_with_binary(&src_cpio, &newbin, &out);
        assert!(r.is_err(), "must refuse a cpio that isn't a dom0 image");
        let _ = std::fs::remove_dir_all(&t);
    }

    /// A fixture dom0 tree carrying a real user-desktop.toml (as a prior
    /// lift would have rendered it) — shared by the manifest-refresh tests.
    /// `lift_inputs_body` is written verbatim as lift-inputs.json.
    fn make_manifest_fixture(t: &Path, lift_inputs_body: &str) -> (PathBuf, String) {
        use rotten_apple_bootstrapper::thin_dom0_manifest::{
            render_user_desktop_manifest, UserDesktopDisplayMode, UserDesktopHostFacts,
            UserDesktopInputs, USER_DESKTOP_MANIFEST_FILENAME,
        };
        let src_root = t.join("src");
        std::fs::create_dir_all(src_root.join("usr/local/bin")).unwrap();
        std::fs::create_dir_all(src_root.join("etc/rotten-apple")).unwrap();
        std::fs::create_dir_all(src_root.join("usr/lib/x86_64-linux-gnu")).unwrap();
        std::fs::write(src_root.join(BINARY_IN_CPIO), b"OLD BINARY").unwrap();
        std::fs::write(
            src_root.join("usr/lib/x86_64-linux-gnu/libudev.so.1"),
            b"solib",
        )
        .unwrap();

        // The "currently deployed" manifest — pre-fix shape, no
        // present_on_panel, exactly what a prior lift would have written.
        let facts = UserDesktopHostFacts {
            user_root_device: PathBuf::from("/dev/mapper/ubuntu--vg-ubuntu--lv"),
            user_root_partition: PathBuf::from(
                "/dev/disk/by-id/nvme-FakeBrand_SSD_FAKESERIAL0042-part3"),
            boot_partition: Some(PathBuf::from(
                "/dev/disk/by-id/nvme-FakeBrand_SSD_FAKESERIAL0042-part2")),
        };
        let current = render_user_desktop_manifest(&facts, &UserDesktopInputs {
            gpu_bdf: Some("0000:00:02.0".into()),
            display_mode: UserDesktopDisplayMode::ParavirtOnly,
            tpm_mode: rotten_apple_manifest::TpmMode::None,
            autostart_enabled: true,
            present_on_panel: false,
        });
        std::fs::write(
            src_root.join("etc/rotten-apple").join(USER_DESKTOP_MANIFEST_FILENAME),
            &current,
        )
        .unwrap();
        std::fs::write(
            src_root.join("etc/rotten-apple/lift-inputs.json"),
            lift_inputs_body,
        )
        .unwrap();

        let src_cpio = t.join("src.cpio.gz");
        run_in(
            "make src",
            &src_root,
            &format!("find . | cpio -o -H newc --quiet | gzip > {}", shq(&src_cpio)),
        )
        .unwrap();
        (src_cpio, current)
    }

    #[test]
    fn repack_regenerates_user_desktop_manifest_from_lift_inputs_v2() {
        // Ra's diff-verify ask (msg 994): regenerating from the SAME host
        // facts must change ONLY the intended field (present_on_panel) —
        // nothing else. A regenerate that silently changes storage/
        // network/anything else is a corruption, not a refresh.
        if !(have("cpio") && have("gzip")) {
            return;
        }
        let t = tempdir("ra-manifest-refresh-test").unwrap();
        let (src_cpio, current) = make_manifest_fixture(&t,
            "{\n  \"lift_inputs_version\": 2,\n  \"suite\": \"noble\",\n  \
             \"user_root_device\": \"/dev/mapper/ubuntu--vg-ubuntu--lv\",\n  \
             \"user_root_partition\": \"/dev/disk/by-id/nvme-FakeBrand_SSD_FAKESERIAL0042-part3\",\n  \
             \"boot_partition\": \"/dev/disk/by-id/nvme-FakeBrand_SSD_FAKESERIAL0042-part2\",\n  \
             \"framebuffer_gpu_bdf\": \"0000:00:02.0\"\n}\n");

        let newbin = t.join("newbin"); // no emit-baked support — isolates the manifest refresh
        std::fs::write(&newbin, b"NEW BINARY").unwrap();
        let out = t.join("out.cpio.gz");
        repack_with_binary(&src_cpio, &newbin, &out).unwrap();

        let check = t.join("check");
        std::fs::create_dir_all(&check).unwrap();
        run_in(
            "unpack out",
            &check,
            &format!("gzip -dc {} | cpio -idm --quiet", shq(&out)),
        )
        .unwrap();
        let regenerated = std::fs::read_to_string(
            check.join("etc/rotten-apple")
                .join(rotten_apple_bootstrapper::thin_dom0_manifest::USER_DESKTOP_MANIFEST_FILENAME),
        )
        .unwrap();

        // The load-bearing diff-verify: current + regenerated must differ
        // by EXACTLY the present_on_panel line, nothing else.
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
        assert!(removed.is_empty(),
            "regenerate must never DROP a line from the current manifest: {removed:?}");
        let _ = std::fs::remove_dir_all(&t);
    }

    #[test]
    fn repack_migrates_v1_lift_inputs_by_parsing_the_existing_manifest() {
        // Ra's "gap to close" (msg 994): this machine already lifted
        // before v2 existed, so lift-inputs.json lacks the 4 facts. A
        // naive refresh reading absent keys would regenerate a BROKEN
        // manifest (no root device, wrong storage) — must fall back to
        // the image's own deployed manifest instead, and backfill v2 so
        // the NEXT repack doesn't need the fallback again.
        if !(have("cpio") && have("gzip")) {
            return;
        }
        let t = tempdir("ra-migrate-test").unwrap();
        let (src_cpio, _current) = make_manifest_fixture(&t,
            "{\n  \"lift_inputs_version\": 1,\n  \"suite\": \"noble\"\n}\n");

        let newbin = t.join("newbin");
        std::fs::write(&newbin, b"NEW BINARY").unwrap();
        let out = t.join("out.cpio.gz");
        repack_with_binary(&src_cpio, &newbin, &out).unwrap();

        let check = t.join("check");
        std::fs::create_dir_all(&check).unwrap();
        run_in(
            "unpack out",
            &check,
            &format!("gzip -dc {} | cpio -idm --quiet", shq(&out)),
        )
        .unwrap();

        let regenerated = std::fs::read_to_string(
            check.join("etc/rotten-apple")
                .join(rotten_apple_bootstrapper::thin_dom0_manifest::USER_DESKTOP_MANIFEST_FILENAME),
        )
        .unwrap();
        assert!(
            regenerated.contains(
                "source = \"/dev/disk/by-id/nvme-FakeBrand_SSD_FAKESERIAL0042-part3\""
            ),
            "migrated regenerate must carry the REAL root partition, not a \
             broken/empty one: {regenerated}"
        );
        assert!(regenerated.contains("present_on_panel   = true"),
                "migration must still apply the present_on_panel fix: {regenerated}");

        let backfilled = std::fs::read_to_string(
            check.join("etc/rotten-apple/lift-inputs.json"),
        )
        .unwrap();
        assert!(backfilled.contains("\"lift_inputs_version\": 2"),
                "lift-inputs.json must be backfilled to v2: {backfilled}");
        assert!(backfilled.contains("\"user_root_partition\""),
                "lift-inputs.json must be backfilled with the migrated facts: {backfilled}");
        assert!(backfilled.contains("\"suite\": \"noble\""),
                "backfill must PRESERVE pre-existing keys, not clobber them: {backfilled}");
        let _ = std::fs::remove_dir_all(&t);
    }
}
