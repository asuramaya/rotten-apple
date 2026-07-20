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
//!   repack. Seconds, no mirror, no mmdebstrap — this is the loop you run
//!   fifty times a day. It changes ONLY the binary; the module closure,
//!   wifi creds, manifests and everything else the lift baked ride through
//!   untouched. The source cpio comes from `--from` (fetch it once from
//!   dom0 over dropbear — see the command's help).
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
/// Where build-dom0 drops its product by default.
const DEFAULT_OUT: &str = "/run/rotten-apple/build/thin-dom0.cpio.gz";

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

    let out = out.unwrap_or_else(|| PathBuf::from(DEFAULT_OUT));
    match repack_with_binary(&from, &binary, &out) {
        Ok(()) => {}
        Err(e) => {
            eprintln!("build-dom0: {e}");
            return ExitCode::from(1);
        }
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

/// Pull `framebuffer_gpu_driver` out of the image's own
/// `/etc/rotten-apple/lift-inputs.json`.
///
/// Hand-rolled rather than pulling serde into the CLI for one string: the
/// file is machine-written by the lift, one flat object, so a scan for the
/// key and the next quoted value is sufficient and cannot mis-parse
/// anything the lift actually writes. A missing file or a JSON `null`
/// yields None, which the prune treats as "keep every GPU driver".
fn read_framebuffer_driver(root: &Path) -> Option<String> {
    const KEY: &str = "\"framebuffer_gpu_driver\"";
    let text = std::fs::read_to_string(root.join("etc/rotten-apple/lift-inputs.json")).ok()?;
    let after = text.split_once(KEY)?.1;
    let after = after.split_once(':')?.1;
    // Either `null` or `"i915"` — take the first quoted token before the
    // next comma/brace so a null can never be read as a driver name.
    let end = after.find([',', '}'])?;
    let value = after[..end].trim();
    if value == "null" {
        return None;
    }
    let v = value.trim_matches('"').trim();
    (!v.is_empty()).then(|| v.to_string())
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
}
