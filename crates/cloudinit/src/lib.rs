//! Cloud-init NoCloud seed for run-manifest-at-create (tenant #1, thread
//! 9240b731).
//!
//! Turns a manifest's `[run]` section into a tiny seed disk the guest's
//! cloud-init reads on first boot to launch the tenant's command — the MCP
//! path from "domain exists" to "experiment running", with no manual step
//! inside the guest.
//!
//! ## Mechanism (standard, guest-cooperative-but-not-dependent)
//! cloud-init's **NoCloud** datasource looks for a filesystem labelled
//! `cidata` (or `CIDATA`) carrying `user-data` + `meta-data`. We render those
//! two files and pack them into a small FAT image that the create path
//! attaches read-only. A guest that ships cloud-init (every Ubuntu cloud
//! image) runs the command; a guest without it just ignores the disk — the
//! create still succeeds, so `[run]` never turns a working guest into a
//! broken one.
//!
//! ## What the command sees
//! A single systemd-run-once unit (`runcmd`) that:
//!   * `cd`s into `[run].cwd` (default: the run user's `$HOME`),
//!   * exports `[run].env` (deterministic order — Anubis's byte-identical
//!     co-witness re-runs depend on an identical seed for an identical run),
//!   * exec's the argv command as `[run].user` (default `ubuntu`),
//!   * writes the exit code to `/run/rotten-apple/run-exit` for the future
//!     exit-event relay (tenant #5).
//!
//! ## Split
//! [`render_user_data`] / [`render_meta_data`] are pure and exhaustively
//! tested. [`build_seed`] is the thin I/O that packs them into a FAT image
//! via `mkfs.vfat` + `mcopy` (or `mmd`/`mcopy` from mtools) — verifiable on
//! any box with mtools, no guest required.

use std::path::{Path, PathBuf};
use std::process::Command;

use rotten_apple_manifest::Run;

/// Filesystem label cloud-init's NoCloud datasource looks for.
pub const SEED_LABEL: &str = "cidata";
/// Where the guest's run wrapper records the command's exit code — read by
/// the (future) exit-event relay.
pub const EXIT_PATH: &str = "/run/rotten-apple/run-exit";

/// Render the cloud-init `user-data` for a `[run]` section. Deterministic:
/// identical `Run` → identical bytes (env is a BTreeMap, so key order is
/// stable). The output is a `#cloud-config` document.
pub fn render_user_data(run: &Run) -> String {
    let user = run.user.as_deref().unwrap_or("ubuntu");
    // The command, shell-quoted into a single string for `su -c`. argv is a
    // list precisely so we control the quoting here rather than trusting a
    // caller's shell string.
    let cmd = shell_join(&run.command);
    let cwd = run.cwd.clone().unwrap_or_else(|| format!("/home/{user}"));

    // env exports, one per line, each value single-quoted.
    let mut exports = String::new();
    for (k, v) in &run.env {
        exports.push_str(&format!("export {}={}\n", shell_ident(k), sq(v)));
    }

    // The wrapper script. Runs as `user` via `su`, records the exit code.
    // Written by write_files so cloud-init drops it before runcmd fires.
    let script = format!(
        "#!/bin/sh\n\
         set -e\n\
         mkdir -p /run/rotten-apple\n\
         cd {cwd}\n\
         {exports}\
         set +e\n\
         {cmd}\n\
         echo $? > {exit_path}\n",
        cwd = sq(&cwd),
        exit_path = EXIT_PATH,
    );

    // runcmd invokes the wrapper as the run user. `su - <user> -c <script>`
    // gives it that user's login environment on top of our explicit exports.
    let mut out = String::new();
    out.push_str("#cloud-config\n");
    out.push_str("# rotten-apple run-manifest-at-create (tenant #1)\n");
    out.push_str("write_files:\n");
    out.push_str("  - path: /var/lib/rotten-apple/run.sh\n");
    out.push_str("    permissions: '0755'\n");
    out.push_str("    content: |\n");
    for line in script.lines() {
        out.push_str("      ");
        out.push_str(line);
        out.push('\n');
    }
    out.push_str("runcmd:\n");
    out.push_str(&format!(
        "  - [ su, '-', {user}, -c, /var/lib/rotten-apple/run.sh ]\n",
        user = user,
    ));
    out
}

/// Render `meta-data`. The `instance-id` MUST change when the run changes,
/// or cloud-init (which caches by instance-id) skips re-running on a
/// re-created domain — so we key it to the instance name plus a short hash
/// of the user-data.
pub fn render_meta_data(instance_name: &str, user_data: &str) -> String {
    let id = format!("{instance_name}-{}", short_hash(user_data));
    format!("instance-id: {id}\nlocal-hostname: {instance_name}\n")
}

/// Build the NoCloud seed image at `out_path` (a raw FAT image), returning
/// its path. Requires `mkfs.vfat` + mtools (`mmd`/`mcopy`), which the dom0
/// rootfs bundles for the guest-ESP work. The image is tiny (1 MiB) — it
/// holds two small text files.
pub fn build_seed(run: &Run, instance_name: &str, out_path: &Path) -> Result<PathBuf, SeedError> {
    let user_data = render_user_data(run);
    let meta_data = render_meta_data(instance_name, &user_data);

    // 1 MiB FAT image, labelled cidata.
    run_ok("dd", &[
        "if=/dev/zero",
        &format!("of={}", out_path.display()),
        "bs=1024",
        "count=1024",
        "status=none",
    ])?;
    run_ok("mkfs.vfat", &["-n", "CIDATA", &out_path.to_string_lossy()])?;

    // Stage the two files, then mcopy them in (mtools needs real files).
    let dir = out_path.with_extension("seed-stage");
    std::fs::create_dir_all(&dir).map_err(SeedError::Io)?;
    let ud = dir.join("user-data");
    let md = dir.join("meta-data");
    std::fs::write(&ud, &user_data).map_err(SeedError::Io)?;
    std::fs::write(&md, &meta_data).map_err(SeedError::Io)?;
    let img = out_path.to_string_lossy().to_string();
    run_ok("mcopy", &["-i", &img, &ud.to_string_lossy(), "::user-data"])?;
    run_ok("mcopy", &["-i", &img, &md.to_string_lossy(), "::meta-data"])?;
    let _ = std::fs::remove_dir_all(&dir);
    Ok(out_path.to_path_buf())
}

#[derive(Debug)]
pub enum SeedError {
    /// A build tool (`mkfs.vfat`, `mcopy`) failed or is absent.
    Tool(String),
    Io(std::io::Error),
}

impl std::fmt::Display for SeedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SeedError::Tool(s) => write!(f, "cloud-init seed tool: {s}"),
            SeedError::Io(e) => write!(f, "cloud-init seed io: {e}"),
        }
    }
}
impl std::error::Error for SeedError {}

fn run_ok(cmd: &str, args: &[&str]) -> Result<(), SeedError> {
    let out = Command::new(cmd)
        .args(args)
        .output()
        .map_err(|e| SeedError::Tool(format!("{cmd}: {e}")))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(SeedError::Tool(format!(
            "{cmd} exited {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

// --- shell quoting helpers (pure) ------------------------------------------

/// Single-quote a value for POSIX sh: wrap in `'…'`, and every embedded
/// single quote becomes `'\''`.
fn sq(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        if c == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

/// Join an argv list into a single shell-safe command string.
fn shell_join(argv: &[String]) -> String {
    argv.iter().map(|a| sq(a)).collect::<Vec<_>>().join(" ")
}

/// Sanitise an env var NAME to a shell identifier (defensive — a manifest
/// author shouldn't put junk here, but a bad name must not inject).
fn shell_ident(k: &str) -> String {
    k.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
        .collect()
}

/// Short deterministic hash (FNV-1a, hex) for the cloud-init instance-id.
/// Not security-sensitive — only needs to change when the run changes.
fn short_hash(s: &str) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{:016x}", h)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn run(command: &[&str]) -> Run {
        Run {
            command: command.iter().map(|s| s.to_string()).collect(),
            cwd: None,
            env: BTreeMap::new(),
            user: None,
            report_exit: true,
        }
    }

    #[test]
    fn user_data_is_a_cloud_config_running_the_command() {
        let ud = render_user_data(&run(&["python", "train.py"]));
        assert!(ud.starts_with("#cloud-config\n"));
        assert!(ud.contains("'python' 'train.py'"), "argv joined + quoted: {ud}");
        assert!(ud.contains("su"), "runs as a login user");
        assert!(ud.contains("/var/lib/rotten-apple/run.sh"));
        assert!(ud.contains(EXIT_PATH), "records exit code");
    }

    #[test]
    fn env_is_exported_in_deterministic_order() {
        let mut r = run(&["./go"]);
        r.env.insert("ZED".into(), "1".into());
        r.env.insert("ALPHA".into(), "two".into());
        let ud = render_user_data(&r);
        let a = ud.find("export ALPHA=").unwrap();
        let z = ud.find("export ZED=").unwrap();
        assert!(a < z, "BTreeMap order: ALPHA before ZED");
        assert!(ud.contains("export ALPHA='two'"));
    }

    #[test]
    fn identical_run_renders_identical_user_data() {
        // Anubis's byte-identical co-witness requirement.
        let mut a = run(&["x"]);
        a.env.insert("K".into(), "v".into());
        let mut b = run(&["x"]);
        b.env.insert("K".into(), "v".into());
        assert_eq!(render_user_data(&a), render_user_data(&b));
    }

    #[test]
    fn cwd_and_user_default_and_override() {
        let ud = render_user_data(&run(&["ls"]));
        assert!(ud.contains("cd '/home/ubuntu'"), "default cwd = run user home");
        assert!(ud.contains("su, '-', ubuntu"), "default user ubuntu");
        let mut r = run(&["ls"]);
        r.cwd = Some("/data/exp".into());
        r.user = Some("soundwave".into());
        let ud = render_user_data(&r);
        assert!(ud.contains("cd '/data/exp'"));
        assert!(ud.contains("su, '-', soundwave"));
        assert!(ud.contains("cd '/data/exp'") && !ud.contains("/home/soundwave"));
    }

    #[test]
    fn single_quotes_in_values_are_escaped() {
        let mut r = run(&["echo", "it's a test"]);
        r.env.insert("MSG".into(), "don't".into());
        let ud = render_user_data(&r);
        // POSIX '…'\''…' escaping — no unescaped inner quote breaks the string.
        assert!(ud.contains(r"'it'\''s a test'"), "arg quote escaped: {ud}");
        assert!(ud.contains(r"MSG='don'\''t'"), "env quote escaped: {ud}");
    }

    #[test]
    fn hostile_env_name_is_sanitised() {
        let mut r = run(&["go"]);
        r.env.insert("A; rm -rf /".into(), "x".into());
        let ud = render_user_data(&r);
        assert!(!ud.contains("rm -rf"), "injection via env name blocked: {ud}");
        assert!(ud.contains("export A__rm__rf__="));
    }

    #[test]
    fn meta_data_instance_id_changes_with_the_run() {
        let ud1 = render_user_data(&run(&["a"]));
        let ud2 = render_user_data(&run(&["b"]));
        let md1 = render_meta_data("exp", &ud1);
        let md2 = render_meta_data("exp", &ud2);
        assert_ne!(md1, md2, "different run → different instance-id → cloud-init re-runs");
        assert!(md1.contains("local-hostname: exp"));
        // Same run → same id (idempotent re-create doesn't force a re-run).
        assert_eq!(md1, render_meta_data("exp", &render_user_data(&run(&["a"]))));
    }

    #[test]
    fn build_seed_produces_a_readable_cidata_image() {
        // Integration: needs mkfs.vfat + mtools. Skip cleanly if absent
        // (a minimal CI box), like the signing crate's ssh-keygen tests.
        if !have("mkfs.vfat") || !have("mcopy") {
            return;
        }
        let td = tempfile::tempdir().unwrap();
        let img = td.path().join("cidata.img");
        let r = run(&["python", "train.py", "--fp16"]);
        build_seed(&r, "sw-eval", &img).expect("build seed");
        assert!(img.is_file());
        // Read user-data back out of the image and confirm the command is in it.
        let out = Command::new("mtype")
            .args(["-i", &img.to_string_lossy(), "::user-data"])
            .output()
            .expect("mtype");
        if out.status.success() {
            let ud = String::from_utf8_lossy(&out.stdout);
            assert!(ud.contains("train.py"), "seed carries the command");
        }
    }

    fn have(tool: &str) -> bool {
        Command::new(tool).arg("--help").output().is_ok()
    }
}
