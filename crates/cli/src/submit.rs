//! `rotten-apple submit` — the guest side of build-from-inside (#20).
//!
//! Runs INSIDE the user-desktop guest. Packages a set of boot assets into
//! the outbox vdisk with the exact protocol dom0's scan expects — assets +
//! `SHA256SUMS` + `KIND`, everything fsynced, `COMMIT` written LAST — so a
//! torn submission is structurally impossible to ingest. dom0's cockpit
//! then scans ([S]), the operator reviews and authorizes with a signature,
//! and the candidate promotes to the live ESP. The guest never touches the
//! live path, never signs, and cleans up its own outbox.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use rotten_apple_staging::{candidate_id, write_sums, COMMIT, KIND, OUTBOX_CANDIDATES, SIG, SUMS};

/// dom0's own pending area — the single source of truth for a candidate
/// awaiting authorization, whether it arrived via the (dormant) outbox
/// scan or the push transport below. Referenced from the cockpit crate
/// rather than duplicated, so the two sides of this seam can never skew.
use rotten_apple_cockpit::staging_panel::PENDING_ROOT;

/// Where the guest's udev names the outbox filesystem (mkfs.ext4 -L).
const OUTBOX_BY_LABEL: &str = "/dev/disk/by-label/ra-outbox";
const OUTBOX_MARKER: &str = ".rotten-apple-outbox";
const MNT: &str = "/run/rotten-apple/outbox";

// ---------------------------------------------------------------------------
// The push transport (operator ruling 943edd00) — the DEFAULT since this
// change, replacing the outbox as the everyday path.
//
// THE BUG this replaces: the guest wrote candidates into a shared
// outbox.img via its xen-blkback vdisk, and dom0 read that SAME file
// through a loop device — two block layers over one file, incoherent by
// construction. This cycle it surfaced as dom0 reading a corrupted
// initrd (e169fa76) for a candidate that was correctly built and signed
// (1cc512), so promote refused on a hash mismatch that had nothing to do
// with the actual bytes anyone built. Cache-flushing or re-attaching the
// loop device can't fix it while both sides hold the file open.
//
// THE FIX: eliminate the shared block device. The guest PUSHES the
// candidate to dom0 over ssh; dom0 is the single writer of its own
// pending area, and the whole bug CLASS is gone, not papered over.
// dom0's cockpit needs no change at all — its `auto_pass` already
// authorizes any signed candidate it finds via `list_pending`, regardless
// of how the bytes arrived (that's what lets this bootstrap on the very
// first reboot after this ships).

/// dom0's address on the guest bridge — reachable for usbip (the YubiKey
/// export) and, since this ruling, for the push transport too.
const DOM0_HOST: &str = "10.42.0.1";

/// SSH options fixed by the transport ruling: dom0's host key REGENERATES
/// every boot (it's RAM-rooted — no persistent identity across boots), so
/// checking or pinning it is actively wrong, not merely inconvenient. A
/// fresh boot's genuinely different key must never be treated as a MITM.
/// `ConnectTimeout` keeps a dom0 that's mid-reboot from hanging the caller.
const SSH_OPTS: &[&str] = &[
    "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
    "-o", "ConnectTimeout=5",
];

/// Resolve the local scratch base for the push transport — must be
/// somewhere the INVOKING USER can write, since submit/seal run as the
/// plain user (not sudo — the ssh key pushing to dom0 is theirs, not
/// root's). A bare `/run/rotten-apple/...` path 403's on first use:
/// `/run/rotten-apple` is root-owned (drwxr-xr-x root root), so `mkdir`
/// under it as a plain user fails "Permission denied (os error 13)" —
/// the operator's actual hit, live-testing this transport.
///
/// Preferred: `$XDG_RUNTIME_DIR` (the correct per-user runtime tmpfs, e.g.
/// `/run/user/1000` — owned BY that user) joined with `rotten-apple/push`.
/// Falls back to `std::env::temp_dir()` (`/tmp`) joined with a
/// uid-suffixed subdir, so two users sharing one box's `/tmp` (which has
/// no per-user isolation the way `/run/user/<uid>` does) can't collide
/// and can't squat on each other's scratch.
///
/// Pure over its inputs so the resolution logic is testable without
/// mutating process-global env state; [`push_scratch_root`] is the live
/// call site that actually reads the environment.
fn resolve_push_scratch_base(xdg_runtime_dir: Option<&str>, uid: u32) -> PathBuf {
    match xdg_runtime_dir {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir).join("rotten-apple/push"),
        _ => std::env::temp_dir().join(format!("rotten-apple-push-{uid}")),
    }
}

/// The live scratch base — never root-owned, never needs a privileged
/// mkdir: whichever branch [`resolve_push_scratch_base`] picks resolves
/// to a path the invoking user already owns (or a fresh subdir under one
/// they own), so plain `create_dir_all` at the call sites below is always
/// sufficient. No root/sudo step, ever, for the push path.
fn push_scratch_root() -> PathBuf {
    let xdg = std::env::var("XDG_RUNTIME_DIR").ok();
    resolve_push_scratch_base(xdg.as_deref(), unsafe { libc::getuid() })
}

/// The full `ssh <opts> root@<dom0> <remote_cmd>` argv — pure, so the exact
/// invocation (option order, destination, the one command argument) is
/// asserted without a live dom0. `remote_cmd` is ONE argv element:
/// dropbear's sshd hands it to the remote shell verbatim (`/bin/sh -c
/// '<remote_cmd>'`), so nothing here is word-split on this side.
fn ssh_argv(remote_cmd: &str) -> Vec<String> {
    let mut v: Vec<String> = SSH_OPTS.iter().map(|s| s.to_string()).collect();
    v.push(format!("root@{DOM0_HOST}"));
    v.push(remote_cmd.to_string());
    v
}

/// Single-quote `s` for a POSIX shell, escaping embedded quotes the usual
/// way (`'\''`). Every remote command below is built through this, even
/// though most of what it quotes (hex candidate ids, our own fixed paths)
/// isn't attacker-controlled — a candidate `kind`, though, IS a free-form
/// CLI argument (`daemon:orchestratord` and friends), so quoting it
/// properly here is cheap insurance, not paranoia.
fn shq(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// `mkdir -p <dir>` as a remote command string.
fn mkdir_p_cmd(dir: &str) -> String {
    format!("mkdir -p {}", shq(dir))
}

/// `cat > <path>` — the ONLY way bytes reach dom0 (verified against the
/// live dom0 for this ruling): its busybox dropbear has no sftp-server, so
/// `scp`/`sftp` fail outright ("/usr/lib/sftp-server: No such file or
/// directory"); a plain shell redirect fed over the ssh session's stdin is
/// what actually works.
fn push_file_cmd(path: &str) -> String {
    format!("cat > {}", shq(path))
}

/// `cat <path>` — read a small remote file's bytes back. Used to fetch a
/// pending candidate's `SHA256SUMS` for signing: it's a few hundred bytes,
/// and the incoherency the push transport fixes only ever hit the BIG
/// asset (the 143M initrd), never a manifest this size.
fn cat_cmd(path: &str) -> String {
    format!("cat {}", shq(path))
}

/// `touch <path>` — the `.staged` completeness marker, always pushed LAST
/// so dom0 never observes a half-pushed candidate. dom0's own
/// `Staging::stage` fast path and this crate's push flow both trust this
/// marker's presence as "every byte is here."
fn touch_cmd(path: &str) -> String {
    format!("touch {}", shq(path))
}

/// One remote shell loop that reaps every OTHER pending candidate of the
/// SAME kind as `keep_id` — the single-candidate-per-KIND invariant
/// (operator ruling 04b2b477), enforced from the push side too. A pushed
/// candidate never runs through `Staging::stage()` (dom0's own reap lives
/// there, added the same ruling's cycle) — it's written directly into
/// pending — so without this, the push transport would quietly reopen the
/// ESP-fill bug that reap was built to close. One ssh call: an empty or
/// no-match glob is a silent no-op under a POSIX shell without nullglob
/// (the literal, unmatched glob token fails every `-f`/`=` test inside the
/// loop), so an empty pending area needs no special-casing here.
fn reap_other_kind_cmd(pending_root: &str, keep_id: &str, kind: &str) -> String {
    format!(
        "for d in {root}/*/; do \
cid=$(basename \"$d\"); \
if [ \"$cid\" != {keep} ] && [ -f \"$d/KIND\" ] && \
[ \"$(cat \"$d/KIND\" 2>/dev/null)\" = {kind} ]; then rm -rf \"$d\"; fi; \
done",
        root = pending_root,
        keep = shq(keep_id),
        kind = shq(kind),
    )
}

/// One remote shell loop listing (one candidate id per line) every pending
/// candidate that is fully staged but not yet signed — exactly what
/// `seal`'s zero-arg discovery needs, and the same condition the cockpit's
/// [S] panel already renders as "awaiting signature" (`!has_sig`).
fn list_awaiting_signature_cmd(pending_root: &str) -> String {
    format!(
        "for d in {root}/*/; do \
if [ -f \"$d/.staged\" ] && [ ! -f \"$d/{sig}\" ]; then basename \"$d\"; fi; \
done",
        root = pending_root,
        sig = SIG,
    )
}

/// Run a remote command over the push transport's ssh, ignoring stdout —
/// for `mkdir`/`touch`/the reap, where only success/failure matters. NOT
/// unit-testable here (needs a live dom0); `ssh_argv` above carries the
/// tested part of this (the exact invocation), and the shell scripts
/// these commands run are tested directly against a local fake tree.
fn ssh_run(remote_cmd: &str) -> Result<(), String> {
    let out = Command::new("ssh")
        .args(ssh_argv(remote_cmd))
        .output()
        .map_err(|e| format!("spawn ssh: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "ssh root@{DOM0_HOST} {remote_cmd:?}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

/// Run a remote command and capture its stdout as text — for `cat`
/// (fetching SUMS) and the discovery one-liner (its output is a list of
/// ids). NOT unit-testable here; see [`ssh_run`].
fn ssh_capture(remote_cmd: &str) -> Result<String, String> {
    let out = Command::new("ssh")
        .args(ssh_argv(remote_cmd))
        .output()
        .map_err(|e| format!("spawn ssh: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "ssh root@{DOM0_HOST} {remote_cmd:?}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Stream `local`'s bytes to `remote_path` on dom0 — `cat > file` with
/// `local` as the ssh child's stdin. This is THE transport primitive: no
/// scp/sftp (dom0's dropbear has neither), so every push in this module
/// reduces to this. NOT unit-testable here (needs a live dom0); Ra
/// integration-tests this against the real dom0 before the operator
/// relies on it.
fn ssh_push_file(local: &Path, remote_path: &str) -> Result<(), String> {
    let f = std::fs::File::open(local).map_err(|e| format!("open {}: {e}", local.display()))?;
    let out = Command::new("ssh")
        .args(ssh_argv(&push_file_cmd(remote_path)))
        .stdin(Stdio::from(f))
        .output()
        .map_err(|e| format!("spawn ssh: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "push {} -> {remote_path}: {}",
            local.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

/// Assemble a candidate's files — the validated flat-named assets, plus
/// the `SHA256SUMS`/`KIND` manifest pair — into `dir`, wholesale-replacing
/// anything already there under that name (mirrors the outbox flow's own
/// "same label resubmits: replace wholesale" rule). Returns the
/// `SHA256SUMS` content, from which [`candidate_id`] derives the id dom0
/// will use for the SAME bytes (`Staging::stage` hashes the identical
/// manifest) — the two sides never need to agree out of band.
fn assemble_candidate_dir(
    dir: &Path,
    assets: &[PathBuf],
    names: &[String],
    kind: &str,
) -> Result<String, String> {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    for (a, name) in assets.iter().zip(names) {
        std::fs::copy(a, dir.join(name)).map_err(|e| format!("copy {}: {e}", a.display()))?;
    }
    let sums = write_sums(dir).map_err(|e| format!("hash assets: {e}"))?;
    std::fs::write(dir.join(KIND), kind).map_err(|e| format!("write KIND: {e}"))?;
    Ok(sums)
}

/// The default transport since ruling 943edd00 — see the module-level
/// note above for the bug it replaces. Assembles the candidate locally,
/// pushes assets + manifest + the `.staged` marker (in that order — dom0
/// must never observe a half-pushed candidate), then reaps any superseded
/// same-kind sibling on dom0's side (the invariant `Staging::stage` would
/// have enforced if this had gone through the outbox instead).
///
/// Runs as the plain invoking user — see [`cmd_submit`]'s geteuid guard —
/// because the operator's `~/.ssh` key (via their agent) is what's
/// authorized for `root@dom0`; under sudo, `$HOME` becomes `/root` and
/// that key is unreachable.
fn submit_push(
    assets: &[PathBuf],
    names: &[String],
    kind: &str,
    label: Option<String>,
    sig: Option<PathBuf>,
    clean: bool,
) -> ExitCode {
    let scratch_root = push_scratch_root();
    if clean {
        match std::fs::remove_dir_all(&scratch_root) {
            Ok(()) => println!("cleaned local push scratch ({})", scratch_root.display()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => eprintln!("submit: clean {}: {e}", scratch_root.display()),
        }
        println!(
            "note: --clean only clears THIS guest's local scratch — dom0's \
             single-candidate-per-kind reap (below, after every push) is what \
             actually supersedes anything already pending there."
        );
        if assets.is_empty() {
            return ExitCode::SUCCESS;
        }
    }

    let label = label.unwrap_or_else(|| kind.to_string());
    let dir = scratch_root.join(&label);
    let sums = match assemble_candidate_dir(&dir, assets, names, kind) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("submit: {e}");
            return ExitCode::from(2);
        }
    };
    let id = candidate_id(&sums);
    let remote_dir = format!("{PENDING_ROOT}/{id}");

    println!("==> pushing candidate {id} ({kind}, {} asset(s)) to root@{DOM0_HOST}", names.len());
    if let Err(e) = ssh_run(&mkdir_p_cmd(&remote_dir)) {
        eprintln!("submit: {e}");
        return ExitCode::from(2);
    }
    // Order: assets, then the manifest pair, then the completeness marker
    // LAST — dom0 must never be able to observe a half-pushed candidate.
    for name in names {
        let remote = format!("{remote_dir}/{name}");
        if let Err(e) = ssh_push_file(&dir.join(name), &remote) {
            eprintln!("submit: {e}");
            return ExitCode::from(2);
        }
    }
    for manifest in [SUMS, KIND] {
        let remote = format!("{remote_dir}/{manifest}");
        if let Err(e) = ssh_push_file(&dir.join(manifest), &remote) {
            eprintln!("submit: {e}");
            return ExitCode::from(2);
        }
    }
    if let Err(e) = ssh_run(&touch_cmd(&format!("{remote_dir}/.staged"))) {
        eprintln!("submit: {e}");
        return ExitCode::from(2);
    }
    // A pre-made signature is the rare/manual path (normally `seal` pushes
    // it separately, afterward) — pushed LAST of all so nothing on dom0
    // ever looks authorizable (has_sig=true) before every other byte has
    // actually landed.
    if let Some(sig_path) = &sig {
        let remote = format!("{remote_dir}/{SIG}");
        if let Err(e) = ssh_push_file(sig_path, &remote) {
            eprintln!("submit: {e}");
            return ExitCode::from(2);
        }
    }

    if let Err(e) = ssh_run(&reap_other_kind_cmd(PENDING_ROOT, &id, kind)) {
        // Best-effort: a failed reap means a fuller ESP later, not a
        // broken promote now — worth saying, not worth failing over.
        eprintln!("submit: reap of superseded {kind} candidate(s) failed (non-fatal): {e}");
    }

    println!();
    println!("pushed: {remote_dir}/ ({} asset(s))", names.len());
    println!("candidate id: {id}");
    print!("{sums}");
    if sig.is_some() {
        println!("signature: included — dom0's auto_pass verifies and promotes within ~20s.");
    } else {
        println!();
        println!("no signature yet. One rune finishes it:");
        println!("  rotten-apple seal        # PIN + touch; signs, then pushes the signature");
        println!("dom0's auto_pass then verifies and promotes within ~20s.");
        println!("(Manual fallback: sign SHA256SUMS under rotten-apple-stage and push it");
        println!(" yourself: ssh <opts> root@{DOM0_HOST} 'cat > {remote_dir}/{SIG}' < the .sig,");
        println!(" or at the cockpit press [S] then [a].)");
    }
    let _ = std::io::stdout().flush();
    ExitCode::SUCCESS
}

pub fn cmd_submit(
    assets: Vec<PathBuf>,
    kind: String,
    label: Option<String>,
    device: Option<PathBuf>,
    sig: Option<PathBuf>,
    clean: bool,
    via_outbox: bool,
) -> ExitCode {
    if assets.is_empty() && !clean {
        eprintln!("submit: nothing to do — pass asset files, or --clean.");
        return ExitCode::from(2);
    }
    // Validate names before touching anything: flat basenames, no
    // bookkeeping collisions (mirrors dom0's ingest rules — better to be
    // refused here than staged-and-rejected there). Shared by both
    // transports.
    let mut names: Vec<String> = Vec::new();
    for a in &assets {
        if !a.is_file() {
            eprintln!("submit: not a file: {}", a.display());
            return ExitCode::from(2);
        }
        let name = match a.file_name().and_then(|n| n.to_str()) {
            Some(n) => n.to_string(),
            None => {
                eprintln!("submit: unusable file name: {}", a.display());
                return ExitCode::from(2);
            }
        };
        if name.starts_with('.') || [SUMS, SIG, KIND, COMMIT].contains(&name.as_str()) {
            eprintln!("submit: asset name not allowed: {name}");
            return ExitCode::from(2);
        }
        if let Err(e) = check_asset_name_for_kind(&kind, &name) {
            eprintln!("submit: {e}");
            return ExitCode::from(2);
        }
        if names.contains(&name) {
            eprintln!("submit: duplicate asset basename: {name}");
            return ExitCode::from(2);
        }
        names.push(name);
    }

    if via_outbox {
        // The dormant fallback (ruling 943edd00 retired this as the
        // default, but did not delete it): the shared outbox.img block
        // device is exactly the incoherency that ruling fixes — two block
        // layers over one file, which this cycle read back a corrupted
        // initrd for a correctly-built+signed candidate. Opt-in only.
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("submit: --via-outbox mounts the outbox — run with sudo.");
            return ExitCode::from(2);
        }
        let device = device.unwrap_or_else(|| PathBuf::from(OUTBOX_BY_LABEL));
        if let Err(e) = mount_outbox_rw(&device) {
            eprintln!("submit: {e}");
            return ExitCode::from(2);
        }
        // From here on, always unmount on the way out.
        let code = submit_mounted(&assets, &names, &kind, label, sig, clean);
        umount_outbox();
        return code;
    }

    // Default since ruling 943edd00: push straight into dom0's own
    // pending over ssh — no shared block device, dom0 is the single
    // writer of its own state. Must run as the plain user: the
    // operator's ~/.ssh key (via their agent) is what's authorized for
    // root@dom0, and sudo's $HOME=/root can't reach it.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("submit: run WITHOUT sudo — the push goes over YOUR ssh key");
        eprintln!("(via your agent); root's $HOME has none. Pass --via-outbox");
        eprintln!("if you specifically need the old mount-based path.");
        return ExitCode::from(2);
    }
    submit_push(&assets, &names, &kind, label, sig, clean)
}

/// Mount the outbox device rw at [`MNT`]. The error text explains the
/// most common cause (not inside the guest / pre-#20 lift).
fn mount_outbox_rw(device: &Path) -> Result<(), String> {
    if !device.exists() {
        return Err(format!(
            "outbox device not found at {}.\n\
             Are you inside the rotten-apple guest, with the outbox disk\n\
             attached? (dom0 binds <esp>/rotten-apple/outbox.img and the\n\
             manifest hands it to this guest; a lift older than #20 has\n\
             no outbox — re-lift first.) Override with --device.",
            device.display()
        ));
    }
    std::fs::create_dir_all(MNT).map_err(|e| format!("mkdir {MNT}: {e}"))?;
    let mounted = Command::new("mount")
        .arg(device)
        .arg(MNT)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !mounted {
        return Err(format!("mount {} at {MNT} failed.", device.display()));
    }
    Ok(())
}

fn umount_outbox() {
    let _ = Command::new("umount").arg(MNT).output();
}

fn submit_mounted(
    assets: &[PathBuf],
    names: &[String],
    kind: &str,
    label: Option<String>,
    sig: Option<PathBuf>,
    clean: bool,
) -> ExitCode {
    let root = Path::new(MNT);
    if !root.join(OUTBOX_MARKER).is_file() {
        eprintln!("submit: mounted filesystem carries no outbox marker — refusing.");
        return ExitCode::from(2);
    }
    let candidates = root.join(OUTBOX_CANDIDATES);

    if clean {
        if let Ok(rd) = std::fs::read_dir(&candidates) {
            for ent in rd.flatten() {
                if ent.path().is_dir() {
                    match std::fs::remove_dir_all(ent.path()) {
                        Ok(()) => println!("cleaned: {}", ent.file_name().to_string_lossy()),
                        Err(e) => eprintln!(
                            "submit: clean {}: {e}",
                            ent.file_name().to_string_lossy()
                        ),
                    }
                }
            }
        }
        if assets.is_empty() {
            return ExitCode::SUCCESS;
        }
    }

    let label = label.unwrap_or_else(|| kind.to_string());
    let dir = candidates.join(&label);
    // Same label resubmits: replace wholesale — never merge into a
    // half-old candidate.
    let _ = std::fs::remove_dir_all(&dir);
    if let Err(e) = std::fs::create_dir_all(&dir) {
        eprintln!("submit: mkdir {}: {e}", dir.display());
        return ExitCode::from(2);
    }

    for (a, name) in assets.iter().zip(names) {
        if let Err(e) = std::fs::copy(a, dir.join(name)) {
            eprintln!("submit: copy {}: {e}", a.display());
            return ExitCode::from(2);
        }
    }
    let sums = match write_sums(&dir) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("submit: hash assets: {e}");
            return ExitCode::from(2);
        }
    };
    if let Err(e) = std::fs::write(dir.join(KIND), kind) {
        eprintln!("submit: write KIND: {e}");
        return ExitCode::from(2);
    }
    if let Some(s) = &sig
        && let Err(e) = std::fs::copy(s, dir.join(SIG))
    {
        eprintln!("submit: copy signature {}: {e}", s.display());
        return ExitCode::from(2);
    }

    // The ordering that makes torn submissions unreadable: every byte on
    // disk BEFORE the COMMIT marker exists.
    if let Err(e) = sync_dir_tree(&dir) {
        eprintln!("submit: fsync candidate: {e}");
        return ExitCode::from(2);
    }
    if let Err(e) = std::fs::write(dir.join(COMMIT), b"") {
        eprintln!("submit: write COMMIT: {e}");
        return ExitCode::from(2);
    }
    if let Err(e) = sync_dir_tree(&dir) {
        eprintln!("submit: fsync COMMIT: {e}");
        return ExitCode::from(2);
    }

    let id = candidate_id(&sums);
    println!();
    println!("submitted: candidates/{label} ({kind}, {} asset(s))", names.len());
    println!("candidate id at the cockpit: {id}");
    print!("{sums}");
    if sig.is_some() {
        println!("signature: included (SHA256SUMS.sig rides with the candidate)");
        println!("dom0 verifies and promotes it on its next outbox scan.");
    } else {
        println!();
        println!("no signature yet. One rune finishes it:");
        println!("  sudo rotten-apple seal        # PIN + touch; signs in place");
        println!("dom0 then verifies and promotes on its next outbox scan.");
        println!("(Manual fallback: sign SHA256SUMS under rotten-apple-stage and");
        println!(" deliver it to /esp/rotten-apple/pending/{id}/,");
        println!(" or at the cockpit press [S] then [a].)");
    }
    let _ = std::io::stdout().flush();
    ExitCode::SUCCESS
}

/// `rotten-apple seal` — the mudra-shaped signer for dev-from-inside.
///
/// Signs a candidate's SHA256SUMS with the master key under the
/// rotten-apple-stage namespace, producing SHA256SUMS.sig. Delegates the
/// crypto to the signing crate's seal (which shells to ssh-keygen -Y sign
/// against the FIDO2-resident key) — this function is only resolution,
/// the touch prompt, and next-step guidance.
///
/// TWO modes:
/// - **zero-arg** (the console flow, one rune): find the committed
///   candidate in the outbox, sign its SHA256SUMS IN PLACE, fsync. The
///   signature rides the candidate; dom0's next scan verifies and
///   promotes. Needs sudo for the mount — key discovery still resolves
///   the INVOKING user's home, not root's.
/// - **explicit path**: sign that file, then courier the .sig yourself
///   (the mudra-desk / bare-metal case).
pub fn cmd_seal(
    sums: Option<PathBuf>,
    namespace: String,
    key: Option<PathBuf>,
    key_number: Option<u32>,
    label: Option<String>,
    via_outbox: bool,
) -> ExitCode {
    // Key handle: --key, else -n <number>, else MUDRA_SIGN_KEY (parity
    // with the mudra desk), else the canonical fleet home's first handle.
    // `invoker_key_home` resolves for the human who typed sudo when we
    // ARE under sudo (the --via-outbox path still needs the mount), but
    // since ruling 943edd00 the plain, non-sudo $HOME is the primary
    // case — this logic already covers both without change.
    let key_handle = key
        .or_else(|| {
            key_number.map(|n| rotten_apple_signing::enroll::key_path(&invoker_key_home(), n))
        })
        .or_else(|| std::env::var_os("MUDRA_SIGN_KEY").map(PathBuf::from))
        .unwrap_or_else(|| {
            invoker_key_home().join(format!("{}_1", rotten_apple_signing::enroll::KEY_STEM))
        });
    if !key_handle.is_file() {
        eprintln!("seal: signing key not found at {}.", key_handle.display());
        eprintln!("This machine cannot reach the master key. Either:");
        eprintln!("  - run seal where the key lives (bare metal, or the guest");
        eprintln!("    once dom0 usbip-exports the YubiKey), or");
        eprintln!("  - pass -n <enrolled number> / --key <handle> / set MUDRA_SIGN_KEY.");
        return ExitCode::from(2);
    }

    match sums {
        Some(path) => {
            if !path.is_file() {
                eprintln!("seal: no such file: {}", path.display());
                eprintln!("Pass the SHA256SUMS a `submit` (or `build-dom0`) produced,");
                eprintln!("or pass nothing to seal the candidate waiting on dom0.");
                return ExitCode::from(2);
            }
            match sign_one(&path, &namespace, &key_handle) {
                Ok(sig) => {
                    println!();
                    println!("sealed: {}", sig.display());
                    println!("Now get it to dom0's pending candidate:");
                    println!("  rotten-apple submit <assets…> --sig {}", sig.display());
                    println!("(or push just the .sig yourself: ssh <opts> root@{DOM0_HOST}");
                    println!(" 'cat > {PENDING_ROOT}/<id>/{SIG}' < {}.)", sig.display());
                    ExitCode::SUCCESS
                }
                Err(code) => code,
            }
        }
        None if via_outbox => seal_outbox_candidate(&namespace, &key_handle, label),
        None => seal_dom0_pending(&namespace, &key_handle, label),
    }
}

/// The default zero-arg flow since ruling 943edd00: no outbox mount —
/// find the pending candidate directly ON DOM0 over ssh, fetch its
/// `SHA256SUMS` (a few hundred bytes; the transport bug this replaces
/// only ever hit the big asset), sign it locally, push just the
/// signature back. dom0's running cockpit needs no change at all: its
/// `auto_pass` already authorizes any signed pending candidate it finds
/// via `list_pending`, which is exactly what lets this bootstrap on the
/// very first reboot after this ships.
///
/// `label`, here, disambiguates by CANDIDATE ID (dom0 names pending dirs
/// by content hash, not by a submitter-chosen label — there is no outbox
/// "label" concept once the outbox is out of the picture).
fn seal_dom0_pending(namespace: &str, key_handle: &Path, label: Option<String>) -> ExitCode {
    if let Err(e) = ensure_key_attached() {
        eprintln!("seal: {e}");
        return ExitCode::from(2);
    }

    let id = match label {
        Some(id) => id,
        None => {
            let listing = match ssh_capture(&list_awaiting_signature_cmd(PENDING_ROOT)) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("seal: {e}");
                    return ExitCode::from(2);
                }
            };
            let ids: Vec<&str> =
                listing.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
            match ids.len() {
                0 => {
                    eprintln!("seal: no pending candidate on dom0 is staged and unsigned.");
                    eprintln!("Push one first: rotten-apple submit <assets…>");
                    return ExitCode::from(2);
                }
                1 => ids[0].to_string(),
                n => {
                    eprintln!("seal: {n} candidates on dom0 await a signature — pick one with --label:");
                    for id in &ids {
                        eprintln!("  - {id}");
                    }
                    return ExitCode::from(2);
                }
            }
        }
    };

    let remote_sums = format!("{PENDING_ROOT}/{id}/{SUMS}");
    let sums = match ssh_capture(&cat_cmd(&remote_sums)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("seal: fetch {remote_sums}: {e}");
            return ExitCode::from(2);
        }
    };
    if sums.trim().is_empty() {
        eprintln!("seal: {remote_sums} came back empty — no such pending candidate on dom0?");
        return ExitCode::from(2);
    }
    println!("==> candidate {id}");
    print!("{sums}");

    let scratch = push_scratch_root().join(format!("seal-{id}"));
    if let Err(e) = std::fs::create_dir_all(&scratch) {
        eprintln!("seal: mkdir {}: {e}", scratch.display());
        return ExitCode::from(2);
    }
    let local_sums = scratch.join(SUMS);
    if let Err(e) = std::fs::write(&local_sums, &sums) {
        eprintln!("seal: write {}: {e}", local_sums.display());
        return ExitCode::from(2);
    }

    let sig_path = match sign_one(&local_sums, namespace, key_handle) {
        Ok(p) => p,
        Err(code) => return code,
    };

    let remote_sig = format!("{PENDING_ROOT}/{id}/{SIG}");
    if let Err(e) = ssh_push_file(&sig_path, &remote_sig) {
        eprintln!("seal: {e}");
        return ExitCode::from(2);
    }
    let _ = std::fs::remove_dir_all(&scratch);

    println!();
    println!("sealed + pushed: the signature is at {remote_sig}.");
    println!("dom0's cockpit (auto_pass) verifies and promotes it within ~20s —");
    println!("the status band announces the promote; reboot when ready.");
    println!("(On a dom0 older than this feature: [S] rescan → [a] authorize.)");
    ExitCode::SUCCESS
}

/// The zero-arg flow: mount the outbox, find THE committed candidate,
/// sign its SHA256SUMS where it lies, fsync, unmount. One command, one
/// touch — everything else about the old flow (copying sums out,
/// resubmitting with --sig) existed only because seal couldn't reach the
/// outbox itself.
fn seal_outbox_candidate(
    namespace: &str,
    key_handle: &Path,
    label: Option<String>,
) -> ExitCode {
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("seal: reaching the outbox needs the mount — run: sudo rotten-apple seal");
        return ExitCode::from(2);
    }
    // The key first, the mount second: fail before touching the outbox
    // when there is nothing to sign WITH.
    if let Err(e) = ensure_key_attached() {
        eprintln!("seal: {e}");
        return ExitCode::from(2);
    }
    let device = PathBuf::from(OUTBOX_BY_LABEL);
    if let Err(e) = mount_outbox_rw(&device) {
        eprintln!("seal: {e}");
        return ExitCode::from(2);
    }
    let code = seal_mounted(namespace, key_handle, label);
    umount_outbox();
    code
}

/// dom0's usbipd, reachable on the guest bridge.
const DOM0_USBIP_HOST: &str = "10.42.0.1";

/// Make the master key reachable before signing. The guest sees no USB
/// except what dom0 lends it: if no Yubico device is visible, attach one
/// from dom0's usbip exports. dom0's usb-key-export watcher keeps any
/// plugged key exported WHEREVER it lands — busids are discovered fresh
/// on both sides, never remembered (the operator moving the key twice on
/// 2026-07-20 is why nothing here may hardcode a location).
fn ensure_key_attached() -> Result<(), String> {
    if guest_sees_yubico() {
        return Ok(());
    }
    let _ = Command::new("modprobe").arg("vhci-hcd").output();
    let list = Command::new("usbip")
        .args(["list", "-r", DOM0_USBIP_HOST])
        .output()
        .map_err(|e| format!("spawn usbip: {e} (is linux-tools installed?)"))?;
    let text = String::from_utf8_lossy(&list.stdout).into_owned();
    let busids = parse_exported_yubico_busids(&text);
    if busids.is_empty() {
        return Err(format!(
            "no YubiKey visible in the guest, and dom0 ({DOM0_USBIP_HOST}) \
             exports none.\nIs a key plugged in? A dom0 with the usb-key-export \
             watcher exports it\nautomatically wherever it lands; on an older \
             dom0, bind it by hand:\n  ssh root@{DOM0_USBIP_HOST} \
             \"usbip bind -b <busid of the 1050:* device>\""
        ));
    }
    for b in &busids {
        let _ = Command::new("usbip")
            .args(["attach", "-r", DOM0_USBIP_HOST, "-b", b])
            .output();
    }
    // Enumeration and the hidraw nodes take a beat.
    for _ in 0..10 {
        if guest_sees_yubico() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    if !guest_sees_yubico() {
        return Err("attached dom0's exported key but it never enumerated — \
                    check dmesg for vhci_hcd errors"
            .into());
    }
    grant_hidraw_to_invoker();
    println!("    (YubiKey attached from dom0: {})", busids.join(", "));
    Ok(())
}

fn guest_sees_yubico() -> bool {
    std::fs::read_dir("/sys/bus/usb/devices")
        .map(|rd| {
            rd.flatten().any(|e| {
                std::fs::read_to_string(e.path().join("idVendor"))
                    .is_ok_and(|v| v.trim() == "1050")
            })
        })
        .unwrap_or(false)
}

/// Busids of Yubico devices in `usbip list -r` output. The line shape:
/// `        1-3: Yubico.com : unknown product (1050:0402)`
fn parse_exported_yubico_busids(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        if !line.contains("(1050:") {
            continue;
        }
        if let Some((busid, _)) = line.trim_start().split_once(':') {
            let b = busid.trim();
            if !b.is_empty()
                && b.chars().all(|c| c.is_ascii_digit() || c == '-' || c == '.')
            {
                out.push(b.to_string());
            }
        }
    }
    out
}

/// FIDO access for the human: logind grants uaccess only to graphical
/// seats, and the operator's session may be a console — ACL the hidraw
/// nodes to the invoking user. (The durable fix is a udev rule; this
/// keeps one rune one rune.)
fn grant_hidraw_to_invoker() {
    let Some(user) = std::env::var_os("SUDO_USER") else {
        return;
    };
    let Ok(rd) = std::fs::read_dir("/dev") else {
        return;
    };
    for e in rd.flatten() {
        if e.file_name().to_string_lossy().starts_with("hidraw") {
            let _ = Command::new("setfacl")
                .arg("-m")
                .arg(format!("u:{}:rw", user.to_string_lossy()))
                .arg(e.path())
                .output();
        }
    }
}

fn seal_mounted(namespace: &str, key_handle: &Path, label: Option<String>) -> ExitCode {
    let root = Path::new(MNT);
    if !root.join(OUTBOX_MARKER).is_file() {
        eprintln!("seal: mounted filesystem carries no outbox marker — refusing.");
        return ExitCode::from(2);
    }
    let committed = find_committed_candidates(root);
    let dir = match (committed.len(), &label) {
        (0, _) => {
            eprintln!("seal: no committed candidate in the outbox.");
            eprintln!("Build and submit one first (build-dom0 prints the exact runes).");
            return ExitCode::from(2);
        }
        (_, Some(want)) => match committed.iter().find(|(l, _)| l == want) {
            Some((_, d)) => d.clone(),
            None => {
                eprintln!("seal: no committed candidate labelled {want:?}. Present:");
                for (l, _) in &committed {
                    eprintln!("  - {l}");
                }
                return ExitCode::from(2);
            }
        },
        (1, None) => committed[0].1.clone(),
        (n, None) => {
            eprintln!("seal: {n} candidates in the outbox — pick one with --label:");
            for (l, _) in &committed {
                eprintln!("  - {l}");
            }
            return ExitCode::from(2);
        }
    };

    let sums_path = dir.join(SUMS);
    let sums = match std::fs::read_to_string(&sums_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("seal: read {}: {e}", sums_path.display());
            return ExitCode::from(2);
        }
    };
    let id = candidate_id(&sums);
    println!("==> candidate {id}");
    print!("{sums}");

    match sign_one(&sums_path, namespace, key_handle) {
        Ok(_) => {}
        Err(code) => return code,
    }
    // The signature must be durable BEFORE we report success — the whole
    // point of signing in place is that there is no second delivery step
    // to retry if this one tears.
    if let Err(e) = sync_dir_tree(&dir) {
        eprintln!("seal: fsync signature: {e}");
        return ExitCode::from(2);
    }

    println!();
    println!("sealed + delivered: the signature rides candidate {id}.");
    println!("dom0 verifies and promotes it on its next outbox scan (~20s) —");
    println!("the cockpit's status band announces the promote; reboot when ready.");
    println!("(On a dom0 older than this feature: [S] rescan → [a] authorize.)");
    ExitCode::SUCCESS
}

/// Sign one file under `namespace`, with the touch prompt. Returns the
/// .sig path, or the exit code to bubble.
fn sign_one(path: &Path, namespace: &str, key_handle: &Path) -> Result<PathBuf, ExitCode> {
    use rotten_apple_signing::sign::{seal, SealRequest};
    let req = SealRequest {
        key_handle: key_handle.to_path_buf(),
        namespace: namespace.to_string(),
        message: path.to_path_buf(),
    };
    println!("==> sealing {} under {namespace}", path.display());
    println!("    key: {}", key_handle.display());
    let r = seal(&req, || {
        println!();
        println!("    👆 TOUCH YOUR KEY NOW");
        let _ = std::io::stdout().flush();
    });
    r.map_err(|e| {
        eprintln!();
        eprintln!("seal: {e}");
        // The wrong-physical-key signature: ssh-keygen surfaces the
        // authenticator's "no such credential" as "invalid format". Each
        // handle is bound to ONE physical key, so the fix is naming the
        // key that is actually plugged in — say so, in those words,
        // instead of leaving the operator to decode libfido2.
        if e.to_string().contains("invalid format") {
            let home = invoker_key_home();
            let nums = rotten_apple_signing::enroll::enrolled_numbers(&home)
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            eprintln!();
            eprintln!("This usually means the INSERTED YubiKey is not the one this");
            eprintln!("handle was enrolled from — each handle is bound to one");
            eprintln!("physical key. Enrolled handles here: {nums}.");
            eprintln!("Insert that key, or name the one you plugged in:");
            eprintln!("  sudo rotten-apple seal -n <number-of-the-inserted-key>");
        }
        ExitCode::from(3)
    })
}

/// Every committed candidate in a mounted outbox, as (label, dir).
/// Uncommitted dirs (mid-write or torn) are invisible here exactly as
/// they are to dom0's scan.
fn find_committed_candidates(root: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(root.join(OUTBOX_CANDIDATES)) {
        for ent in rd.flatten() {
            let dir = ent.path();
            if dir.is_dir() && dir.join(COMMIT).is_file() && dir.join(SUMS).is_file() {
                out.push((ent.file_name().to_string_lossy().into_owned(), dir));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// The key home of the human who invoked us: under sudo, $HOME says
/// /root, but the master-key handles live in the OPERATOR's ~/.ssh —
/// resolve SUDO_USER through /etc/passwd. Plain (non-sudo) runs keep the
/// normal $HOME resolution.
fn invoker_key_home() -> PathBuf {
    if unsafe { libc::geteuid() } == 0
        && let Some(user) = std::env::var_os("SUDO_USER")
        && let Some(home) = passwd_home(
            &user.to_string_lossy(),
            &std::fs::read_to_string("/etc/passwd").unwrap_or_default(),
        )
    {
        return PathBuf::from(home).join(".ssh/asuramaya-master");
    }
    rotten_apple_signing::enroll::default_key_home()
}

/// `user`'s home dir out of passwd(5) text. Hand-rolled for the same
/// reason as build-dom0's lift-inputs scan: one field, a fixed format,
/// no reason to link a crate for it.
fn passwd_home(user: &str, passwd: &str) -> Option<String> {
    for line in passwd.lines() {
        let mut f = line.split(':');
        if f.next() == Some(user) {
            return f.nth(4).map(str::to_string); // skip pw,uid,gid,gecos
        }
    }
    None
}

/// Names a candidate of `kind` may carry. dom0-core is a CLOSED set —
/// promote copies assets BY NAME into the live ESP dir, and xen.cfg only
/// loads the canonical names, so anything else would verify, promote, and
/// then be a file NOTHING boots (caught 2026-07-20: four candidates were
/// staged as "dom0-pruned.cpio.gz" before anything ever promoted). Other
/// kinds (daemon:*) stay free-form.
fn check_asset_name_for_kind(kind: &str, name: &str) -> Result<(), String> {
    if kind == "dom0-core"
        && !rotten_apple_staging::DOM0_CORE_ASSET_NAMES.contains(&name)
    {
        return Err(format!(
            "a dom0-core asset must be named what the boot path boots \
             ({}) — got {name:?}. Promote copies by name to the live ESP \
             dir; a stray name becomes a file the next boot silently \
             ignores. Rename it (the dom0 rootfs is initrd.cpio.gz).",
            rotten_apple_staging::DOM0_CORE_ASSET_NAMES.join(", ")
        ));
    }
    Ok(())
}

/// fsync every file in `dir`, then the directory itself.
fn sync_dir_tree(dir: &Path) -> std::io::Result<()> {
    for ent in std::fs::read_dir(dir)?.flatten() {
        if ent.path().is_file() {
            std::fs::File::open(ent.path())?.sync_all()?;
        }
    }
    std::fs::File::open(dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn committed_candidates_are_found_and_torn_ones_are_invisible() {
        // seal's discovery must see exactly what dom0's scan would see:
        // COMMIT is the one truth. A dir mid-write (no COMMIT) or without
        // a manifest must be invisible — signing a torn candidate would
        // waste the operator's touch on bytes dom0 will refuse.
        let t = std::env::temp_dir().join(format!("ra-seal-find-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&t);
        let mk = |label: &str, commit: bool, sums: bool| {
            let d = t.join(OUTBOX_CANDIDATES).join(label);
            std::fs::create_dir_all(&d).unwrap();
            if sums {
                std::fs::write(d.join(SUMS), "aa  x\n").unwrap();
            }
            if commit {
                std::fs::write(d.join(COMMIT), "").unwrap();
            }
        };
        mk("dom0-core", true, true);
        mk("mid-write", false, true);
        mk("no-manifest", true, false);

        let found = find_committed_candidates(&t);
        assert_eq!(
            found.iter().map(|(l, _)| l.as_str()).collect::<Vec<_>>(),
            vec!["dom0-core"],
        );
        let _ = std::fs::remove_dir_all(&t);

        // No candidates dir at all: empty, not an error.
        assert!(find_committed_candidates(Path::new("/nonexistent-outbox")).is_empty());
    }

    #[test]
    fn dom0_core_assets_must_carry_the_names_the_boot_path_loads() {
        // The near-miss of 2026-07-20: a signed "dom0-pruned.cpio.gz"
        // would have promoted beside the real initrd and the reboot would
        // have silently run the OLD image. The gate is at submit — the
        // last moment a rename is cheap.
        assert!(check_asset_name_for_kind("dom0-core", "initrd.cpio.gz").is_ok());
        assert!(check_asset_name_for_kind("dom0-core", "vmlinuz").is_ok());
        assert!(check_asset_name_for_kind("dom0-core", "xen.efi").is_ok());
        assert!(check_asset_name_for_kind("dom0-core", "xen.cfg").is_ok());
        let e = check_asset_name_for_kind("dom0-core", "dom0-pruned.cpio.gz");
        assert!(e.is_err(), "the exact stray name that nearly shipped");
        assert!(e.unwrap_err().contains("initrd.cpio.gz"), "the fix must be named");
        // Other kinds stay free-form.
        assert!(check_asset_name_for_kind("daemon:orchestratord", "orchestratord").is_ok());
    }

    #[test]
    fn yubico_busids_parse_from_usbip_list_and_nothing_else_does() {
        // Shape captured live 2026-07-20 (dom0 has no usb.ids, so the
        // vendor renders as "unknown"). The parser must key on the VID in
        // parentheses, never the vendor STRING, and must skip the path/
        // interface continuation lines and non-Yubico exports.
        let text = "Exportable USB devices\n\
                    ======================\n\
                     - 10.42.0.1\n\
                    \x20       1-3: unknown vendor : unknown product (1050:0402)\n\
                    \x20          : /sys/devices/pci0000:00/0000:00:14.0/usb1/1-3\n\
                    \x20          : (Defined at Interface level) (00/00/00)\n\
                    \x20       7-2.3.2.4.3: unknown vendor : unknown product (1050:0402)\n\
                    \x20          : /sys/devices/pci0000:00/usb7/7-2.3.2.4.3\n\
                    \x20       2-1: Corsair : ST100 (1b1c:0a34)\n";
        assert_eq!(
            parse_exported_yubico_busids(text),
            vec!["1-3".to_string(), "7-2.3.2.4.3".to_string()],
            "both direct-port and hub-deep busids, never the Corsair"
        );
        assert!(parse_exported_yubico_busids("usbip: error: failed to open\n").is_empty());
    }

    #[test]
    fn passwd_home_finds_the_sudo_users_home_not_roots() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                      daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
                      asuramaya:x:1000:1000:Asura Maya,,,:/home/asuramaya:/bin/bash\n";
        assert_eq!(
            passwd_home("asuramaya", passwd).as_deref(),
            Some("/home/asuramaya")
        );
        assert_eq!(passwd_home("root", passwd).as_deref(), Some("/root"));
        assert_eq!(passwd_home("nobody-here", passwd), None);
    }

    // -----------------------------------------------------------------
    // Push transport (ruling 943edd00). The ssh streaming primitives
    // (ssh_run/ssh_capture/ssh_push_file) need a live dom0 and are NOT
    // unit-tested here — Ra integration-tests those live. What IS pure
    // and tested: the exact argv ssh is invoked with, the exact remote
    // command strings, candidate assembly on disk, and — because the
    // "remote commands" are just POSIX shell scripts — running those
    // scripts for real against a local fake pending tree instead of only
    // string-matching them.

    #[test]
    fn scratch_base_prefers_xdg_runtime_dir_when_set() {
        // The per-user runtime tmpfs (/run/user/<uid>, owned BY that
        // user) is the right home — never the root-owned /run/rotten-
        // apple that bit the operator on the first live push.
        assert_eq!(
            resolve_push_scratch_base(Some("/run/user/1000"), 1000),
            PathBuf::from("/run/user/1000/rotten-apple/push"),
        );
    }

    #[test]
    fn scratch_base_falls_back_to_temp_dir_with_uid_when_xdg_absent() {
        let expected = std::env::temp_dir().join("rotten-apple-push-1000");
        assert_eq!(resolve_push_scratch_base(None, 1000), expected);
        // An empty XDG_RUNTIME_DIR (some odd environments export it empty
        // rather than unsetting it) must fall back too, not join onto "".
        assert_eq!(resolve_push_scratch_base(Some(""), 1000), expected);
    }

    #[test]
    fn scratch_base_uid_suffix_keeps_two_users_apart_in_shared_tmp() {
        // /tmp has no per-user isolation the way /run/user/<uid> does —
        // the uid suffix is what stops two operators on one box from
        // colliding on (or squatting in) each other's scratch.
        let a = resolve_push_scratch_base(None, 1000);
        let b = resolve_push_scratch_base(None, 1001);
        assert_ne!(a, b);
    }

    #[test]
    fn ssh_argv_is_opts_then_destination_then_one_command_argument() {
        let argv = ssh_argv("cat /esp/rotten-apple/pending/abc123/SHA256SUMS");
        assert_eq!(
            argv,
            vec![
                "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null",
                "-o", "ConnectTimeout=5",
                "root@10.42.0.1",
                "cat /esp/rotten-apple/pending/abc123/SHA256SUMS",
            ]
        );
        // The remote command is ONE argv element — never split, since
        // dropbear's sshd hands it to /bin/sh -c verbatim.
        assert_eq!(argv.len(), 8);
    }

    #[test]
    fn shq_wraps_plain_strings_and_escapes_embedded_quotes() {
        assert_eq!(shq("plain"), "'plain'");
        assert_eq!(shq("/esp/rotten-apple/pending/abc123"), "'/esp/rotten-apple/pending/abc123'");
        // A kind like `daemon:orchestratord` has no quote to escape.
        assert_eq!(shq("daemon:orchestratord"), "'daemon:orchestratord'");
        // The one case worth pinning: an embedded single quote must not
        // terminate the shell string early.
        assert_eq!(shq("it's"), r"'it'\''s'");
    }

    #[test]
    fn remote_command_builders_produce_the_exact_strings() {
        assert_eq!(mkdir_p_cmd("/esp/rotten-apple/pending/abc123"),
            "mkdir -p '/esp/rotten-apple/pending/abc123'");
        assert_eq!(push_file_cmd("/esp/rotten-apple/pending/abc123/vmlinuz"),
            "cat > '/esp/rotten-apple/pending/abc123/vmlinuz'");
        assert_eq!(cat_cmd("/esp/rotten-apple/pending/abc123/SHA256SUMS"),
            "cat '/esp/rotten-apple/pending/abc123/SHA256SUMS'");
        assert_eq!(touch_cmd("/esp/rotten-apple/pending/abc123/.staged"),
            "touch '/esp/rotten-apple/pending/abc123/.staged'");
    }

    /// A tiny local stand-in for dom0's pending root — `mk` shapes a
    /// candidate dir exactly enough for the reap/discovery scripts to
    /// judge it, without needing SHA256SUMS/assets at all.
    fn fake_pending_root(tag: &str) -> PathBuf {
        let t = std::env::temp_dir()
            .join(format!("ra-submit-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&t);
        std::fs::create_dir_all(&t).unwrap();
        t
    }

    #[test]
    fn reap_other_kind_cmd_actually_reaps_same_kind_and_spares_others() {
        // The generated string IS the logic that runs on dom0 — exercise
        // it for real (via /bin/sh) against a local fake pending tree,
        // not just a string match on what it says.
        let root = fake_pending_root("reap");
        let mk = |id: &str, kind: &str| {
            let d = root.join(id);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join(KIND), kind).unwrap();
        };
        mk("aaaa1111", "dom0-core");   // superseded — must be reaped
        mk("bbbb2222", "dom0-core");   // the one we're keeping
        mk("cccc3333", "daemon:orchestratord"); // different kind — spared

        let cmd = reap_other_kind_cmd(&root.to_string_lossy(), "bbbb2222", "dom0-core");
        let status = Command::new("sh").arg("-c").arg(&cmd).status().unwrap();
        assert!(status.success(), "the reap script itself must run clean");

        assert!(!root.join("aaaa1111").exists(), "superseded same-kind candidate reaped");
        assert!(root.join("bbbb2222").exists(), "the kept candidate survives");
        assert!(root.join("cccc3333").exists(), "a different-kind candidate survives");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn reap_other_kind_cmd_on_an_empty_pending_root_is_a_clean_no_op() {
        // No candidates at all: the unmatched glob must not error or
        // delete anything (busybox ash without nullglob leaves the
        // literal glob token, which fails every guard in the loop).
        let root = fake_pending_root("reap-empty");
        let cmd = reap_other_kind_cmd(&root.to_string_lossy(), "keep", "dom0-core");
        let status = Command::new("sh").arg("-c").arg(&cmd).status().unwrap();
        assert!(status.success());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn list_awaiting_signature_cmd_lists_staged_unsigned_only() {
        let root = fake_pending_root("await");
        let mk = |id: &str, staged: bool, signed: bool| {
            let d = root.join(id);
            std::fs::create_dir_all(&d).unwrap();
            if staged {
                std::fs::write(d.join(".staged"), "").unwrap();
            }
            if signed {
                std::fs::write(d.join(SIG), "sig-bytes").unwrap();
            }
        };
        mk("waiting", true, false); // staged, unsigned -> listed
        mk("done", true, true);     // staged AND signed -> not listed
        mk("mid-push", false, false); // not staged yet -> not listed

        let cmd = list_awaiting_signature_cmd(&root.to_string_lossy());
        let out = Command::new("sh").arg("-c").arg(&cmd).output().unwrap();
        assert!(out.status.success());
        let ids: Vec<&str> = std::str::from_utf8(&out.stdout).unwrap().lines().collect();
        assert_eq!(ids, vec!["waiting"]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn assemble_candidate_dir_writes_assets_sums_and_kind() {
        let root = fake_pending_root("assemble");
        let src_a = root.join("a.bin");
        std::fs::write(&src_a, b"kernel bytes").unwrap();
        let src_b = root.join("b.bin");
        std::fs::write(&src_b, b"initrd bytes").unwrap();
        let dir = root.join("scratch");

        let sums = assemble_candidate_dir(
            &dir,
            &[src_a, src_b],
            &["vmlinuz".to_string(), "initrd.cpio.gz".to_string()],
            "dom0-core",
        ).unwrap();

        assert_eq!(std::fs::read(dir.join("vmlinuz")).unwrap(), b"kernel bytes");
        assert_eq!(std::fs::read(dir.join("initrd.cpio.gz")).unwrap(), b"initrd bytes");
        assert_eq!(std::fs::read_to_string(dir.join(KIND)).unwrap(), "dom0-core");
        assert_eq!(std::fs::read_to_string(dir.join(SUMS)).unwrap(), sums);
        assert!(sums.contains("vmlinuz") && sums.contains("initrd.cpio.gz"));

        // Resubmitting under the same dir wholesale-replaces it — an asset
        // dropped from the new set must not linger as a ghost file.
        let src_c = root.join("c.bin");
        std::fs::write(&src_c, b"only this now").unwrap();
        assemble_candidate_dir(&dir, &[src_c], &["vmlinuz".to_string()], "dom0-core").unwrap();
        assert!(!dir.join("initrd.cpio.gz").exists(), "wholesale replace, not merge");
        assert_eq!(std::fs::read(dir.join("vmlinuz")).unwrap(), b"only this now");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn push_candidate_id_matches_dom0s_own_stage_computation() {
        // The reason to compute the id locally via
        // rotten_apple_staging::candidate_id at all: dom0 must
        // independently derive the SAME id from the SAME bytes through
        // its OWN ingest path (Staging::stage, via the outbox) so a
        // pushed candidate lands exactly where dom0 would expect to find
        // it if it had staged those bytes itself. This proves that
        // equivalence across the crate boundary, not just that
        // candidate_id agrees with itself.
        let root = fake_pending_root("idmatch");
        let asset = root.join("vmlinuz-src");
        std::fs::write(&asset, b"identical kernel bytes").unwrap();
        let dir = root.join("scratch");

        let sums = assemble_candidate_dir(
            &dir, &[asset], &["vmlinuz".to_string()], "dom0-core",
        ).unwrap();
        let pushed_id = candidate_id(&sums);

        let st = rotten_apple_staging::Staging::new(root.join("pending"), root.join("live"));
        let cand = st.stage(&dir, "dom0-core").unwrap();
        assert_eq!(cand.id, pushed_id, "push's id must match dom0's own stage() id");

        let _ = std::fs::remove_dir_all(&root);
    }
}
