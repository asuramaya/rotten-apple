//! `rotten-apple seal` — the ONE operator-facing verb for shipping a
//! dev-from-inside build (ruling 875f4b8b collapsed the prior two-step
//! `submit` + `seal` into this single command; `submit` is no longer a
//! CLI verb — see `cmd_seal`). Runs INSIDE the user-desktop guest.
//!
//! Four modes:
//! - **assets given** (the courier / non-dom0-core rune): assemble a
//!   candidate from ASSETS, push it into dom0's pending area over ssh
//!   (ruling 943edd00 — no shared outbox block device, dom0 is the
//!   single writer of its own pending), then sign the SHA256SUMS it just
//!   computed LOCALLY (no re-fetch) and push the signature. One
//!   command, one touch. Pass `--sig` to attach a signature made
//!   elsewhere instead — the guest is a courier, never a signer, in that
//!   case.
//! - **--sums PATH**: sign that file in place, print the `.sig` path;
//!   delivery to dom0's pending is yours (the mudra-desk / any-machine-
//!   holding-a-key courier flow).
//! - **zero-arg, no --pending** (the everyday build→seal rune, operator-
//!   directed 2026-07-22 — see `build_receipt.rs`): read the receipt
//!   `build-dom0` just wrote — path, hash, kind — and seal THAT, instead
//!   of asking the operator to retype the path it just printed. Refuses
//!   if the file changed since the build, or if that exact candidate is
//!   already promoted on dom0.
//! - **--pending**: sign whatever's already pending-and-unsigned on
//!   dom0 — the recovery path when a push landed but the sign step
//!   didn't (the touch failed, or was interrupted). This was the
//!   zero-arg default before 2026-07-22; the build→seal loop is the
//!   common case now, so it owns the short form and recovery takes the
//!   explicit flag.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use rotten_apple_staging::{candidate_id, write_sums, KIND, SIG, SUMS};

/// dom0's own pending area, and the marker its promote path leaves behind
/// — both the single source of truth for a candidate's state. Referenced
/// from the cockpit crate rather than duplicated, so the two sides of
/// this seam can never skew.
use rotten_apple_cockpit::staging_panel::{PENDING_ROOT, PROMOTED_MARKER};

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

/// Remote one-liner: echoes `yes`/`no` for whether `id` was already
/// promoted — never a bare exit code, so [`ssh_capture`] (which only
/// distinguishes "the ssh call failed" from "it printed something") can
/// never confuse "not promoted" with "dom0 unreachable". Reads the SAME
/// marker `staging_panel`'s own promote path writes (`PROMOTED_MARKER`,
/// made `pub` this cycle for exactly this cross-check) — one source of
/// truth, not a second copy of the string living in this crate too.
fn promoted_check_cmd(pending_root: &str, id: &str) -> String {
    let marker = format!("{pending_root}/{id}/{PROMOTED_MARKER}");
    format!("if [ -f {} ]; then echo yes; else echo no; fi", shq(&marker))
}

/// One remote shell loop listing (one candidate id per line) every pending
/// candidate that is fully staged but not yet signed — exactly what
/// `seal`'s zero-arg discovery needs, and the same condition the
/// guidance band's unsigned-pending case renders (`!has_sig`, ruling
/// 4f6f4ab1 — this used to be the [S] panel's own "awaiting signature",
/// retired along with the panel).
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

/// What [`push_candidate`] pushed — everything `cmd_seal` needs to finish
/// the job (sign locally, or acknowledge a provided `--sig`) without
/// re-fetching anything dom0 already has straight from us.
struct PushedCandidate {
    id: String,
    /// Local scratch dir holding the assembled assets + SHA256SUMS + KIND.
    dir: PathBuf,
    sums: String,
    remote_dir: String,
}

/// Assemble a candidate from `assets` and push it into dom0's pending area
/// over ssh (ruling 943edd00 — no shared outbox block device, dom0 is the
/// single writer of its own pending). Order: assets, then the manifest
/// pair, then the `.staged` completeness marker LAST — dom0 must never be
/// able to observe a half-pushed candidate.
///
/// `refuse_if_promoted`: when set, refuse (before pushing a single byte)
/// if this exact candidate id is already promoted on dom0 — re-sealing a
/// build already live must not happen by accident. Only the receipt-based
/// zero-arg flow asks for this (msg 1139, requirement 4c): the explicit
/// `seal <assets>` rune is an operator naming exactly what they want
/// pushed, which is a different act than a stale receipt silently
/// resurrecting an old build.
///
/// Runs as the plain invoking user — see [`cmd_seal`]'s geteuid guard —
/// because the operator's `~/.ssh` key (via their agent) is what's
/// authorized for `root@dom0`; under sudo, `$HOME` becomes `/root` and
/// that key is unreachable.
fn push_candidate(
    assets: &[PathBuf],
    names: &[String],
    kind: &str,
    label: Option<String>,
    refuse_if_promoted: bool,
) -> Result<PushedCandidate, ExitCode> {
    let label = label.unwrap_or_else(|| kind.to_string());
    let dir = push_scratch_root().join(&label);
    let sums = assemble_candidate_dir(&dir, assets, names, kind).map_err(|e| {
        eprintln!("seal: {e}");
        ExitCode::from(2)
    })?;
    let id = candidate_id(&sums);
    let remote_dir = format!("{PENDING_ROOT}/{id}");

    if refuse_if_promoted {
        match ssh_capture(&promoted_check_cmd(PENDING_ROOT, &id)) {
            Ok(s) if s.trim() == "yes" => {
                eprintln!(
                    "seal: candidate {id} ({kind}) is already promoted on dom0 — \
                     sealing it again would re-push a build that's already live."
                );
                eprintln!(
                    "If you meant to ship a NEW build, rebuild with \
                     `rotten-apple build-dom0` first — its receipt will point \
                     seal at the fresh output, not this one."
                );
                return Err(ExitCode::from(2));
            }
            Ok(_) => {}
            Err(e) => {
                eprintln!("seal: could not check dom0 for an existing promotion of {id}: {e}");
                return Err(ExitCode::from(2));
            }
        }
    }

    println!("==> pushing candidate {id} ({kind}, {} asset(s)) to root@{DOM0_HOST}", names.len());
    ssh_run(&mkdir_p_cmd(&remote_dir)).map_err(|e| {
        eprintln!("seal: {e}");
        ExitCode::from(2)
    })?;
    for name in names {
        let remote = format!("{remote_dir}/{name}");
        ssh_push_file(&dir.join(name), &remote).map_err(|e| {
            eprintln!("seal: {e}");
            ExitCode::from(2)
        })?;
    }
    for manifest in [SUMS, KIND] {
        let remote = format!("{remote_dir}/{manifest}");
        ssh_push_file(&dir.join(manifest), &remote).map_err(|e| {
            eprintln!("seal: {e}");
            ExitCode::from(2)
        })?;
    }
    ssh_run(&touch_cmd(&format!("{remote_dir}/.staged"))).map_err(|e| {
        eprintln!("seal: {e}");
        ExitCode::from(2)
    })?;

    Ok(PushedCandidate { id, dir, sums, remote_dir })
}

/// Best-effort reap of any OTHER pending candidate of the same kind —
/// non-fatal: a failed reap means a fuller ESP later, not a broken
/// promote now.
fn reap_superseded(id: &str, kind: &str) {
    if let Err(e) = ssh_run(&reap_other_kind_cmd(PENDING_ROOT, id, kind)) {
        eprintln!("seal: reap of superseded {kind} candidate(s) failed (non-fatal): {e}");
    }
}

/// Validate asset paths before touching anything: flat basenames, no
/// bookkeeping-name collisions (mirrors dom0's ingest rules — better to
/// be refused here than staged-and-rejected there).
fn validate_asset_names(assets: &[PathBuf], kind: &str) -> Result<Vec<String>, ExitCode> {
    let mut names: Vec<String> = Vec::new();
    for a in assets {
        if !a.is_file() {
            eprintln!("seal: not a file: {}", a.display());
            return Err(ExitCode::from(2));
        }
        let name = match a.file_name().and_then(|n| n.to_str()) {
            Some(n) => n.to_string(),
            None => {
                eprintln!("seal: unusable file name: {}", a.display());
                return Err(ExitCode::from(2));
            }
        };
        if name.starts_with('.') || [SUMS, SIG, KIND].contains(&name.as_str()) {
            eprintln!("seal: asset name not allowed: {name}");
            return Err(ExitCode::from(2));
        }
        if let Err(e) = check_asset_name_for_kind(kind, &name) {
            eprintln!("seal: {e}");
            return Err(ExitCode::from(2));
        }
        if names.contains(&name) {
            eprintln!("seal: duplicate asset basename: {name}");
            return Err(ExitCode::from(2));
        }
        names.push(name);
    }
    Ok(names)
}

/// The everyday push+sign machinery shared by the explicit `seal <assets>`
/// rune AND the receipt-based zero-arg flow (`seal_from_receipt`) below:
/// assemble + push a candidate from ASSETS, then either attach a pre-made
/// `--sig` (courier case, no local signing) or sign the SHA256SUMS just
/// computed LOCALLY and push that signature — no re-fetch from dom0,
/// unlike the `--pending` recovery path, because we already hold the
/// exact bytes we just sent.
fn seal_push_and_sign(
    assets: &[PathBuf],
    kind: &str,
    label: Option<String>,
    sig: Option<PathBuf>,
    namespace: &str,
    key_handle: &Path,
    refuse_if_promoted: bool,
) -> ExitCode {
    let names = match validate_asset_names(assets, kind) {
        Ok(n) => n,
        Err(code) => return code,
    };

    let pushed = match push_candidate(assets, &names, kind, label, refuse_if_promoted) {
        Ok(p) => p,
        Err(code) => return code,
    };

    if let Some(sig_path) = &sig {
        // Courier case: the guest attaches a signature made elsewhere and
        // never signs locally. Pushed LAST of all so nothing on dom0 ever
        // looks authorizable (has_sig=true) before every other byte has
        // actually landed.
        let remote = format!("{}/{SIG}", pushed.remote_dir);
        if let Err(e) = ssh_push_file(sig_path, &remote) {
            eprintln!("seal: {e}");
            return ExitCode::from(2);
        }
        reap_superseded(&pushed.id, kind);
        println!();
        println!("pushed + signed (courier): candidate {} ({kind}, {} asset(s))",
                  pushed.id, names.len());
        print!("{}", pushed.sums);
        println!("dom0's auto_pass verifies and promotes within ~20s.");
        let _ = std::io::stdout().flush();
        return ExitCode::SUCCESS;
    }

    if let Err(e) = ensure_key_attached() {
        eprintln!("seal: {e}");
        return ExitCode::from(2);
    }
    println!("==> candidate {}", pushed.id);
    print!("{}", pushed.sums);
    let sig_path = match sign_one(&pushed.dir.join(SUMS), namespace, key_handle) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let remote_sig = format!("{}/{SIG}", pushed.remote_dir);
    if let Err(e) = ssh_push_file(&sig_path, &remote_sig) {
        eprintln!("seal: {e}");
        return ExitCode::from(2);
    }
    reap_superseded(&pushed.id, kind);

    println!();
    println!("sealed + pushed: candidate {} ({kind}, {} asset(s)).", pushed.id, names.len());
    println!("dom0's auto_pass verifies and promotes within ~20s — the guidance");
    println!("band announces it; reboot when ready.");
    let _ = std::io::stdout().flush();
    ExitCode::SUCCESS
}

/// `rotten-apple seal` — the mudra-shaped signer for dev-from-inside, and
/// (ruling 875f4b8b) the ONE operator-facing verb: `submit` no longer
/// exists as a separate command.
///
/// FOUR modes — see the module doc for the full picture:
/// - `assets` given → [`seal_push_and_sign`].
/// - `sums` given → sign that file in place, courier the `.sig` yourself.
/// - neither, `pending` false → [`seal_from_receipt`] (the everyday
///   build→seal rune: read what `build-dom0` just wrote).
/// - `pending` true → [`seal_dom0_pending`] (recovery: sign whatever's
///   already pending on dom0).
#[allow(clippy::too_many_arguments)]
pub fn cmd_seal(
    assets: Vec<PathBuf>,
    kind: String,
    sums: Option<PathBuf>,
    namespace: String,
    key: Option<PathBuf>,
    key_number: Option<u32>,
    label: Option<String>,
    sig: Option<PathBuf>,
    clean: bool,
    pending: bool,
) -> ExitCode {
    if sums.is_some() && !assets.is_empty() {
        eprintln!("seal: pass either --sums <PATH> or asset files, not both.");
        return ExitCode::from(2);
    }

    // The sudo guard applies to every path except --sums (which never
    // touches dom0 or ssh at all): the push transport needs the INVOKING
    // user's own ~/.ssh key (via their agent), and sudo's $HOME=/root
    // can't reach it — neither can push_scratch_root's per-user home.
    if sums.is_none() && unsafe { libc::geteuid() } == 0 {
        eprintln!("seal: run WITHOUT sudo — the push goes over YOUR ssh key");
        eprintln!("(via your agent); root's $HOME has none.");
        return ExitCode::from(2);
    }

    if clean {
        let scratch_root = push_scratch_root();
        match std::fs::remove_dir_all(&scratch_root) {
            Ok(()) => println!("cleaned local push scratch ({})", scratch_root.display()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => eprintln!("seal: clean {}: {e}", scratch_root.display()),
        }
        println!(
            "note: --clean only clears THIS guest's local scratch — dom0's \
             single-candidate-per-kind reap (after every push) is what \
             actually supersedes anything already pending there."
        );
        if assets.is_empty() && sums.is_none() {
            return ExitCode::SUCCESS;
        }
    }

    // Key handle: --key, else -n <number>, else MUDRA_SIGN_KEY (parity
    // with the mudra desk), else the canonical fleet home's first handle.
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

    if let Some(path) = sums {
        if !path.is_file() {
            eprintln!("seal: no such file: {}", path.display());
            eprintln!("Pass a SHA256SUMS file, or pass asset files to push + sign a");
            eprintln!("new candidate, or pass nothing to seal what's pending on dom0.");
            return ExitCode::from(2);
        }
        return match sign_one(&path, &namespace, &key_handle) {
            Ok(sig) => {
                println!();
                println!("sealed: {}", sig.display());
                println!("Now get it to dom0's pending candidate:");
                println!("  rotten-apple seal <assets…> --sig {}", sig.display());
                println!("(or push just the .sig yourself: ssh <opts> root@{DOM0_HOST}");
                println!(" 'cat > {PENDING_ROOT}/<id>/{SIG}' < {}.)", sig.display());
                ExitCode::SUCCESS
            }
            Err(code) => code,
        };
    }

    if !assets.is_empty() {
        return seal_push_and_sign(&assets, &kind, label, sig, &namespace, &key_handle, false);
    }

    if pending {
        return seal_dom0_pending(&namespace, &key_handle, label);
    }

    seal_from_receipt(&namespace, &key_handle, label, sig)
}

/// The everyday zero-arg flow since 2026-07-22 (msg 1139, operator-
/// directed and urgent: "the path and name and hash etc feel like they
/// make more sense as confirmation feedback than input for the user to
/// type as a rune"). `build-dom0` already told us exactly what it built —
/// see `build_receipt.rs` — so read that instead of asking the operator
/// to retype the path it just printed.
///
/// This does NOT reopen ruling A1 (no ambient-state fallback): the
/// receipt is ONE fixed path, written by the ONE tool that just built the
/// thing, naming it explicitly, with its hash re-verified below before
/// it's trusted — a handoff, not a scan-and-guess. See `build_receipt.rs`
/// module doc for the full argument.
///
/// Three refusals, each its own message (requirement 4a/4b/4c): no
/// receipt at all (`read_receipt` itself names `--pending`), the file
/// changed since the build (hash mismatch), or the candidate is already
/// promoted on dom0 (checked inside `push_candidate` via
/// `refuse_if_promoted` — we already talk to dom0 to push, so it costs
/// nothing extra).
fn seal_from_receipt(
    namespace: &str,
    key_handle: &Path,
    label: Option<String>,
    sig: Option<PathBuf>,
) -> ExitCode {
    let receipt = match crate::build_receipt::read_receipt() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("seal: {e}");
            return ExitCode::from(2);
        }
    };

    let current_hash = match rotten_apple_staging::sha256_file(&receipt.path) {
        Ok(h) => h,
        Err(e) => {
            eprintln!(
                "seal: the build receipt (built {}) points at {}, which is \
                 unreadable now — {e}.",
                receipt.built_at,
                receipt.path.display(),
            );
            eprintln!(
                "Rebuild with `rotten-apple build-dom0`, or if you meant to \
                 sign a candidate already pushed to dom0, use \
                 `rotten-apple seal --pending`."
            );
            return ExitCode::from(2);
        }
    };
    if current_hash != receipt.sha256 {
        eprintln!(
            "seal: {} has changed since build-dom0 wrote this receipt (built {}).",
            receipt.path.display(),
            receipt.built_at,
        );
        eprintln!("  receipt: sha256={}", receipt.sha256);
        eprintln!("  now:     sha256={current_hash}");
        eprintln!("Rebuild with `rotten-apple build-dom0` and seal the fresh output.");
        return ExitCode::from(2);
    }

    let built_time = receipt.built_at.split_once(' ').map_or(receipt.built_at.as_str(), |(_, t)| t);
    println!(
        "sealing {}  built {built_time}  {}…",
        receipt.path.file_name().and_then(|n| n.to_str()).unwrap_or("?"),
        &receipt.sha256[..receipt.sha256.len().min(12)],
    );

    seal_push_and_sign(
        std::slice::from_ref(&receipt.path),
        &receipt.kind,
        label,
        sig,
        namespace,
        key_handle,
        true,
    )
}

/// The `--pending` recovery flow (the zero-arg default from ruling
/// 943edd00 until 2026-07-22, when the everyday build→seal loop earned
/// the short form instead — see `seal_from_receipt`): no outbox mount —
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
                    // Literally true and yet routinely the SUCCESS case
                    // in the vocabulary of failure (Ra XXXI, 2026-07-22:
                    // the operator hit this after a signature had
                    // already landed, read it as something having gone
                    // wrong, and it cost a diagnostic detour before the
                    // string got traced). This listing is scoped to
                    // STAGED-AND-UNSIGNED only, so an empty result most
                    // often means the last push already got signed and
                    // is simply waiting on dom0's own ~20s pass to
                    // promote it — say that first, not "nothing here".
                    eprintln!("seal: no unsigned candidate is waiting on dom0.");
                    eprintln!("If you just pushed one, it's most likely already signed and");
                    eprintln!("waiting on dom0's own pass (~20s) to promote it — check the");
                    eprintln!("cockpit's guidance band. Otherwise, push a new one:");
                    eprintln!("  rotten-apple seal <assets…>");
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

/// Make the master key reachable before signing. `seal` performs NO
/// privileged action itself (ruling 3f874cdb) — the guest-side key-bridge
/// watcher (`rotten-apple key-bridge --watch`, a root systemd unit) is
/// what modprobes vhci-hcd, attaches dom0's usbip export, and re-applies
/// the hidraw ACL, continuously, whether or not anyone is about to seal.
/// This is now only a wait-and-say-plainly check: it used to ALSO try to
/// bring the key up itself, which meant three privileged actions
/// (modprobe/attach/setfacl) living inside a command deliberately run
/// WITHOUT sudo — and whose discarded results (`let _ =`) turned a real
/// EPERM into "check dmesg for vhci_hcd errors" with nothing there to
/// check (thread 79fc5af0). Deleting the privileged code deletes the bug;
/// patching it would only have moved where it hid.
///
/// Tests OPENABILITY (`yubico_hidraw_openable`), not mere presence
/// (Ra XXXI, 2026-07-22): a device can be visible in sysfs while its
/// hidraw node stays root-only because the watcher's setfacl silently
/// failed — presence would say Ok(()) and hand ssh-keygen a device it
/// cannot open, reproducing that exact undiagnosed failure. `guest_sees_
/// yubico` is consulted only to tell the two failure shapes apart in the
/// error text: nothing there at all, vs. there but not readable.
fn ensure_key_attached() -> Result<(), String> {
    if crate::usbip_yubikey::yubico_hidraw_openable() {
        return Ok(());
    }
    // The watcher polls every ~3s; give it a couple of passes before
    // giving up, rather than failing on a key that was about to arrive.
    for _ in 0..10 {
        std::thread::sleep(std::time::Duration::from_millis(500));
        if crate::usbip_yubikey::yubico_hidraw_openable() {
            return Ok(());
        }
    }
    if crate::usbip_yubikey::guest_sees_yubico() {
        Err("a YubiKey is attached but its hidraw node isn't readable by \
             this user.\nCheck the key-bridge watcher's own ACL step:\n  \
             systemctl status rotten-apple-key-bridge\n  \
             journalctl -u rotten-apple-key-bridge -n 50 (look for setfacl)".into())
    } else {
        Err("no YubiKey visible in the guest, and the key-bridge watcher hasn't \
             brought one up.\nIs a key plugged into dom0? Check the watcher \
             itself:\n  systemctl status rotten-apple-key-bridge\n\
             journalctl -u rotten-apple-key-bridge -n 50".into())
    }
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
            eprintln!("  rotten-apple seal -n <number-of-the-inserted-key>");
        }
        ExitCode::from(3)
    })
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dom0_core_assets_must_carry_the_names_the_boot_path_loads() {
        // The near-miss of 2026-07-20: a signed "dom0-pruned.cpio.gz"
        // would have promoted beside the real initrd and the reboot would
        // have silently run the OLD image. The gate is at seal — the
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
    fn validate_asset_names_rejects_missing_dotfiles_and_bookkeeping_collisions() {
        let root = fake_pending_root("validate");
        let real = root.join("initrd.cpio.gz");
        std::fs::write(&real, b"bytes").unwrap();

        assert_eq!(
            validate_asset_names(std::slice::from_ref(&real), "dom0-core")
                .unwrap(),
            vec!["initrd.cpio.gz".to_string()],
        );

        let missing = root.join("does-not-exist");
        assert!(validate_asset_names(&[missing], "dom0-core").is_err(),
                "a nonexistent path must be refused before anything is touched");

        // A bookkeeping name (SHA256SUMS/SHA256SUMS.sig/KIND) can never be
        // a legitimate asset — it would collide with the manifest itself.
        let sums_named = root.join(SUMS);
        std::fs::write(&sums_named, b"x").unwrap();
        assert!(validate_asset_names(&[sums_named], "daemon:x").is_err(),
                "an asset literally named SHA256SUMS must be refused");

        // Two different source paths that happen to basename the same
        // (e.g. two different build dirs' "vmlinuz") must be refused —
        // whichever pushed second would silently clobber the first.
        let other_dir = root.join("other");
        std::fs::create_dir_all(&other_dir).unwrap();
        let dup_elsewhere = other_dir.join("initrd.cpio.gz");
        std::fs::write(&dup_elsewhere, b"different bytes, same name").unwrap();
        assert!(validate_asset_names(&[real.clone(), dup_elsewhere], "dom0-core").is_err(),
                "two assets basenaming the same must be refused");

        let _ = std::fs::remove_dir_all(&root);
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
    fn promoted_check_cmd_distinguishes_promoted_from_not() {
        // Exercised for real via /bin/sh against a local fake pending
        // tree, same precedent as reap_other_kind_cmd's own test — the
        // generated string IS the logic that runs on dom0.
        let root = fake_pending_root("promoted");
        let promoted_dir = root.join("promoted-id");
        std::fs::create_dir_all(&promoted_dir).unwrap();
        std::fs::write(promoted_dir.join(PROMOTED_MARKER), "").unwrap();
        std::fs::create_dir_all(root.join("pending-id")).unwrap();

        let run = |id: &str| {
            let cmd = promoted_check_cmd(&root.to_string_lossy(), id);
            let out = Command::new("sh").arg("-c").arg(&cmd).output().unwrap();
            assert!(out.status.success(), "the check script itself must run clean");
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        assert_eq!(run("promoted-id"), "yes");
        assert_eq!(run("pending-id"), "no");
        // A candidate id with no directory at all (never pushed, or the
        // scratch was already reaped) must read as "not promoted", not
        // error — the caller only cares whether promotion happened.
        assert_eq!(run("no-such-id"), "no");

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
        // its OWN ingest path (Staging::stage — the bare-metal lift's ESP
        // staging still uses it, see thin_dom0_efi.rs) so a pushed
        // candidate lands exactly where dom0 would expect to find it if
        // it had staged those bytes itself. This proves that equivalence
        // across the crate boundary, not just that candidate_id agrees
        // with itself.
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
