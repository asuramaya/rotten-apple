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
use std::process::{Command, ExitCode};

use rotten_apple_staging::{candidate_id, write_sums, COMMIT, KIND, OUTBOX_CANDIDATES, SIG, SUMS};

/// Where the guest's udev names the outbox filesystem (mkfs.ext4 -L).
const OUTBOX_BY_LABEL: &str = "/dev/disk/by-label/ra-outbox";
const OUTBOX_MARKER: &str = ".rotten-apple-outbox";
const MNT: &str = "/run/rotten-apple/outbox";

pub fn cmd_submit(
    assets: Vec<PathBuf>,
    kind: String,
    label: Option<String>,
    device: Option<PathBuf>,
    sig: Option<PathBuf>,
    clean: bool,
) -> ExitCode {
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("submit: mounting the outbox needs root — run with sudo.");
        return ExitCode::from(2);
    }
    if assets.is_empty() && !clean {
        eprintln!("submit: nothing to do — pass asset files, or --clean.");
        return ExitCode::from(2);
    }
    // Validate names before touching the outbox: flat basenames, no
    // bookkeeping collisions (mirrors dom0's ingest rules — better to be
    // refused here than staged-and-rejected there).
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
        if names.contains(&name) {
            eprintln!("submit: duplicate asset basename: {name}");
            return ExitCode::from(2);
        }
        names.push(name);
    }

    let device = device.unwrap_or_else(|| PathBuf::from(OUTBOX_BY_LABEL));
    if !device.exists() {
        eprintln!("submit: outbox device not found at {}.", device.display());
        eprintln!("Are you inside the rotten-apple guest, with the outbox disk");
        eprintln!("attached? (dom0 binds <esp>/rotten-apple/outbox.img and the");
        eprintln!("manifest hands it to this guest; a lift older than #20 has");
        eprintln!("no outbox — re-lift first.) Override with --device.");
        return ExitCode::from(2);
    }

    if let Err(e) = std::fs::create_dir_all(MNT) {
        eprintln!("submit: mkdir {MNT}: {e}");
        return ExitCode::from(2);
    }
    let mounted = Command::new("mount")
        .arg(&device)
        .arg(MNT)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !mounted {
        eprintln!("submit: mount {} at {MNT} failed.", device.display());
        return ExitCode::from(2);
    }
    // From here on, always unmount on the way out.
    let code = submit_mounted(&assets, &names, &kind, label, sig, clean);
    let _ = Command::new("umount").arg(MNT).output();
    code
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
    } else {
        println!();
        println!("no signature included. To authorize the promote, sign the");
        println!("SHA256SUMS above with the master key under rotten-apple-stage");
        println!("(on a machine where key + ssh-keygen meet):");
        println!("  ssh-keygen -Y sign -n rotten-apple-stage -f <key-handle> SHA256SUMS");
        println!("then deliver SHA256SUMS.sig to dom0 at");
        println!("  /var/lib/rotten-apple/staging/pending/{id}/SHA256SUMS.sig");
        println!("(dropbear at 10.42.0.1), or resubmit with --sig.");
    }
    println!("At the dom0 cockpit: [S] scan → select {id} → [a] authorize.");
    let _ = std::io::stdout().flush();
    ExitCode::SUCCESS
}

/// `rotten-apple seal` — the mudra-shaped signer for dev-from-inside.
///
/// Signs a candidate's SHA256SUMS with the master key under the
/// rotten-apple-stage namespace, producing SHA256SUMS.sig for the outbox.
/// Delegates the crypto to the signing crate's seal (which shells to
/// ssh-keygen -Y sign against the FIDO2-resident key) — this function is
/// only resolution, the touch prompt, and next-step guidance.
pub fn cmd_seal(sums: PathBuf, namespace: String, key: Option<PathBuf>) -> ExitCode {
    use rotten_apple_signing::sign::{seal, SealError, SealRequest};

    // Key handle: --key, else MUDRA_SIGN_KEY (parity with the mudra desk),
    // else the canonical fleet home's first handle.
    let key_handle = key
        .or_else(|| std::env::var_os("MUDRA_SIGN_KEY").map(PathBuf::from))
        .unwrap_or_else(|| {
            rotten_apple_signing::enroll::default_key_home()
                .join(format!("{}_1", rotten_apple_signing::enroll::KEY_STEM))
        });

    if !sums.is_file() {
        eprintln!("seal: no such file: {}", sums.display());
        eprintln!("Pass the SHA256SUMS a `submit` (or `build-dom0`) produced.");
        return ExitCode::from(2);
    }
    if !key_handle.is_file() {
        eprintln!("seal: signing key not found at {}.", key_handle.display());
        eprintln!("This machine cannot reach the master key. Either:");
        eprintln!("  - run seal where the key lives (bare metal, or the guest");
        eprintln!("    once dom0 usbip-exports the YubiKey), or");
        eprintln!("  - pass --key <handle> / set MUDRA_SIGN_KEY.");
        return ExitCode::from(2);
    }

    let req = SealRequest {
        key_handle: key_handle.clone(),
        namespace: namespace.clone(),
        message: sums.clone(),
    };
    println!("==> sealing {} under {namespace}", sums.display());
    println!("    key: {}", key_handle.display());
    let r = seal(&req, || {
        println!();
        println!("    👆 TOUCH YOUR KEY NOW");
        let _ = std::io::stdout().flush();
    });
    match r {
        Ok(sig) => {
            println!();
            println!("sealed: {}", sig.display());
            println!("Now ride it with the candidate:");
            println!("  sudo rotten-apple submit <assets…> --sig {}", sig.display());
            println!("(or drop the .sig at dom0's");
            println!("/var/lib/rotten-apple/staging/pending/<id>/ over dropbear.)");
            ExitCode::SUCCESS
        }
        Err(e @ SealError::ToolMissing) => {
            eprintln!();
            eprintln!("seal: {e}");
            ExitCode::from(3)
        }
        Err(e) => {
            eprintln!();
            eprintln!("seal: {e}");
            ExitCode::from(3)
        }
    }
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
