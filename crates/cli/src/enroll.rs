//! `rotten-apple enroll` — the key-enrollment wizard (#22).
//!
//! Institutionalizes the operator's 2026-07-16 first ceremony: walks a
//! person through enrolling a signing identity into the trust root, with
//! every lesson from that ceremony baked in as behavior instead of lore:
//!
//! - the allowed_signers file is REBUILT from all on-disk `.pub` files,
//!   never appended (three of four keys went unpinned the manual way);
//! - identity numbers are max+1, never reused (a gap is a revoked key);
//! - a sign→verify round-trip against the rebuilt trust root — through
//!   BOTH verifiers (OpenSSH and the pure-Rust dom0 one) — closes every
//!   enrollment, so a dead key is discovered at the desk, not at a
//!   promote gate;
//! - the post-flight checklist (re-lift to bake the root, stale-credential
//!   cleanup, backup-key discipline) prints every time.
//!
//! Trust-posture TIERS (docs/TRUST.md; trust-posture doctrine): hardware
//! FIDO2 (recommended, non-extractable, touch+PIN), software ed25519
//! (a keyfile — real but exposed at rest), or none (verifiers stay inert;
//! the machine boots and runs, it just can't use signed updates or
//! build-from-inside). The key is an AUTHORING credential, not a runtime
//! one: no tier ever gates booting.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use clap::ValueEnum;
use rotten_apple_signing::enroll as core;
use rotten_apple_signing::{verify_pure, Verdict, NS_STAGE};

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Tier {
    /// FIDO2 hardware key (ed25519-sk, resident, verify-required). The
    /// private key never exists outside the device. The only tier that
    /// can sign: the trust root is hardware-mandatory.
    Hardware,
    /// REFUSED by doctrine (operator ruling, 2026-07-17): the trust root
    /// honors only hardware-backed keys, and the verifier enforces it —
    /// a software key would be pinned but never verify. Kept as a flag
    /// value so the refusal explains itself instead of "unknown tier".
    Software,
    /// Enroll nothing. Verifiers stay inert (SHA256-only with a warning);
    /// signed updates and build-from-inside are unavailable until a key
    /// is enrolled. Booting is NEVER gated on a key.
    None,
}

pub fn cmd_enroll(
    dir: PathBuf,
    signers_out: PathBuf,
    tier: Option<Tier>,
    number: Option<u32>,
    application: Option<String>,
    yes: bool,
) -> ExitCode {
    println!("rotten-apple enroll — signing-identity enrollment");
    println!("--------------------------------------------------");
    println!("key home:   {} (handles + .pub, outside every repo)", dir.display());
    println!("trust root: {} (the repo's only signing artifact)", signers_out.display());
    println!();
    println!("The key you enroll here is an AUTHORING credential: it signs");
    println!("releases (-release) and authorizes dom0 boot-asset promotions");
    println!("(-stage). It never gates booting or running — with no key the");
    println!("system degrades (no signed updates), it never bricks.");
    println!();

    let tier = match tier {
        Some(t) => t,
        None => match prompt_tier() {
            Some(t) => t,
            None => return ExitCode::from(2),
        },
    };

    if tier == Tier::None {
        println!("Nothing enrolled. Verification stays INERT: verifiers accept");
        println!("with a SHA256-only warning until a key is pinned. Re-run");
        println!("`rotten-apple enroll` whenever you're ready.");
        return ExitCode::SUCCESS;
    }
    if tier == Tier::Software {
        eprintln!("enroll: the trust root is HARDWARE-MANDATORY (operator ruling,");
        eprintln!("2026-07-17). A software key would be pinned but the verifier");
        eprintln!("refuses plain ssh-ed25519 by design — the pin would be a trap.");
        eprintln!("Use a FIDO2 hardware key (--tier hardware), or stay inert");
        eprintln!("(--tier none): everything boots and runs without a key; only");
        eprintln!("signed updates and build-from-inside need one.");
        return ExitCode::from(2);
    }

    if !have_ssh_keygen() {
        eprintln!("enroll: ssh-keygen not found on PATH — install openssh-client.");
        return ExitCode::from(2);
    }

    if let Err(e) = std::fs::create_dir_all(&dir) {
        eprintln!("enroll: create {}: {e}", dir.display());
        return ExitCode::from(2);
    }
    // The never-commit-key-material rule travels with the directory —
    // defensive only (the key home lives outside git by doctrine).
    let gi = dir.join(".gitignore");
    if !gi.exists() {
        let _ = std::fs::write(&gi, core::gitignore_content());
    }
    if let Some(parent) = signers_out.parent()
        && !parent.as_os_str().is_empty()
        && let Err(e) = std::fs::create_dir_all(parent)
    {
        eprintln!("enroll: create {}: {e}", parent.display());
        return ExitCode::from(2);
    }

    let n = number.unwrap_or_else(|| core::next_free_number(&dir));
    let enrolled = core::enrolled_numbers(&dir);
    if enrolled.contains(&n) {
        eprintln!(
            "enroll: identity {n} already exists in {} — re-enrolling a number \
             REPLACES that pin (the old credential stops verifying). Pass \
             --number {n} again together with --yes if that is intended.",
            dir.display()
        );
        if !yes {
            return ExitCode::from(2);
        }
    }
    if !enrolled.is_empty() {
        println!(
            "Enrolled so far: {} — this will be identity {n}.",
            enrolled.iter().map(|i| format!("ra-master-{i}")).collect::<Vec<_>>().join(", ")
        );
    } else {
        println!("First enrollment on this trust root — this will be identity {n}.");
    }

    let key_path = core::key_path(&dir, n);
    let comment = format!("ra-master-{n}");

    // Generate.
    let ok = match tier {
        Tier::Hardware => {
            // Numbered RP ID so the credential reads distinctly when the
            // key is browsed (ssh-keygen hardcodes user.name/displayName
            // to "openssh"; application + user are the settable fields).
            let app = application.unwrap_or_else(|| {
                let who = std::env::var("SUDO_USER")
                    .or_else(|_| std::env::var("USER"))
                    .unwrap_or_else(|_| "operator".into());
                format!("ssh:{who}-master-{n}")
            });
            println!();
            println!("Generating a RESIDENT, verify-required FIDO2 credential:");
            println!("  application (RP ID): {app}");
            println!("  user id:             {comment}");
            println!("  handle file:         {}", key_path.display());
            println!();
            println!("Have the hardware key plugged in. You will be asked for its");
            println!("PIN and a touch. (A fresh key needs a FIDO2 PIN set first —");
            println!("`ykman fido access change-pin` or your vendor's tool.)");
            if !yes && !confirm("Generate now?") {
                return ExitCode::from(2);
            }
            run_interactive(Command::new("ssh-keygen").args([
                "-t", "ed25519-sk",
                "-O", "resident",
                "-O", "verify-required",
                "-O", &format!("application={app}"),
                "-O", &format!("user={comment}"),
                "-C", &comment,
                "-f", &key_path.to_string_lossy(),
            ]))
        }
        Tier::Software | Tier::None => unreachable!("refused/handled above"),
    };
    if !ok {
        eprintln!("enroll: key generation failed — nothing was changed.");
        return ExitCode::from(1);
    }

    // REBUILD the trust root from every .pub in the key home (never append).
    let signers_path = signers_out;
    match core::rebuild_allowed_signers(&dir, &signers_path) {
        Ok(content) => {
            if let Err(e) = std::fs::write(&signers_path, content) {
                eprintln!("enroll: write {}: {e}", signers_path.display());
                return ExitCode::from(1);
            }
            let now = core::enrolled_numbers(&dir);
            println!();
            println!(
                "Trust root rebuilt: {} — {} key(s) pinned ({}).",
                signers_path.display(),
                now.len(),
                now.iter().map(|i| format!("ra-master-{i}")).collect::<Vec<_>>().join(", ")
            );
            // Audit line per key, best effort.
            for i in &now {
                let p = dir.join(format!("{}_{i}.pub", core::KEY_STEM));
                if let Ok(out) = Command::new("ssh-keygen").arg("-lf").arg(&p).output()
                    && out.status.success()
                {
                    print!("  {}", String::from_utf8_lossy(&out.stdout));
                }
            }
        }
        Err(e) => {
            eprintln!("enroll: trust-root rebuild failed: {e}");
            return ExitCode::from(1);
        }
    }

    // Round-trip: sign a test message with the NEW key and verify it against
    // the REBUILT trust root through both verifiers. Hardware tier: this is
    // the second touch. A key that can't round-trip must fail HERE.
    println!();
    println!("Round-trip check: signing a test message under rotten-apple-stage…");
    if !round_trip(&key_path, &signers_path) {
        eprintln!(
            "enroll: ROUND-TRIP FAILED — the key is pinned but did not produce a \
             verifiable signature. Do not rely on this identity; investigate \
             before re-lifting."
        );
        return ExitCode::from(1);
    }
    println!("Round-trip: GOOD — both verifiers (OpenSSH + the dom0 pure-Rust one) agree.");

    // Post-flight.
    println!();
    println!("Enrollment complete. Post-flight checklist:");
    println!("  1. DEPLOY: the dom0 trust root is embedded at BUILD time —");
    println!("     rebuild the binaries and re-run the lift so dom0's baked");
    println!("     /etc/rotten-apple/allowed_signers carries this pin.");
    println!("  2. COMMIT: allowed_signers is meant to be committed — it is the");
    println!("     ONLY signing artifact a repo carries. The key home (handles +");
    println!("     .pub) stays outside every repo; never copy key files into a");
    println!("     working tree. Other repos re-derive their own allowed_signers");
    println!("     from the same key home (namespaces do role separation).");
    if tier == Tier::Hardware {
        println!("  3. BACKUPS: enroll every physical backup key the same way");
        println!("     (multi-enrollment — any one signs, revoke one by removing");
        println!("     its line and re-lifting), and round-trip each periodically;");
        println!("     a dead backup is a silent failure.");
        println!("  4. HYGIENE: if this key carried an older credential under a");
        println!("     different RP ID (e.g. a bare 'ssh:'), delete the stale one");
        println!("     from the device (Yubico Authenticator or ykman) so the");
        println!("     browse list stays truthful.");
    }
    ExitCode::SUCCESS
}

fn prompt_tier() -> Option<Tier> {
    println!("Trust posture — what will sign for this trust root?");
    println!("  [1] hardware FIDO2 key (non-extractable, touch+PIN) — the only");
    println!("      tier that signs: the trust root is hardware-mandatory");
    println!("  [2] none for now (stay inert; everything still boots and runs)");
    loop {
        print!("choice [1]: ");
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line).is_err() {
            return None;
        }
        match line.trim() {
            "" | "1" => return Some(Tier::Hardware),
            "2" => return Some(Tier::None),
            other => println!("unrecognized: {other:?} — 1 or 2"),
        }
    }
}

fn confirm(q: &str) -> bool {
    print!("{q} [y/N]: ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim(), "y" | "Y" | "yes")
}

fn have_ssh_keygen() -> bool {
    !matches!(
        Command::new("ssh-keygen").arg("-Y").output(),
        Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
    )
}

/// Run with inherited stdio so PIN/touch/passphrase prompts reach the user.
fn run_interactive(cmd: &mut Command) -> bool {
    cmd.stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Sign a temp message with `key`, verify via ssh-keygen AND verify_pure
/// against `signers`. Both must say yes.
fn round_trip(key: &Path, signers: &Path) -> bool {
    let dir = match tempfile_dir() {
        Some(d) => d,
        None => return false,
    };
    let msg_path = dir.join("enroll-roundtrip.msg");
    let msg = b"rotten-apple enrollment round-trip\n";
    if std::fs::write(&msg_path, msg).is_err() {
        return false;
    }
    let signed = run_interactive(Command::new("ssh-keygen").args([
        "-Y", "sign",
        "-n", NS_STAGE,
        "-f", &key.to_string_lossy(),
        &msg_path.to_string_lossy(),
    ]));
    if !signed {
        return false;
    }
    let sig_path = dir.join("enroll-roundtrip.msg.sig");

    // Verifier 1: the dom0 pure-Rust path.
    let pure_ok = matches!(
        verify_pure(msg, &sig_path, signers, NS_STAGE),
        Ok(Verdict::Verified { .. })
    );
    // Verifier 2: OpenSSH.
    let openssh_ok = Command::new("ssh-keygen")
        .args(["-Y", "verify", "-f"])
        .arg(signers)
        .args(["-I", "rotten-apple", "-n", NS_STAGE, "-s"])
        .arg(&sig_path)
        .stdin(std::fs::File::open(&msg_path).map(Stdio::from).unwrap_or(Stdio::null()))
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    let _ = std::fs::remove_file(&msg_path);
    let _ = std::fs::remove_file(&sig_path);
    pure_ok && openssh_ok
}

fn tempfile_dir() -> Option<PathBuf> {
    let d = std::env::temp_dir().join(format!("ra-enroll-{}", std::process::id()));
    std::fs::create_dir_all(&d).ok()?;
    Some(d)
}
