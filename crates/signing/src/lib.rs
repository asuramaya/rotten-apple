//! Release & stage signature verification for rotten-apple.
//!
//! Verifies SSH signatures (SSHSIG, as produced by `ssh-keygen -Y sign` with
//! the operator's FIDO2 master key) against the pinned
//! `release-signing/allowed_signers`, separated by namespace
//! (`rotten-apple-release` / `-stage` / `-enroll`). Design of record:
//! `docs/TRUST.md` §5/§8; runbook: `docs/RELEASE-SIGNING.md`.
//!
//! ## Two properties this enforces
//! - **Fail-closed when a key is pinned.** Once `allowed_signers` has ≥1 real
//!   key, a missing/invalid/untrusted/wrong-namespace signature is a hard
//!   [`VerifyError::Rejected`] — there is no override path.
//! - **Inert when empty.** With no key pinned yet (today's state), [`verify`]
//!   returns [`Verdict::NoSignersPinned`] so a caller can degrade to
//!   SHA256-only with a warning. It NEVER returns that once a key is enrolled.
//!
//! ## Phase 1 (this module): shell to OpenSSH
//! `verify` shells to `ssh-keygen -Y verify`, leaning on OpenSSH's own,
//! battle-tested SSHSIG verification. A verifier that is subtly wrong is worse
//! than none (false confidence), so Phase 1 does not reimplement the crypto.
//! This is correct on the installer / build box, which ship OpenSSH.
//!
//! ## Phase 2 (shipped): [`verify_pure`] — dom0 has no ssh-keygen
//! ThinDom0 ships dropbear, not OpenSSH, so the stage-verification path in dom0
//! cannot shell here. [`sshsig`] is the pure-Rust SSHSIG verifier with the
//! same contract ([`verify_pure`]/[`verify_file_pure`]), proven against a
//! real YubiKey-produced sk signature (committed fixture) and cross-checked
//! against OpenSSH as an oracle in both directions. dom0-side callers
//! (the stage gate) use it; the shell path below remains for build-box /
//! installer contexts where leaning on OpenSSH's own verifier is preferable.

pub mod enroll;
pub mod sshsig;
pub use sshsig::{verify_file_pure, verify_pure};

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

/// The principal every rotten-apple signature is issued under (the `-I` /
/// allowed_signers principal). One principal, N pinned keys.
pub const IDENTITY: &str = "rotten-apple";

/// Distribution artifacts (installer, lift binary, updates).
pub const NS_RELEASE: &str = "rotten-apple-release";
/// dom0 boot-asset stage authorization (the build-from-inside gate, #20).
pub const NS_STAGE: &str = "rotten-apple-stage";
/// Mesh node enrollment (endgame).
pub const NS_ENROLL: &str = "rotten-apple-enroll";

/// Outcome of a verification that did not error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// A trusted signer's signature verified over the exact message, under the
    /// requested namespace. `signer` is OpenSSH's description of the key
    /// (fingerprint), for the audit log — not a trust input.
    Verified { signer: String },
    /// `allowed_signers` pins no keys yet — verification is INERT. The caller
    /// decides whether to degrade (SHA256-only + warn) or refuse. Never
    /// returned once a real key is pinned.
    NoSignersPinned,
}

/// Why a verification failed. `Rejected` is the fail-closed abort; its
/// `detail` is for logs, not for callers to branch on (no partial-trust).
#[derive(Debug)]
pub enum VerifyError {
    /// A key is pinned but the signature did not verify: absent, malformed,
    /// untrusted signer, wrong namespace, or tampered message.
    Rejected { detail: String },
    /// `ssh-keygen` is not on PATH — Phase 1 requires OpenSSH on the verifying
    /// host. (dom0's Phase 2 verifier will not hit this.)
    ToolMissing,
    /// I/O while setting up verification.
    Io(std::io::Error),
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VerifyError::Rejected { detail } => write!(f, "signature rejected: {detail}"),
            VerifyError::ToolMissing => f.write_str("ssh-keygen not found on PATH"),
            VerifyError::Io(e) => write!(f, "io error: {e}"),
        }
    }
}

impl std::error::Error for VerifyError {}

/// Does `allowed_signers` pin at least one real key? A line counts unless it is
/// blank or a `#` comment. This is the switch between fail-closed (true) and
/// inert-degrade (false).
pub fn signers_present(allowed_signers: &Path) -> bool {
    match std::fs::read_to_string(allowed_signers) {
        Ok(s) => s.lines().any(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#')
        }),
        Err(_) => false,
    }
}

/// Verify `message` against `signature` under `namespace`, trusting only keys
/// pinned in `allowed_signers` under the [`IDENTITY`] principal.
///
/// Returns [`Verdict::NoSignersPinned`] if nothing is pinned yet (inert),
/// [`Verdict::Verified`] on a good signature, and [`VerifyError::Rejected`]
/// (fail-closed) for every other outcome when a key IS pinned.
pub fn verify(
    message: &[u8],
    signature: &Path,
    allowed_signers: &Path,
    namespace: &str,
) -> Result<Verdict, VerifyError> {
    if !signers_present(allowed_signers) {
        return Ok(Verdict::NoSignersPinned);
    }
    // A pinned key means verification is mandatory. A missing signature file is
    // a rejection, not an I/O excuse to fall through.
    if !signature.is_file() {
        return Err(VerifyError::Rejected {
            detail: "no signature file present".into(),
        });
    }

    let mut child = match Command::new("ssh-keygen")
        .arg("-Y").arg("verify")
        .arg("-f").arg(allowed_signers)
        .arg("-I").arg(IDENTITY)
        .arg("-n").arg(namespace)
        .arg("-s").arg(signature)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(VerifyError::ToolMissing),
        Err(e) => return Err(VerifyError::Io(e)),
    };

    // ssh-keygen -Y verify reads the signed message from stdin.
    child
        .stdin
        .take()
        .expect("stdin piped")
        .write_all(message)
        .map_err(VerifyError::Io)?;
    let out = child.wait_with_output().map_err(VerifyError::Io)?;

    if out.status.success() {
        // "Good \"<ns>\" signature for rotten-apple with ED25519 key SHA256:..."
        // lands on stderr; keep it for the audit line. Not a trust input — the
        // exit status is the verdict.
        let signer = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Ok(Verdict::Verified { signer })
    } else {
        Err(VerifyError::Rejected {
            detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        })
    }
}

/// Convenience: read `message_path` and [`verify`] its bytes. Used by the
/// release path, where the signed message is the `SHA256SUMS` file.
pub fn verify_file(
    message_path: &Path,
    signature: &Path,
    allowed_signers: &Path,
    namespace: &str,
) -> Result<Verdict, VerifyError> {
    let message = std::fs::read(message_path).map_err(VerifyError::Io)?;
    verify(&message, signature, allowed_signers, namespace)
}

// ---------------------------------------------------------------------------
// Tests. These shell to ssh-keygen with a SOFTWARE ed25519 key (not a hardware
// sk key) to prove the mechanism end to end — the same approach the fleet used
// for phanspeed. They self-skip if ssh-keygen is absent (e.g. a minimal CI).

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// True if `ssh-keygen` runs at all. `-Y` with no subcommand exits
    /// non-zero, but it EXECUTES — only a NotFound spawn means the tool is
    /// absent and the test should self-skip.
    fn have_ssh_keygen() -> bool {
        !matches!(
            Command::new("ssh-keygen").arg("-Y").output(),
            Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
        )
    }

    /// Generate a software ed25519 keypair; return (private key path, pubkey line).
    fn gen_key(dir: &Path, name: &str) -> (PathBuf, String) {
        let key = dir.join(name);
        let st = Command::new("ssh-keygen")
            .args(["-t", "ed25519", "-N", "", "-C", "test", "-f"])
            .arg(&key)
            .output()
            .expect("ssh-keygen keygen");
        assert!(st.status.success(), "keygen failed: {:?}", st);
        let publine = std::fs::read_to_string(dir.join(format!("{name}.pub"))).unwrap();
        (key, publine.trim().to_string())
    }

    /// Write an allowed_signers pinning `publine` for the given namespaces.
    fn write_signers(dir: &Path, publine: &str, namespaces: &str) -> PathBuf {
        let p = dir.join("allowed_signers");
        // Format: <principal> namespaces="..." <keytype> <key> [comment]
        let line = format!("{IDENTITY} namespaces=\"{namespaces}\" {publine}\n");
        std::fs::write(&p, line).unwrap();
        p
    }

    /// Sign `message` with `key` under `namespace`; return the .sig path.
    fn sign(dir: &Path, key: &Path, message: &[u8], namespace: &str) -> PathBuf {
        let msg = dir.join("msg");
        std::fs::write(&msg, message).unwrap();
        let st = Command::new("ssh-keygen")
            .args(["-Y", "sign", "-n", namespace, "-f"])
            .arg(key)
            .arg(&msg)
            .output()
            .expect("ssh-keygen sign");
        assert!(st.status.success(), "sign failed: {:?}", st);
        dir.join("msg.sig")
    }

    #[test]
    fn empty_signers_is_inert() {
        let dir = tempfile::tempdir().unwrap();
        let signers = dir.path().join("allowed_signers");
        std::fs::write(&signers, "# only comments\n\n").unwrap();
        assert!(!signers_present(&signers));
        // No sig file needed — inert short-circuits before touching it.
        let v = verify(b"anything", &dir.path().join("nope.sig"), &signers, NS_RELEASE).unwrap();
        assert_eq!(v, Verdict::NoSignersPinned);
    }

    #[test]
    fn valid_signature_verifies() {
        if !have_ssh_keygen() { return; }
        let dir = tempfile::tempdir().unwrap();
        let (key, publine) = gen_key(dir.path(), "k");
        let signers = write_signers(dir.path(), &publine, NS_RELEASE);
        let msg = b"sha256sums-content\n";
        let sig = sign(dir.path(), &key, msg, NS_RELEASE);
        assert!(signers_present(&signers));
        match verify(msg, &sig, &signers, NS_RELEASE) {
            Ok(Verdict::Verified { .. }) => {}
            other => panic!("expected Verified, got {other:?}"),
        }
    }

    #[test]
    fn tampered_message_is_rejected() {
        if !have_ssh_keygen() { return; }
        let dir = tempfile::tempdir().unwrap();
        let (key, publine) = gen_key(dir.path(), "k");
        let signers = write_signers(dir.path(), &publine, NS_RELEASE);
        let sig = sign(dir.path(), &key, b"original\n", NS_RELEASE);
        let r = verify(b"TAMPERED\n", &sig, &signers, NS_RELEASE);
        assert!(matches!(r, Err(VerifyError::Rejected { .. })), "got {r:?}");
    }

    #[test]
    fn wrong_namespace_is_rejected() {
        // A -release signature must NOT verify as a -stage authorization.
        if !have_ssh_keygen() { return; }
        let dir = tempfile::tempdir().unwrap();
        let (key, publine) = gen_key(dir.path(), "k");
        // Pin the key for BOTH namespaces so the failure is the signature's
        // namespace binding, not an allowed_signers namespace restriction.
        let signers = write_signers(
            dir.path(), &publine, &format!("{NS_RELEASE},{NS_STAGE}"));
        let msg = b"boot-assets-digest\n";
        let sig = sign(dir.path(), &key, msg, NS_RELEASE);
        let r = verify(msg, &sig, &signers, NS_STAGE);
        assert!(matches!(r, Err(VerifyError::Rejected { .. })), "got {r:?}");
    }

    #[test]
    fn untrusted_signer_is_rejected() {
        if !have_ssh_keygen() { return; }
        let dir = tempfile::tempdir().unwrap();
        let (_trusted, trusted_pub) = gen_key(dir.path(), "trusted");
        let (attacker, _attacker_pub) = gen_key(dir.path(), "attacker");
        // allowed_signers pins ONLY the trusted key; the message is signed by
        // the attacker's key.
        let signers = write_signers(dir.path(), &trusted_pub, NS_RELEASE);
        let msg = b"malicious-release\n";
        let sig = sign(dir.path(), &attacker, msg, NS_RELEASE);
        let r = verify(msg, &sig, &signers, NS_RELEASE);
        assert!(matches!(r, Err(VerifyError::Rejected { .. })), "got {r:?}");
    }

    #[test]
    fn missing_signature_file_with_pinned_key_is_rejected() {
        if !have_ssh_keygen() { return; }
        let dir = tempfile::tempdir().unwrap();
        let (_key, publine) = gen_key(dir.path(), "k");
        let signers = write_signers(dir.path(), &publine, NS_RELEASE);
        // Key pinned, but no signature offered → fail-closed, not inert.
        let r = verify(b"unsigned\n", &dir.path().join("absent.sig"), &signers, NS_RELEASE);
        assert!(matches!(r, Err(VerifyError::Rejected { .. })), "got {r:?}");
    }
}
