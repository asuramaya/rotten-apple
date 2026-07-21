//! The seal — producing an SSHSIG over a message, mudra-shaped.
//!
//! This is the mirror of [`crate::verify`]: verify is the pure-Rust reader
//! that runs everywhere including dropbear-only dom0; sign is the WRITER,
//! and it deliberately shells to `ssh-keygen -Y sign` rather than
//! reimplementing FIDO2. The rationale is mudra's, adopted for the family
//! (decision b6d8a39, 48060f6a): the seal desk NEVER holds key material.
//! The private halves are FIDO2-resident and non-extractable; ssh-keygen
//! drives the authenticator; and the one act this code cannot and will not
//! do is the physical touch — that is the operator's hand, by design.
//!
//! Where it runs: any context where the key and `ssh-keygen` meet. On bare
//! metal that is the operator's own box (the mudra desk). For dev-from-
//! inside it is the GUEST, once dom0 usbip-exports the YubiKey to it
//! (ruling 48060f6a) — the guest is full OpenSSH, so it becomes its own
//! seal desk with the touch still landing on the physical key.
//!
//! Every product of this module is re-verified before use by the pure-Rust
//! verifier on the far side (the staging promote gate), so a
//! wrong-namespace or software-key signature this produced would be caught
//! there regardless. The checks here are ergonomic, not the trust boundary.

use std::path::{Path, PathBuf};
use std::process::Command;

/// A signing request. `key_handle` is the ssh-keygen `-f` argument — the
/// private-key file (for an sk key, the on-disk handle whose secret lives
/// in hardware). `namespace` is the SSHSIG `-n` domain, which MUST match
/// what the far-side verifier demands ([`crate::NS_STAGE`] for boot
/// assets).
#[derive(Debug, Clone)]
pub struct SealRequest {
    pub key_handle: PathBuf,
    pub namespace: String,
    /// The file to sign. The signature is written beside it as
    /// `<message>.sig` — the ssh-keygen convention dom0's pending-candidate
    /// sidecar (`SHA256SUMS.sig`) expects.
    pub message: PathBuf,
}

#[derive(Debug)]
pub enum SealError {
    /// `ssh-keygen` is not on PATH — this context can't sign (e.g. a
    /// dropbear-only dom0; sign elsewhere and courier the .sig).
    ToolMissing,
    /// The message or key handle does not exist.
    NotFound(PathBuf),
    /// ssh-keygen ran and failed — stderr carried through. A user
    /// declining the touch, an absent authenticator, or a wrong PIN all
    /// land here.
    Keygen(String),
    /// ssh-keygen reported success but the `.sig` never appeared.
    NoSignature(PathBuf),
    Io(String),
}

impl std::fmt::Display for SealError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SealError::ToolMissing => f.write_str(
                "ssh-keygen not found — this machine cannot seal; sign where \
                 the key lives and courier SHA256SUMS.sig",
            ),
            SealError::NotFound(p) => write!(f, "not found: {}", p.display()),
            SealError::Keygen(e) => write!(f, "ssh-keygen -Y sign failed: {e}"),
            SealError::NoSignature(p) => {
                write!(f, "ssh-keygen reported success but {} was not written", p.display())
            }
            SealError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for SealError {}

/// The `.sig` path ssh-keygen writes for a given message.
pub fn signature_path(message: &Path) -> PathBuf {
    let mut s = message.as_os_str().to_os_string();
    s.push(".sig");
    PathBuf::from(s)
}

/// The argv ssh-keygen is invoked with — pulled out as a pure function so
/// the exact command (namespace placement, `-Y sign`, the handle) is unit-
/// testable without a key or the binary present.
pub fn keygen_argv(req: &SealRequest) -> Vec<String> {
    vec![
        "-Y".into(),
        "sign".into(),
        "-n".into(),
        req.namespace.clone(),
        "-f".into(),
        req.key_handle.to_string_lossy().into_owned(),
        req.message.to_string_lossy().into_owned(),
    ]
}

/// Whether this machine can seal at all (ssh-keygen present).
pub fn can_seal() -> bool {
    which_ssh_keygen().is_some()
}

fn which_ssh_keygen() -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join("ssh-keygen"))
        .find(|p| p.is_file())
}

/// Run the seal. Blocks on the operator's touch. Returns the `.sig` path.
///
/// `on_touch` fires just before ssh-keygen is spawned — the caller uses it
/// to surface the "👆 touch your key now" prompt (the desk lights up, in
/// mudra's words). The far side re-verifies, so this never has to be the
/// trust boundary.
pub fn seal(req: &SealRequest, on_touch: impl FnOnce()) -> Result<PathBuf, SealError> {
    if !req.message.is_file() {
        return Err(SealError::NotFound(req.message.clone()));
    }
    if !req.key_handle.is_file() {
        return Err(SealError::NotFound(req.key_handle.clone()));
    }
    if which_ssh_keygen().is_none() {
        return Err(SealError::ToolMissing);
    }
    // ssh-keygen refuses to overwrite; clear any stale sig first.
    let sig = signature_path(&req.message);
    let _ = std::fs::remove_file(&sig);

    on_touch();
    // The PIN + touch are a DELIBERATE terminal ceremony — the operator is
    // sitting at the console. On a GNOME session DISPLAY is set, so
    // ssh-keygen tries to route the PIN prompt through a GUI helper
    // (/usr/bin/ssh-askpass) instead of the terminal; when that binary isn't
    // installed it dies with "ssh_askpass: exec(...): No such file or
    // directory" and the seal fails in a way that reads as "key not
    // detected" (operator seal failure 2026-07-21). Force the PIN prompt
    // back to the terminal, and strip DISPLAY/SSH_ASKPASS from the child so
    // it can never re-trigger a GUI helper that may be absent.
    let out = Command::new("ssh-keygen")
        .args(keygen_argv(req))
        .env("SSH_ASKPASS_REQUIRE", "never")
        .env_remove("DISPLAY")
        .env_remove("SSH_ASKPASS")
        .output()
        .map_err(|e| SealError::Io(e.to_string()))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(SealError::Keygen(if err.is_empty() {
            format!("exit {}", out.status)
        } else {
            err
        }));
    }
    if !sig.is_file() {
        return Err(SealError::NoSignature(sig));
    }
    Ok(sig)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argv_places_namespace_and_handle_exactly() {
        let req = SealRequest {
            key_handle: PathBuf::from("/home/op/.ssh/asuramaya-master/id_asuramaya_master_1"),
            namespace: crate::NS_STAGE.to_string(),
            message: PathBuf::from("/run/cand/SHA256SUMS"),
        };
        assert_eq!(
            keygen_argv(&req),
            vec![
                "-Y",
                "sign",
                "-n",
                "rotten-apple-stage",
                "-f",
                "/home/op/.ssh/asuramaya-master/id_asuramaya_master_1",
                "/run/cand/SHA256SUMS",
            ]
        );
    }

    #[test]
    fn signature_path_is_the_ssh_keygen_convention() {
        assert_eq!(
            signature_path(Path::new("/x/SHA256SUMS")),
            PathBuf::from("/x/SHA256SUMS.sig")
        );
    }

    #[test]
    fn seal_refuses_a_missing_message_before_touching_the_key() {
        let mut touched = false;
        let req = SealRequest {
            key_handle: PathBuf::from("/nonexistent/key"),
            namespace: crate::NS_STAGE.to_string(),
            message: PathBuf::from("/nonexistent/SHA256SUMS"),
        };
        let r = seal(&req, || touched = true);
        assert!(matches!(r, Err(SealError::NotFound(_))));
        assert!(!touched, "must not prompt for a touch when inputs are missing");
    }
}
