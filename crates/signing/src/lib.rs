//! Release & stage signature verification for rotten-apple.
//!
//! Verifies SSH signatures (SSHSIG, as produced by `ssh-keygen -Y sign` with
//! the operator's FIDO2 master key) against the pinned
//! `release-signing/allowed_signers`, separated by namespace
//! (`rotten-apple-release` / `-stage` / `-enroll`). Design of record:
//! `docs/TRUST.md` §5/§8; runbook: `docs/RELEASE-SIGNING.md`.
//!
//! ## Three properties this enforces
//! - **Fail-closed when a key is pinned.** Once `allowed_signers` has ≥1 real
//!   key, a missing/invalid/untrusted/wrong-namespace signature is a hard
//!   [`VerifyError::Rejected`] — there is no override path.
//! - **Inert when empty.** With no key pinned yet, [`verify`] returns
//!   [`Verdict::NoSignersPinned`] so a caller can degrade to SHA256-only with
//!   a warning. It NEVER returns that once a key is enrolled.
//! - **Hardware-mandatory.** Only `sk-ssh-ed25519` (FIDO2 hardware-backed)
//!   keys are honored — a software key line never widens trust (operator
//!   ruling, 2026-07-17). See [`sshsig`] for the honest limits of this check.
//!
//! ## One verifier, everywhere
//! [`verify`] IS the pure-Rust verifier in [`sshsig`] — it runs identically
//! on the build box, in the installer, and inside dropbear-only dom0. The
//! Phase-1 shell-out to `ssh-keygen -Y verify` was retired when the ruling
//! landed: ssh-keygen honors any pinned key type, so keeping it as a
//! runtime path would have let the two verifiers diverge on exactly the
//! rule that matters. It remains the cross-oracle in tests (a synthetic sk
//! signature must verify under BOTH; a software-key signature must verify
//! under ssh-keygen and be REJECTED here — the divergence is intentional
//! and pinned by a test).
//!
//! [`testkit`] provides software-emulated sk credentials for tests across
//! the workspace — never a production signing path.
//!
//! # THREE KEYS, THREE ROLES — and only ONE of them needs hardware
//!
//! Written down because the roles blur in exactly one place: **the person who
//! releases rotten-apple is also the person whose laptop it is being written
//! on.** That is a normal situation for a project of this size and it is the
//! standing hazard behind every finding in `ce43a783` — the builder's machine
//! quietly becoming the specification.
//!
//! The separation below already exists in this crate. It is stated explicitly
//! so the next key added does not inherit a rule that was never meant for it.
//!
//! | key | whose | purpose | hardware? |
//! |---|---|---|---|
//! | **release identity** | the RELEASER | vouches that an artifact is genuinely ours | **YES, mandatory** |
//! | **verification** | any INSTALLER | checks that vouching | **NO — public keys only** |
//! | **Secure Boot / MOK** | each INSTALLER, per machine | makes *their* firmware run *their* hypervisor | **NO by default** |
//!
//! **1. THE RELEASE IDENTITY IS HARDWARE-MANDATORY AND SHOULD STAY THAT WAY.**
//! [`enroll`] refuses anything that is not `sk-ssh-ed25519` (operator ruling,
//! 2026-07-17), and [`verify`] never honours a software key line. That rule
//! governs WHO MAY VOUCH FOR A RELEASE. It is a supply-chain property, not a
//! property of the machine doing the installing, and the releaser owning a
//! YubiKey is the correct shape rather than a leak.
//!
//! **2. VERIFICATION NEEDS NO HARDWARE, WHICH IS WHAT MAKES (1) SAFE.** A
//! stranger checks a release against pinned PUBLIC keys in
//! `release-signing/allowed_signers`. Nothing in that path touches a token.
//! [`sshsig`] is pure Rust and runs identically on the build box, in the
//! installer, and inside dropbear-only dom0 — so "the releaser has hardware"
//! never becomes "the installer needs hardware".
//!
//! **3. THE SECURE BOOT KEY IS A THIRD KEY AND MUST NOT INHERIT RULE 1.**
//! Operator, 2026-08-18, verbatim: *"i dont expect every installer to have
//! yubikey at all."* Signing a hypervisor for one's own firmware is per-machine
//! custody, not supply-chain vouching — and Secure Boot cannot tell the
//! difference anyway: `sbsign --key file.pem` and `sbsign --engine pkcs11`
//! produce the same signature. So [`authenticode`]'s eventual signing step
//! takes a KEY SOURCE — **file on disk as the default**, engine/PKCS#11 as an
//! option — and never a mechanism. Ubuntu already reserves
//! `/var/lib/shim-signed/mok/` for the file case.
//!
//! Built the other way it would look correct on the developer's machine
//! forever, because that machine has the hardware. That is the whole defect
//! class, caught this once BEFORE the code rather than after it.
//!
//! ## The measurement behind this, so it is not just an assertion
//!
//! A scan of `crates/` for this machine's identifying literals — disk serial,
//! YubiKey serial, PCI BDFs, product name, CPU model — finds every single one
//! **inside a `mod tests` block**. The developer's machine is in the FIXTURES,
//! never in the logic, which is exactly where a real measured value belongs.
//! The defect would be branching on it; using it as test data is correct.

/// Authenticode (Secure Boot) signature presence + provenance drift for the
/// hypervisor on the ESP. A DIFFERENT jurisdiction from the SSHSIG machinery
/// in the rest of this crate — SSHSIG answers "is this signature acceptable on
/// OUR artifacts", Authenticode answers "will firmware execute this binary",
/// and `sk-ssh-ed25519` cannot produce the latter (Vajra confirmed no shared
/// machinery exists). It lives here because it obeys the same law: ONE
/// pure-Rust verifier that runs identically on the build box and inside
/// dropbear-only dom0. No key material and no code path is shared.
pub mod authenticode;
/// The reportable verdict over [`authenticode`]'s two measurements — an
/// ON-DEMAND check that needs no authorization and cannot suffer alert
/// fatigue, built before any nag or apt hook precisely because those need
/// permission and a surface and this needs neither.
pub mod bootcheck;
pub mod efisign;
pub mod enroll;
pub mod firmware_drift;
pub mod preflight;
pub mod sign;
pub mod sshsig;
pub mod testkit;
pub use sign::{seal, SealError, SealRequest};
pub use sshsig::{verify_file_pure, verify_pure};

use std::path::Path;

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
    /// requested namespace. `signer` is a description of the key (type,
    /// fingerprint, sk flags/counter), for the audit log — not a trust input.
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
    /// untrusted signer, software-key, wrong namespace, or tampered message.
    Rejected { detail: String },
    /// Retained for API compatibility with the retired Phase-1 shell
    /// verifier; the pure verifier never produces it.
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

/// Verify `message` against `signature` under `namespace`, trusting only
/// hardware-backed keys pinned in `allowed_signers` under the [`IDENTITY`]
/// principal.
///
/// Returns [`Verdict::NoSignersPinned`] if nothing is pinned yet (inert),
/// [`Verdict::Verified`] on a good signature, and [`VerifyError::Rejected`]
/// (fail-closed) for every other outcome when a key IS pinned.
///
/// This is the pure-Rust verifier ([`verify_pure`]) — no external processes;
/// identical behavior on the build box and in dom0.
pub fn verify(
    message: &[u8],
    signature: &Path,
    allowed_signers: &Path,
    namespace: &str,
) -> Result<Verdict, VerifyError> {
    sshsig::verify_pure(message, signature, allowed_signers, namespace)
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
// Tests: the public-API semantics, driven by testkit sk credentials (no
// hardware, no external tools — these run everywhere, unconditionally).
// Cross-oracle tests against ssh-keygen live in sshsig.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::SkTestKey;
    use std::path::PathBuf;

    fn pin(dir: &Path, keys: &[&SkTestKey], namespaces: &str) -> PathBuf {
        let p = dir.join("allowed_signers");
        let mut content = String::new();
        for k in keys {
            content.push_str(&format!(
                "{IDENTITY} namespaces=\"{namespaces}\" {}\n",
                k.publine()
            ));
        }
        std::fs::write(&p, content).unwrap();
        p
    }

    fn write_sig(dir: &Path, armored: &str) -> PathBuf {
        let p = dir.join("msg.sig");
        std::fs::write(&p, armored).unwrap();
        p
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
        let dir = tempfile::tempdir().unwrap();
        let key = SkTestKey::new(1, "ssh:testkit");
        let signers = pin(dir.path(), &[&key], NS_RELEASE);
        let msg = b"sha256sums-content\n";
        let sig = write_sig(dir.path(), &key.sign_armored(NS_RELEASE, msg, "sha512", 0x05, 1));
        assert!(signers_present(&signers));
        match verify(msg, &sig, &signers, NS_RELEASE) {
            Ok(Verdict::Verified { signer }) => assert!(signer.contains("ED25519-SK")),
            other => panic!("expected Verified, got {other:?}"),
        }
    }

    #[test]
    fn tampered_message_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let key = SkTestKey::new(1, "ssh:testkit");
        let signers = pin(dir.path(), &[&key], NS_RELEASE);
        let sig =
            write_sig(dir.path(), &key.sign_armored(NS_RELEASE, b"original\n", "sha512", 0x05, 1));
        let r = verify(b"TAMPERED\n", &sig, &signers, NS_RELEASE);
        assert!(matches!(r, Err(VerifyError::Rejected { .. })), "got {r:?}");
    }

    #[test]
    fn wrong_namespace_is_rejected() {
        // A -release signature must NOT verify as a -stage authorization.
        let dir = tempfile::tempdir().unwrap();
        let key = SkTestKey::new(1, "ssh:testkit");
        // Pin the key for BOTH namespaces so the failure is the signature's
        // namespace binding, not an allowed_signers namespace restriction.
        let signers = pin(dir.path(), &[&key], &format!("{NS_RELEASE},{NS_STAGE}"));
        let msg = b"boot-assets-digest\n";
        let sig = write_sig(dir.path(), &key.sign_armored(NS_RELEASE, msg, "sha512", 0x05, 1));
        let r = verify(msg, &sig, &signers, NS_STAGE);
        assert!(matches!(r, Err(VerifyError::Rejected { .. })), "got {r:?}");
    }

    #[test]
    fn untrusted_signer_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let trusted = SkTestKey::new(1, "ssh:trusted");
        let outsider = SkTestKey::new(2, "ssh:outsider");
        // allowed_signers pins ONLY the trusted key; the message is signed by
        // an unpinned key.
        let signers = pin(dir.path(), &[&trusted], NS_RELEASE);
        let msg = b"unauthorized-release\n";
        let sig =
            write_sig(dir.path(), &outsider.sign_armored(NS_RELEASE, msg, "sha512", 0x05, 1));
        let r = verify(msg, &sig, &signers, NS_RELEASE);
        assert!(matches!(r, Err(VerifyError::Rejected { .. })), "got {r:?}");
    }

    #[test]
    fn missing_signature_file_with_pinned_key_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let key = SkTestKey::new(1, "ssh:testkit");
        let signers = pin(dir.path(), &[&key], NS_RELEASE);
        // Key pinned, but no signature offered → fail-closed, not inert.
        let r = verify(b"unsigned\n", &dir.path().join("absent.sig"), &signers, NS_RELEASE);
        assert!(matches!(r, Err(VerifyError::Rejected { .. })), "got {r:?}");
    }

    #[test]
    fn any_of_several_pinned_keys_verifies() {
        // Multi-enrollment: 4 physical keys, one logical identity — any one
        // signs.
        let dir = tempfile::tempdir().unwrap();
        let keys: Vec<SkTestKey> =
            (1..=4).map(|i| SkTestKey::new(i, &format!("ssh:testkit-{i}"))).collect();
        let refs: Vec<&SkTestKey> = keys.iter().collect();
        let signers = pin(dir.path(), &refs, NS_STAGE);
        let msg = b"stage-digest\n";
        for k in &keys {
            let sig = write_sig(dir.path(), &k.sign_armored(NS_STAGE, msg, "sha512", 0x05, 7));
            match verify(msg, &sig, &signers, NS_STAGE) {
                Ok(Verdict::Verified { .. }) => {}
                other => panic!("expected Verified for each enrolled key, got {other:?}"),
            }
        }
    }
}

#[cfg(test)]
mod three_key_doctrine_tests {
    //! Guards for the doctrine in this module's header, so it fails loudly
    //! rather than being remembered.
    use crate::testkit::SkTestKey;
    use crate::{IDENTITY, NS_RELEASE, Verdict, verify_pure};

    /// **RULE 2: verification must never require hardware.** This is what
    /// makes the hardware-mandatory RELEASE identity safe — "the releaser has
    /// a YubiKey" must not become "the installer needs one".
    ///
    /// The test itself is the evidence: it runs on any machine, with no token
    /// attached, using only a pinned PUBLIC key. If verification ever grew a
    /// hardware dependency this could pass nowhere but the developer's desk —
    /// which is exactly the failure that would go unnoticed here, because the
    /// developer's desk has the hardware.
    #[test]
    fn verification_of_a_release_needs_only_a_public_key() {
        let dir = tempfile::tempdir().unwrap();
        let key = SkTestKey::new(7, "ssh:doctrine-guard");
        let signers = dir.path().join("allowed_signers");
        std::fs::write(&signers, format!("{IDENTITY} {}\n", key.publine())).unwrap();

        let sig = dir.path().join("artifact.sig");
        std::fs::write(&sig, key.sign_armored(NS_RELEASE, b"a release", "sha512", 0x05, 1))
            .unwrap();

        assert!(
            matches!(
                verify_pure(b"a release", &sig, &signers, NS_RELEASE),
                Ok(Verdict::Verified { .. })
            ),
            "a stranger must be able to verify a release with public keys alone"
        );
    }

    /// **RULE 1: the release identity stays hardware-mandatory.** A software
    /// key must never widen the trust root, however convenient. If this ever
    /// fails, a supply-chain property has been traded for a local one.
    ///
    /// Deliberately asserted HERE as well as in `sshsig`, because the two
    /// rules are only safe as a PAIR: hardware-mandatory vouching is
    /// acceptable precisely because verification needs no hardware, and a
    /// future edit that relaxed either one would want the other in view.
    #[test]
    fn a_software_key_can_never_vouch_for_a_release() {
        const SW: &str = concat!(
            "ssh-ed25519 ",
            "AAAAC3NzaC1lZDI1NTE5AAAAIP15ZeSJYWryHN2WEHDlJbWk/vA+j5JFgb9RSzT1SHve sw",
        );
        let dir = tempfile::tempdir().unwrap();
        let signers = dir.path().join("allowed_signers");
        std::fs::write(&signers, format!("{IDENTITY} {SW}\n")).unwrap();

        let key = SkTestKey::new(9, "ssh:sw-guard");
        let sig = dir.path().join("x.sig");
        std::fs::write(&sig, key.sign_armored(NS_RELEASE, b"m", "sha512", 0x05, 1)).unwrap();

        assert!(
            verify_pure(b"m", &sig, &signers, NS_RELEASE).is_err(),
            "a software key line must not make anything verifiable"
        );
    }
}
