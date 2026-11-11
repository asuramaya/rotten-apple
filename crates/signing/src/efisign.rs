//! Signing `xen.efi` for Secure Boot — and PROVING the signing half on the
//! desk, before a reboot is spent.
//!
//! ## Why this exists separately from a reboot
//!
//! The operator's remaining acts are: a second PIV key, one MokManager
//! visit enrolling both certs, and a boot. As it stands that boot tests
//! TWO things at once — that the signature is valid, and that the
//! enrolment took — so a failure does not say which. This project has
//! already paid for that mistake: bundled boot-path changes ambiguate
//! failures and waste reboot cycles, which is why the standing rule is
//! ONE VARIABLE AT A TIME.
//!
//! Signing is provable with no reboot at all: sign a COPY, verify it
//! against the cert, and confirm the result is what firmware would accept.
//! Then the boot tests only the enrolment.
//!
//! ## Key SOURCE, not key MECHANISM
//!
//! Operator ruling d13abfc3: custody and trust distribution are
//! independent axes, and the signing path must take a key SOURCE rather
//! than a mechanism. A file key and a PIV token differ in where the
//! private key lives and in whether a human must touch something — NOT in
//! what gets produced. Same command shape, same verification, one enum.
//!
//! That is also what makes the desk proof worth anything: the pipeline
//! exercised with a software key is the SAME pipeline, so the only
//! untested variable left is the source itself.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Where the signing key lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySource {
    /// A key and cert on disk. Can sign unattended — which is the whole
    /// reason a release key must NOT be one (ruling 5e76c040).
    File { key: PathBuf, cert: PathBuf },
    /// A PIV token via the PKCS#11 engine. Requires PIN + touch per
    /// signature, so it CANNOT sign unattended, by design.
    Piv {
        /// PKCS#11 URI or slot identifier handed to the engine.
        id: String,
        /// The certificate, exported from the token, as a file — sbsign
        /// needs the cert even when the private key is remote.
        cert: PathBuf,
    },
}

impl KeySource {
    /// Can this source produce a signature without a human present?
    ///
    /// Not a capability query — a POLICY input. A release must be signed
    /// by something that cannot be used while the releaser is asleep.
    pub fn signs_unattended(&self) -> bool {
        matches!(self, KeySource::File { .. })
    }
    pub fn cert(&self) -> &Path {
        match self {
            KeySource::File { cert, .. } | KeySource::Piv { cert, .. } => cert,
        }
    }
}

/// The argv for signing `input` to `output`. Pure — the command is worth
/// testing without running it, and worth PRINTING for an operator who
/// wants to run it themselves.
pub fn sign_argv(src: &KeySource, input: &Path, output: &Path) -> Vec<String> {
    let mut v = vec!["sbsign".to_string()];
    match src {
        KeySource::File { key, cert } => {
            v.push("--key".into());  v.push(key.display().to_string());
            v.push("--cert".into()); v.push(cert.display().to_string());
        }
        KeySource::Piv { id, cert } => {
            // sbsign's engine interface. OpenSSL 3.x deprecates engines in
            // favour of providers, but sbsign exposes --engine and nothing
            // else, so that is the interface regardless of OpenSSL's
            // opinion of it.
            v.push("--engine".into()); v.push("pkcs11".into());
            v.push("--key".into());    v.push(id.clone());
            v.push("--cert".into());   v.push(cert.display().to_string());
        }
    }
    v.push("--output".into()); v.push(output.display().to_string());
    v.push(input.display().to_string());
    v
}

/// The argv that checks a signed binary against the cert that signed it.
pub fn verify_argv(cert: &Path, signed: &Path) -> Vec<String> {
    vec!["sbverify".into(), "--cert".into(), cert.display().to_string(),
         signed.display().to_string()]
}

#[derive(Debug)]
pub enum SignError {
    ToolMissing(&'static str),
    Failed { what: &'static str, status: String, stderr: String },
    Io(String),
}

impl std::fmt::Display for SignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignError::ToolMissing(t) => write!(f,
                "{t} is not installed. It is needed on the BUILD host only — dom0 \
                 ships no sbsigntool and never verifies this way (see authenticode.rs)."),
            SignError::Failed { what, status, stderr } =>
                write!(f, "{what} exited {status}: {}", stderr.trim()),
            SignError::Io(e) => write!(f, "{e}"),
        }
    }
}

fn have(tool: &str) -> bool {
    Command::new("sh").arg("-c").arg(format!("command -v {tool}"))
        .output().map(|o| o.status.success()).unwrap_or(false)
}

fn run(argv: &[String], what: &'static str) -> Result<String, SignError> {
    let out = Command::new(&argv[0]).args(&argv[1..]).output()
        .map_err(|e| SignError::Io(format!("{what}: {e}")))?;
    if !out.status.success() {
        return Err(SignError::Failed {
            what,
            status: out.status.to_string(),
            stderr: String::from_utf8_lossy(&out.stderr).to_string(),
        });
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

/// Sign `input` to `output`, then VERIFY the result before returning.
///
/// The verify is not belt-and-braces. `sbsign` can exit 0 having produced
/// a file firmware will refuse — a wrong cert, a key/cert mismatch — and
/// the only place that surfaces otherwise is a boot that does not happen.
/// Signing and proving the signature are one operation here.
pub fn sign_and_verify(src: &KeySource, input: &Path, output: &Path)
    -> Result<String, SignError>
{
    if !have("sbsign")   { return Err(SignError::ToolMissing("sbsign")) }
    if !have("sbverify") { return Err(SignError::ToolMissing("sbverify")) }
    run(&sign_argv(src, input, output), "sbsign")?;
    run(&verify_argv(src.cert(), output), "sbverify")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> PathBuf { PathBuf::from(s) }

    #[test]
    fn a_file_key_signs_unattended_and_a_token_cannot() {
        // The distinction the three-key doctrine turns on (5e76c040): a
        // release key must be something that cannot sign while the
        // releaser is asleep. This is a POLICY input, not a capability
        // query, and it is the one property the two sources differ in.
        assert!(KeySource::File { key: p("k"), cert: p("c") }.signs_unattended());
        assert!(!KeySource::Piv { id: "pkcs11:id=%02".into(), cert: p("c") }
                    .signs_unattended());
    }

    #[test]
    fn both_sources_produce_the_same_command_shape() {
        // The point of taking a SOURCE rather than a MECHANISM: the desk
        // proof with a software key exercises the same pipeline the token
        // will, so the only untested variable left is the source.
        let f = sign_argv(&KeySource::File { key: p("k.pem"), cert: p("c.pem") },
                          Path::new("in.efi"), Path::new("out.efi"));
        let t = sign_argv(&KeySource::Piv { id: "pkcs11:id=%02".into(), cert: p("c.pem") },
                          Path::new("in.efi"), Path::new("out.efi"));
        for v in [&f, &t] {
            assert_eq!(v[0], "sbsign");
            assert_eq!(v[v.len() - 3], "--output");
            assert_eq!(v[v.len() - 1], "in.efi", "input is positional and last");
            assert!(v.iter().any(|a| a == "--cert"), "both need the cert: {v:?}");
        }
        // And they differ ONLY in how the private key is reached.
        assert!(t.contains(&"--engine".to_string()) && t.contains(&"pkcs11".to_string()));
        assert!(!f.contains(&"--engine".to_string()));
    }

    /// THE DESK PROOF. Signs a copy of this machine's REAL xen.efi with a
    /// throwaway software key and checks the result three independent
    /// ways. No reboot, no hardware, nothing on the ESP touched.
    ///
    /// Its value is what it removes from the operator's one boot: with
    /// this passing, a failed Secure Boot start is the ENROLMENT, because
    /// signing has already been shown to work on this exact binary.
    #[test]
    fn signing_the_real_xen_efi_produces_something_that_verifies() {
        // The distro binary, not the ESP copy: the ESP copy has been signed
        // since 2026-09-14, and this proof needs an unsigned starting point.
        let src_efi = Path::new("/boot/xen-4.20-amd64.efi");
        let Ok(original) = std::fs::read(src_efi) else {
            eprintln!("SKIP: {} unreadable — no staged hypervisor here", src_efi.display());
            return;
        };
        for t in ["sbsign", "sbverify", "openssl"] {
            if !have(t) { eprintln!("SKIP: {t} absent"); return }
        }

        let d = tempfile::tempdir().unwrap();
        let (key, cert) = (d.path().join("t.key"), d.path().join("t.crt"));
        let ok = Command::new("openssl")
            .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                   "-subj", "/CN=rotten-apple desk proof (throwaway)"])
            .arg("-keyout").arg(&key).arg("-out").arg(&cert)
            .output().map(|o| o.status.success()).unwrap_or(false);
        assert!(ok, "could not mint a throwaway key");

        let unsigned = d.path().join("xen.efi");
        std::fs::write(&unsigned, &original).unwrap();
        let signed = d.path().join("xen.signed.efi");

        let src = KeySource::File { key, cert: cert.clone() };
        let report = sign_and_verify(&src, &unsigned, &signed)
            .unwrap_or_else(|e| panic!("SIGNING THE REAL HYPERVISOR FAILED: {e}"));
        eprintln!("DESK PROOF: sbverify says: {}", report.trim());

        // 1. sbverify accepted it against the signing cert (above).
        // 2. OUR OWN detector must now see a signature where it saw none.
        //    This is the cross-check that matters most: the pure-Rust
        //    reader dom0 uses is validated against real sbsign output on
        //    the real binary, not against a fixture we wrote.
        use crate::authenticode::{signature_state, SignatureState};
        assert_eq!(signature_state(&unsigned), SignatureState::Unsigned,
                   "the copy must start unsigned");
        assert_eq!(signature_state(&signed), SignatureState::Signed,
                   "our detector must see the signature sbsign just made");

        // 3. THE INVARIANT PROVENANCE ACTUALLY DEPENDS ON: the signed
        //    binary and the unsigned original have the SAME AUTHENTICODE
        //    DIGEST. That is what lets check-boot compare a signed ESP
        //    artifact against an unsigned package binary and say "same
        //    hypervisor".
        //
        //    My first version of this asserted the first 512 bytes were
        //    byte-identical, and it FAILED — correctly. Signing changes
        //    exactly two things in that range: the PE CheckSum field, and
        //    the Certificate Table data-directory entry that now points at
        //    the signature. Those are precisely the two fields
        //    authenticode_digest excludes, documented in that module, by
        //    me, before I wrote this test.
        //
        //    So I asserted bytes-unchanged over a range deliberately
        //    containing the two fields signing must change — "measured one
        //    thing, concluded about another" (8f95f1f7), in a test written
        //    an hour after recording that ruling. The digest is the real
        //    invariant and always was.
        let after = std::fs::read(&signed).unwrap();
        assert!(after.len() > original.len(), "signing must grow the file");

        // Asserted through provenance_state itself, because that is the
        // thing check-boot runs and therefore the thing worth proving.
        // THIS EXACT COMPARISON HAS NEVER BEEN EXERCISED: today both the
        // ESP artifact and the package hypervisor are UNSIGNED, so
        // check-boot's "CURRENT" has only ever been unsigned-vs-unsigned.
        // The moment the operator signs, it becomes signed-vs-unsigned,
        // and a false DIVERGED there would report a tampered hypervisor
        // on a correctly signed one.
        use crate::authenticode::{provenance_state, Provenance, logical_len_of};
        let unsigned_source = d.path().join("package-copy.efi");
        std::fs::write(&unsigned_source, &original).unwrap();
        match provenance_state(&signed, &unsigned_source) {
            Provenance::Current => {}
            other => panic!("SIGNED ARTIFACT vs UNSIGNED SOURCE reported {other:?} — \
                             check-boot would call a correctly signed hypervisor \
                             tampered"),
        }

        // And the reason that works is worth pinning, because my first two
        // attempts at this assertion were both wrong. Signing changes the
        // PE CheckSum and the Certificate Table directory entry — the two
        // fields authenticode_digest excludes — AND sbsign pads the file
        // to 8-byte alignment BEFORE digesting. Here: 24,358,067 raw,
        // padded to 24,358,072. So the source must be digested at the
        // ARTIFACT'S logical length, not at its own, which is exactly what
        // provenance_state does and what I failed to do by hand.
        let signed_len = logical_len_of(&after).expect("logical length");
        assert!(signed_len >= original.len(),
                "the signed logical length covers the original plus sbsign's padding");
        assert!(signed_len - original.len() < 8, "padding is to 8-byte alignment");
        eprintln!("DESK PROOF: provenance signed-vs-unsigned = Current \
                   (raw {} -> logical {})", original.len(), signed_len);
    }
}

#[cfg(test)]
mod hardware_signature_check {
    use super::*;
    use crate::authenticode::{signature_state, SignatureState, provenance_state, Provenance};

    /// Checks a HARDWARE-signed xen.efi if one has been staged by the
    /// operator's signing run. Skips otherwise, so it is inert in CI.
    #[test]
    fn a_hardware_signature_reads_as_signed_and_current() {
        let dir = PathBuf::from(std::env::var("HOME").unwrap_or_default())
            .join(".claude/jobs/c352e732/tmp/sign");
        let (unsigned, signed) = (dir.join("xen.efi"), dir.join("xen.signed.efi"));
        if !signed.exists() {
            eprintln!("SKIP: no hardware-signed artifact staged");
            return;
        }
        assert_eq!(signature_state(&unsigned), SignatureState::Unsigned,
                   "the source copy must be unsigned");
        assert_eq!(signature_state(&signed), SignatureState::Signed,
                   "our detector must see the YubiKey's signature");
        match provenance_state(&signed, &unsigned) {
            Provenance::Current =>
                eprintln!("HARDWARE CHECK: signed-vs-unsigned = Current"),
            other => panic!("provenance said {other:?} — check-boot would call a \
                             correctly hardware-signed hypervisor tampered"),
        }
    }
}
