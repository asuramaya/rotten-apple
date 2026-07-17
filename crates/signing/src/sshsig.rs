//! Phase 2: pure-Rust SSHSIG verification — the dom0 path.
//!
//! ThinDom0 ships dropbear, not OpenSSH, so the stage gate cannot shell to
//! `ssh-keygen -Y verify` there. This module verifies SSHSIG signatures
//! natively: [`verify_pure`] has the exact contract of [`crate::verify`]
//! (inert when nothing is pinned, fail-closed otherwise) with zero external
//! processes and zero new dependencies beyond `ed25519-dalek` + `sha2`,
//! which the workspace already carries for the fabric chain.
//!
//! ## Hardware-mandatory (operator ruling, 2026-07-17)
//! The ONLY trusted key type is `sk-ssh-ed25519@openssh.com` — hardware-
//! backed FIDO2 credentials. A plain `ssh-ed25519` line in allowed_signers
//! is dropped by the fail-closed parsing rules; a plain-key signature is
//! rejected explicitly. This is deliberately STRICTER than `ssh-keygen -Y
//! verify` (which honors any pinned key type) — the divergence is tested.
//! Honest limit: the keytype check is a FORMAT invariant; that the private
//! key really lives in hardware is established at enrollment, where the
//! operator generates on-device. What the verifier guarantees is that a
//! software key line can never be honored, even if one lands in the file.
//!
//! The sk signature verifies over the U2F authenticator construction
//! `SHA256(application) || flags || counter || SHA256(signed_data)`;
//! this exact layout is proven against a REAL YubiKey-produced signature
//! committed at `tests/fixtures/enroll-selftest.*` (from the operator's
//! 2026-07-16 enrollment ceremony), not just against the spec.
//!
//! ## Fail-closed posture (mirrors and tightens Phase 1)
//! - Anything unparseable, truncated, or unknown → `Rejected`. No panics on
//!   attacker-controlled bytes: every read is bounds-checked.
//! - An `allowed_signers` line with an option this verifier cannot ENFORCE
//!   (`cert-authority`, `valid-after`, `valid-before`, anything unknown) is
//!   skipped entirely — a constraint we can't check must never widen trust.
//! - sk signatures MUST carry the user-presence flag (0x01): the doctrine is
//!   that a stage/release authorization is a physical operator touch. A
//!   signature minted without presence is rejected even if the math is valid.
//! - Signature counters are logged in the audit string but not enforced as
//!   monotonic in v1 — dom0 keeps no durable counter state, and the promote
//!   gate is operator-interactive (replaying an old VALID signature over the
//!   SAME digest authorizes nothing new; a different digest changes the
//!   signed message entirely).

use std::path::Path;

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256, Sha512};

use crate::{signers_present, Verdict, VerifyError, IDENTITY};

pub(crate) const MAGIC: &[u8] = b"SSHSIG";
pub(crate) const SIG_VERSION: u32 = 1;
pub(crate) const ARMOR_BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
pub(crate) const ARMOR_END: &str = "-----END SSH SIGNATURE-----";
const KT_ED25519: &str = "ssh-ed25519";
pub(crate) const KT_SK_ED25519: &str = "sk-ssh-ed25519@openssh.com";
/// FIDO authenticator flag: user presence (the physical touch).
const SK_FLAG_USER_PRESENCE: u8 = 0x01;

/// Pure-Rust [`crate::verify`]: identical contract, no external processes.
/// This is the verifier dom0 runs.
pub fn verify_pure(
    message: &[u8],
    signature: &Path,
    allowed_signers: &Path,
    namespace: &str,
) -> Result<Verdict, VerifyError> {
    if !signers_present(allowed_signers) {
        return Ok(Verdict::NoSignersPinned);
    }
    if !signature.is_file() {
        return Err(reject("no signature file present"));
    }
    let armored = std::fs::read_to_string(signature).map_err(VerifyError::Io)?;
    let signers = std::fs::read_to_string(allowed_signers).map_err(VerifyError::Io)?;
    verify_armored(message, &armored, &signers, namespace)
}

/// Convenience mirror of [`crate::verify_file`] over [`verify_pure`].
pub fn verify_file_pure(
    message_path: &Path,
    signature: &Path,
    allowed_signers: &Path,
    namespace: &str,
) -> Result<Verdict, VerifyError> {
    let message = std::fs::read(message_path).map_err(VerifyError::Io)?;
    verify_pure(&message, signature, allowed_signers, namespace)
}

fn reject(detail: impl Into<String>) -> VerifyError {
    VerifyError::Rejected { detail: detail.into() }
}

/// The whole verification, on already-loaded content (unit-testable core).
fn verify_armored(
    message: &[u8],
    armored_sig: &str,
    signers_content: &str,
    namespace: &str,
) -> Result<Verdict, VerifyError> {
    let blob = unarmor(armored_sig).map_err(reject)?;
    let sig = SshSig::parse(&blob).map_err(reject)?;

    // Hardware-mandatory: reject a plain-key signature up front with a
    // message that says WHY, rather than the generic "not pinned" it would
    // otherwise fall into (no plain key can be pinned).
    let pubkey = PubKey::parse(&sig.pubkey_blob).map_err(reject)?;
    if matches!(pubkey, PubKey::Ed25519) {
        return Err(reject(
            "signature is from a plain ssh-ed25519 key — the trust root is \
             hardware-mandatory (sk-ssh-ed25519 only)",
        ));
    }

    // The signature's namespace binding must be the namespace the caller is
    // authorizing under — a -release signature never authorizes a -stage.
    if sig.namespace != namespace.as_bytes() {
        return Err(reject(format!(
            "signature namespace {:?} does not match required {namespace:?}",
            String::from_utf8_lossy(&sig.namespace)
        )));
    }

    // Trust: the signature's embedded public key must byte-match a pinned key
    // whose principal list names IDENTITY and whose namespaces option (if
    // any) permits this namespace.
    let entry = parse_signers(signers_content)
        .into_iter()
        .find(|e| e.key_blob == sig.pubkey_blob)
        .ok_or_else(|| reject("signer is not pinned in allowed_signers"))?;
    if !entry.principals.iter().any(|p| p == IDENTITY) {
        return Err(reject(format!(
            "pinned key is not bound to principal {IDENTITY:?}"
        )));
    }
    if let Some(ns_list) = &entry.namespaces
        && !ns_list.iter().any(|n| n == namespace)
    {
        return Err(reject(format!(
            "pinned key is not trusted for namespace {namespace:?}"
        )));
    }

    // Hash the message with the algorithm the signer declared (and signed).
    let hashed_message: Vec<u8> = match sig.hash_alg.as_slice() {
        b"sha256" => Sha256::digest(message).to_vec(),
        b"sha512" => Sha512::digest(message).to_vec(),
        other => {
            return Err(reject(format!(
                "unsupported hash algorithm {:?}",
                String::from_utf8_lossy(other)
            )))
        }
    };

    // The SSHSIG preimage — what `ssh-keygen -Y sign` hands the key.
    let mut signed_data = Vec::with_capacity(64 + hashed_message.len());
    signed_data.extend_from_slice(MAGIC);
    put_string(&mut signed_data, &sig.namespace);
    put_string(&mut signed_data, &sig.reserved);
    put_string(&mut signed_data, &sig.hash_alg);
    put_string(&mut signed_data, &hashed_message);

    let raw_sig = RawSig::parse(&sig.sig_blob).map_err(reject)?;

    let (key_bytes, audit_suffix) = match (&pubkey, &raw_sig) {
        (PubKey::SkEd25519 { key, application }, RawSig::SkEd25519 { flags, counter, .. }) => {
            if flags & SK_FLAG_USER_PRESENCE == 0 {
                return Err(reject(
                    "sk signature lacks the user-presence flag — a stage/release \
                     authorization must be a physical touch",
                ));
            }
            // Rebuild what the authenticator signed (U2F construction).
            let mut to_verify = Vec::with_capacity(69);
            to_verify.extend_from_slice(&Sha256::digest(application));
            to_verify.push(*flags);
            to_verify.extend_from_slice(&counter.to_be_bytes());
            to_verify.extend_from_slice(&Sha256::digest(&signed_data));
            signed_data = to_verify;
            (key, format!(" (flags=0x{flags:02x}, counter={counter})"))
        }
        _ => return Err(reject("signature key type does not match embedded public key")),
    };

    let vk = VerifyingKey::from_bytes(key_bytes)
        .map_err(|e| reject(format!("invalid ed25519 public key: {e}")))?;
    let dalek_sig = Signature::from_bytes(raw_sig.sig_bytes());
    vk.verify_strict(&signed_data, &dalek_sig)
        .map_err(|_| reject("signature does not verify"))?;

    Ok(Verdict::Verified {
        signer: format!(
            "Good \"{namespace}\" signature for {IDENTITY} with {} key SHA256:{}{audit_suffix}",
            pubkey.type_name(),
            fingerprint(&sig.pubkey_blob),
        ),
    })
}

// ---------------------------------------------------------------------------
// SSHSIG container

struct SshSig {
    pubkey_blob: Vec<u8>,
    namespace: Vec<u8>,
    reserved: Vec<u8>,
    hash_alg: Vec<u8>,
    sig_blob: Vec<u8>,
}

impl SshSig {
    fn parse(blob: &[u8]) -> Result<Self, String> {
        let mut r = Reader::new(blob);
        if r.take(MAGIC.len())? != MAGIC {
            return Err("not an SSHSIG blob (bad magic)".into());
        }
        let version = r.u32()?;
        if version != SIG_VERSION {
            return Err(format!("unsupported SSHSIG version {version}"));
        }
        let sig = SshSig {
            pubkey_blob: r.string()?.to_vec(),
            namespace: r.string()?.to_vec(),
            reserved: r.string()?.to_vec(),
            hash_alg: r.string()?.to_vec(),
            sig_blob: r.string()?.to_vec(),
        };
        if !r.done() {
            return Err("trailing bytes after SSHSIG structure".into());
        }
        if sig.namespace.is_empty() {
            return Err("empty namespace".into());
        }
        Ok(sig)
    }
}

enum PubKey {
    /// Parsed for the explicit hardware-mandatory rejection only — never
    /// verified against, so the key bytes are validated and discarded.
    Ed25519,
    SkEd25519 { key: [u8; 32], application: Vec<u8> },
}

impl PubKey {
    fn parse(blob: &[u8]) -> Result<Self, String> {
        let mut r = Reader::new(blob);
        let kt = r.string()?;
        let parsed = match kt {
            b if b == KT_ED25519.as_bytes() => {
                key32(r.string()?)?;
                PubKey::Ed25519
            }
            b if b == KT_SK_ED25519.as_bytes() => PubKey::SkEd25519 {
                key: key32(r.string()?)?,
                application: r.string()?.to_vec(),
            },
            other => {
                return Err(format!(
                    "unsupported key type {:?}",
                    String::from_utf8_lossy(other)
                ))
            }
        };
        if !r.done() {
            return Err("trailing bytes after public key".into());
        }
        Ok(parsed)
    }

    fn type_name(&self) -> &'static str {
        match self {
            PubKey::Ed25519 => "ED25519",
            PubKey::SkEd25519 { .. } => "ED25519-SK",
        }
    }
}

enum RawSig {
    Ed25519 { sig: [u8; 64] },
    SkEd25519 { sig: [u8; 64], flags: u8, counter: u32 },
}

impl RawSig {
    fn parse(blob: &[u8]) -> Result<Self, String> {
        let mut r = Reader::new(blob);
        let kt = r.string()?;
        let parsed = match kt {
            b if b == KT_ED25519.as_bytes() => RawSig::Ed25519 { sig: sig64(r.string()?)? },
            b if b == KT_SK_ED25519.as_bytes() => RawSig::SkEd25519 {
                sig: sig64(r.string()?)?,
                flags: r.u8()?,
                counter: r.u32()?,
            },
            other => {
                return Err(format!(
                    "unsupported signature type {:?}",
                    String::from_utf8_lossy(other)
                ))
            }
        };
        if !r.done() {
            return Err("trailing bytes after signature".into());
        }
        Ok(parsed)
    }

    fn sig_bytes(&self) -> &[u8; 64] {
        match self {
            RawSig::Ed25519 { sig } | RawSig::SkEd25519 { sig, .. } => sig,
        }
    }
}

fn key32(b: &[u8]) -> Result<[u8; 32], String> {
    b.try_into().map_err(|_| format!("ed25519 key must be 32 bytes, got {}", b.len()))
}

fn sig64(b: &[u8]) -> Result<[u8; 64], String> {
    b.try_into().map_err(|_| format!("ed25519 signature must be 64 bytes, got {}", b.len()))
}

// ---------------------------------------------------------------------------
// allowed_signers

struct SignerEntry {
    principals: Vec<String>,
    /// `None` = the pin carries no namespaces option → valid for any namespace
    /// (OpenSSH semantics). rotten-apple's own file always sets one.
    namespaces: Option<Vec<String>>,
    key_blob: Vec<u8>,
}

/// Parse allowed_signers, keeping only lines this verifier can FULLY enforce.
/// A line that is malformed, uses an unsupported key type, or carries any
/// option other than `namespaces=` is dropped — dropping a line can only
/// narrow trust, never widen it.
fn parse_signers(content: &str) -> Vec<SignerEntry> {
    content.lines().filter_map(parse_signer_line).collect()
}

/// Test hook for the enroll module: how many lines of `content` this
/// verifier actually keeps. The enrollment rebuild asserts none of its
/// output is dropped by the fail-closed parsing rules.
#[cfg(test)]
pub(crate) fn parse_signers_for_test(content: &str) -> usize {
    parse_signers(content).len()
}

fn parse_signer_line(line: &str) -> Option<SignerEntry> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let tokens = tokenize(line);
    if tokens.len() < 3 {
        return None;
    }
    let principals: Vec<String> = tokens[0].split(',').map(str::to_string).collect();
    // Principal patterns (glob/negation) are an OpenSSH feature we do not
    // implement; a pattern character means we cannot evaluate the line.
    if principals.iter().any(|p| p.contains(['*', '?', '!'])) {
        return None;
    }

    // Token 1 is either the key type or an options list; OpenSSH disambiguates
    // the same way — by whether it parses as a key.
    let (options, kt_idx) = if is_trusted_keytype(&tokens[1]) {
        (None, 1)
    } else if tokens.len() >= 4 && is_trusted_keytype(&tokens[2]) {
        (Some(tokens[1].as_str()), 2)
    } else {
        return None;
    };

    let namespaces = match options {
        None => None,
        // parse_options is None when any option can't be enforced → drop the line.
        Some(opts) => parse_options(opts)?,
    };

    let key_blob = b64_decode(&tokens[kt_idx + 1]).ok()?;
    // The declared type must match the type inside the blob.
    let mut r = Reader::new(&key_blob);
    if r.string().ok()? != tokens[kt_idx].as_bytes() {
        return None;
    }
    Some(SignerEntry { principals, namespaces, key_blob })
}

/// The only key type the trust root honors — hardware-backed sk-ed25519.
/// Plain `ssh-ed25519` deliberately absent: a software key line in
/// allowed_signers must never widen trust (operator ruling, 2026-07-17).
fn is_trusted_keytype(s: &str) -> bool {
    s == KT_SK_ED25519
}

/// Parse an allowed_signers options token. Returns `Some(namespaces)` when
/// every option is one we enforce, `None` when any is not.
fn parse_options(opts: &str) -> Option<Option<Vec<String>>> {
    let mut namespaces = None;
    for opt in split_commas_outside_quotes(opts) {
        let lower = opt.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("namespaces=") {
            let unquoted = rest.trim_matches('"');
            namespaces = Some(unquoted.split(',').map(|s| s.trim().to_string()).collect());
        } else {
            // cert-authority, valid-after=, valid-before=, unknown: all are
            // constraints (or trust widenings) we do not implement.
            return None;
        }
    }
    Some(namespaces)
}

/// Whitespace-split honoring double quotes (quotes retained in the token).
fn tokenize(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for c in line.chars() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
                cur.push(c);
            }
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn split_commas_outside_quotes(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for c in s.chars() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
                cur.push(c);
            }
            ',' if !in_quotes => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

// ---------------------------------------------------------------------------
// Wire helpers

struct Reader<'a> {
    b: &'a [u8],
    off: usize,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Reader { b, off: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.b.len() - self.off < n {
            return Err("truncated structure".into());
        }
        let s = &self.b[self.off..self.off + n];
        self.off += n;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().expect("4 bytes")))
    }

    fn string(&mut self) -> Result<&'a [u8], String> {
        let n = self.u32()? as usize;
        self.take(n)
    }

    fn done(&self) -> bool {
        self.off == self.b.len()
    }
}

pub(crate) fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

fn unarmor(text: &str) -> Result<Vec<u8>, String> {
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    if lines.next() != Some(ARMOR_BEGIN) {
        return Err("missing SSH SIGNATURE armor header".into());
    }
    let mut b64 = String::new();
    let mut saw_end = false;
    for line in lines {
        if line == ARMOR_END {
            saw_end = true;
            break;
        }
        b64.push_str(line);
    }
    if !saw_end {
        return Err("missing SSH SIGNATURE armor footer".into());
    }
    b64_decode(&b64)
}

// ---------------------------------------------------------------------------
// Base64 (standard alphabet). Hand-rolled to keep dom0's closure dependency-
// free; strict enough to reject garbage, tolerant of line wrapping.

fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    let mut pad = 0usize;
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    for c in s.chars() {
        if c == '\n' || c == '\r' {
            continue;
        }
        if c == '=' {
            pad += 1;
            continue;
        }
        if pad > 0 {
            return Err("base64 data after padding".into());
        }
        let v = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            'a'..='z' => c as u32 - 'a' as u32 + 26,
            '0'..='9' => c as u32 - '0' as u32 + 52,
            '+' => 62,
            '/' => 63,
            _ => return Err(format!("invalid base64 character {c:?}")),
        };
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    if pad > 2 || bits >= 6 {
        return Err("invalid base64 length".into());
    }
    if bits > 0 && (buf & ((1u32 << bits) - 1)) != 0 {
        return Err("non-canonical base64 tail".into());
    }
    Ok(out)
}

const B64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Padded standard base64 (what SSH blobs and armor use).
pub(crate) fn b64_encode(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len().div_ceil(3) * 4);
    for chunk in b.chunks(3) {
        let v = (chunk[0] as u32) << 16
            | (*chunk.get(1).unwrap_or(&0) as u32) << 8
            | *chunk.get(2).unwrap_or(&0) as u32;
        out.push(B64_ALPHABET[(v >> 18) as usize & 63] as char);
        out.push(B64_ALPHABET[(v >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { B64_ALPHABET[(v >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { B64_ALPHABET[v as usize & 63] as char } else { '=' });
    }
    out
}

/// OpenSSH-style key fingerprint: unpadded base64 of SHA256(key blob).
fn fingerprint(key_blob: &[u8]) -> String {
    let digest = Sha256::digest(key_blob);
    let mut fp = b64_encode(&digest);
    while fp.ends_with('=') {
        fp.pop();
    }
    fp
}

// ---------------------------------------------------------------------------
// Tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::SkTestKey;
    use crate::{NS_RELEASE, NS_STAGE};
    use std::path::PathBuf;
    use std::process::Command;

    fn fixture(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name)
    }

    /// The public key embedded in the committed real-YubiKey fixture
    /// (the enrollment ceremony's intermediate `ssh:` credential — superseded
    /// in the live trust root, but a genuine hardware-produced signature).
    const FIXTURE_PK_B64: &str = "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIH/MMvWaP8jWgOI6RleUtiHxl52dWg3tlIgNvMbWQct5AAAABHNzaDo=";

    fn fixture_signers(dir: &Path, namespaces: &str) -> PathBuf {
        let p = dir.join("allowed_signers");
        std::fs::write(
            &p,
            format!(
                "{IDENTITY} namespaces=\"{namespaces}\" {KT_SK_ED25519} {FIXTURE_PK_B64} test\n"
            ),
        )
        .unwrap();
        p
    }

    fn pin_testkeys(dir: &Path, keys: &[&SkTestKey], namespaces: &str) -> PathBuf {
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

    // -- The hardware-grounded tests: run everywhere, never skip. -------------

    /// THE full-chain test: a signature minted by the operator's CURRENT
    /// ra-master-1 YubiKey (2026-07-16, post-re-enrollment), verified against
    /// the repo's LIVE allowed_signers — the exact trust root dom0 ships.
    /// If this fails, either the verifier or the trust root regressed.
    #[test]
    fn golden_fixture_verifies_against_live_trust_root() {
        let live_signers =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../release-signing/allowed_signers");
        let msg = std::fs::read(fixture("golden.msg")).unwrap();
        match verify_pure(&msg, &fixture("golden.sig"), &live_signers, NS_STAGE) {
            Ok(Verdict::Verified { signer }) => {
                // ra-master-1's fingerprint, pinned in the enrollment ruling.
                assert!(
                    signer.contains("SHA256:F+4VOJAj09g7aB0jrXYVIlAvK5yn5TI9Wkpq4x1vhBo"),
                    "audit line: {signer}"
                );
                assert!(signer.contains("ED25519-SK"), "audit line: {signer}");
            }
            other => panic!("expected Verified against live trust root, got {other:?}"),
        }
        // The same signature must NOT authorize under another namespace.
        let r = verify_pure(&msg, &fixture("golden.sig"), &live_signers, NS_RELEASE);
        assert!(matches!(r, Err(VerifyError::Rejected { .. })), "got {r:?}");
    }

    #[test]
    fn real_yubikey_signature_verifies() {
        let dir = tempfile::tempdir().unwrap();
        let signers = fixture_signers(dir.path(), NS_STAGE);
        let msg = std::fs::read(fixture("enroll-selftest.msg")).unwrap();
        match verify_pure(&msg, &fixture("enroll-selftest.sig"), &signers, NS_STAGE) {
            Ok(Verdict::Verified { signer }) => {
                assert!(signer.contains("ED25519-SK"), "audit line: {signer}");
                assert!(signer.contains("flags=0x05"), "audit line: {signer}");
                assert!(signer.contains("counter=5"), "audit line: {signer}");
            }
            other => panic!("expected Verified, got {other:?}"),
        }
    }

    #[test]
    fn real_signature_tampered_message_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let signers = fixture_signers(dir.path(), NS_STAGE);
        let r = verify_pure(b"tampered\n", &fixture("enroll-selftest.sig"), &signers, NS_STAGE);
        assert!(matches!(r, Err(VerifyError::Rejected { .. })), "got {r:?}");
    }

    #[test]
    fn real_signature_wrong_namespace_rejected() {
        // The fixture was signed under -stage; presenting it as -release must
        // fail even with the key pinned for both.
        let dir = tempfile::tempdir().unwrap();
        let signers = fixture_signers(dir.path(), &format!("{NS_RELEASE},{NS_STAGE}"));
        let msg = std::fs::read(fixture("enroll-selftest.msg")).unwrap();
        let r = verify_pure(&msg, &fixture("enroll-selftest.sig"), &signers, NS_RELEASE);
        assert!(matches!(r, Err(VerifyError::Rejected { .. })), "got {r:?}");
    }

    #[test]
    fn real_signature_unpinned_key_rejected() {
        // A signers file pinning a DIFFERENT key: the fixture's signer is
        // untrusted (this is the revocation semantic — the live trust root
        // no longer pins this superseded credential).
        let dir = tempfile::tempdir().unwrap();
        let other = SkTestKey::new(7, "ssh:other");
        let signers = pin_testkeys(dir.path(), &[&other], NS_STAGE);
        let msg = std::fs::read(fixture("enroll-selftest.msg")).unwrap();
        let r = verify_pure(&msg, &fixture("enroll-selftest.sig"), &signers, NS_STAGE);
        assert!(matches!(r, Err(VerifyError::Rejected { .. })), "got {r:?}");
    }

    #[test]
    fn missing_signature_file_with_pinned_key_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let signers = fixture_signers(dir.path(), NS_STAGE);
        let r = verify_pure(b"x", &dir.path().join("absent.sig"), &signers, NS_STAGE);
        assert!(matches!(r, Err(VerifyError::Rejected { .. })), "got {r:?}");
    }

    // -- Synthetic sk signatures: full control over flags/counter/hashalg. ---

    #[test]
    fn synthetic_sk_signature_verifies() {
        let dir = tempfile::tempdir().unwrap();
        let key = SkTestKey::new(1, "ssh:synthetic");
        let signers = pin_testkeys(dir.path(), &[&key], NS_STAGE);
        let msg = b"synthetic stage digest\n";
        let sig = dir.path().join("msg.sig");
        std::fs::write(&sig, key.sign_armored(NS_STAGE, msg, "sha512", 0x05, 42)).unwrap();
        match verify_pure(msg, &sig, &signers, NS_STAGE) {
            Ok(Verdict::Verified { signer }) => assert!(signer.contains("counter=42")),
            other => panic!("expected Verified, got {other:?}"),
        }
    }

    #[test]
    fn sha256_hashalg_verifies() {
        let dir = tempfile::tempdir().unwrap();
        let key = SkTestKey::new(1, "ssh:synthetic");
        let signers = pin_testkeys(dir.path(), &[&key], NS_STAGE);
        let msg = b"sha256-variant\n";
        let sig = dir.path().join("msg.sig");
        std::fs::write(&sig, key.sign_armored(NS_STAGE, msg, "sha256", 0x05, 1)).unwrap();
        assert!(matches!(
            verify_pure(msg, &sig, &signers, NS_STAGE),
            Ok(Verdict::Verified { .. })
        ));
    }

    #[test]
    fn sk_signature_without_user_presence_rejected() {
        // Valid math, but the presence flag is clear: minted without a touch.
        let dir = tempfile::tempdir().unwrap();
        let key = SkTestKey::new(1, "ssh:synthetic");
        let signers = pin_testkeys(dir.path(), &[&key], NS_STAGE);
        let msg = b"no-touch\n";
        let sig = dir.path().join("msg.sig");
        std::fs::write(&sig, key.sign_armored(NS_STAGE, msg, "sha512", 0x04, 1)).unwrap();
        match verify_pure(msg, &sig, &signers, NS_STAGE) {
            Err(VerifyError::Rejected { detail }) => {
                assert!(detail.contains("user-presence"), "detail: {detail}")
            }
            other => panic!("expected user-presence rejection, got {other:?}"),
        }
    }

    // -- Cross-oracle against OpenSSH (skip when absent). ---------------------

    fn have_ssh_keygen() -> bool {
        !matches!(
            Command::new("ssh-keygen").arg("-Y").output(),
            Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
        )
    }

    fn openssh_verify(signers: &Path, sig: &Path, msg_path: &Path, ns: &str) -> bool {
        Command::new("ssh-keygen")
            .args(["-Y", "verify", "-f"])
            .arg(signers)
            .args(["-I", IDENTITY, "-n", ns, "-s"])
            .arg(sig)
            .stdin(std::fs::File::open(msg_path).map(std::process::Stdio::from).unwrap())
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    /// OpenSSH must accept our synthetic sk signature — proof both verifiers
    /// compute the same sk math (the real-fixture test proves the other
    /// direction against hardware).
    #[test]
    fn openssh_accepts_our_synthetic_sk_signature() {
        if !have_ssh_keygen() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let key = SkTestKey::new(3, "ssh:synthetic");
        let signers = pin_testkeys(dir.path(), &[&key], NS_STAGE);
        let msg = b"oracle parity\n";
        let msg_path = dir.path().join("msg");
        std::fs::write(&msg_path, msg).unwrap();
        let sig = dir.path().join("msg.sig");
        std::fs::write(&sig, key.sign_armored(NS_STAGE, msg, "sha512", 0x05, 1)).unwrap();
        assert!(
            openssh_verify(&signers, &sig, &msg_path, NS_STAGE),
            "ssh-keygen rejected our synthetic sk signature"
        );
        assert!(matches!(
            verify_pure(msg, &sig, &signers, NS_STAGE),
            Ok(Verdict::Verified { .. })
        ));
    }

    /// THE INTENTIONAL DIVERGENCE (hardware-mandatory ruling): a software
    /// ssh-ed25519 key, pinned and signed correctly, verifies under
    /// ssh-keygen — and is REJECTED here. If this test ever fails on the
    /// pure side, the hardware-mandatory rule has regressed.
    #[test]
    fn software_key_rejected_where_openssh_accepts() {
        if !have_ssh_keygen() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let keyfile = dir.path().join("k");
        let st = Command::new("ssh-keygen")
            .args(["-t", "ed25519", "-N", "", "-C", "software", "-f"])
            .arg(&keyfile)
            .output()
            .expect("keygen");
        assert!(st.status.success());
        let publine = std::fs::read_to_string(dir.path().join("k.pub")).unwrap();
        let signers = dir.path().join("allowed_signers");
        std::fs::write(
            &signers,
            format!("{IDENTITY} namespaces=\"{NS_STAGE}\" {}\n", publine.trim()),
        )
        .unwrap();
        let msg = b"software-signed digest\n";
        let msg_path = dir.path().join("msg");
        std::fs::write(&msg_path, msg).unwrap();
        let st = Command::new("ssh-keygen")
            .args(["-Y", "sign", "-n", NS_STAGE, "-f"])
            .arg(&keyfile)
            .arg(&msg_path)
            .output()
            .expect("sign");
        assert!(st.status.success());
        let sig = dir.path().join("msg.sig");

        // OpenSSH: perfectly happy.
        assert!(
            openssh_verify(&signers, &sig, &msg_path, NS_STAGE),
            "precondition: ssh-keygen should accept the software-key signature"
        );
        // Us: refused, with the reason named.
        match verify_pure(msg, &sig, &signers, NS_STAGE) {
            Err(VerifyError::Rejected { detail }) => {
                assert!(detail.contains("hardware-mandatory"), "detail: {detail}")
            }
            other => panic!("expected hardware-mandatory rejection, got {other:?}"),
        }
    }

    // -- Robustness on malformed inputs (no panics, all rejections). ---------

    #[test]
    fn malformed_inputs_reject_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let signers = fixture_signers(dir.path(), NS_STAGE);
        let cases: &[&str] = &[
            "",                                        // empty file
            "not armor at all",                        // no header
            "-----BEGIN SSH SIGNATURE-----\nAAAA\n",   // no footer
            "-----BEGIN SSH SIGNATURE-----\n!!!!\n-----END SSH SIGNATURE-----\n", // bad b64
            "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n", // not SSHSIG
        ];
        for (i, c) in cases.iter().enumerate() {
            let p = dir.path().join(format!("bad{i}.sig"));
            std::fs::write(&p, c).unwrap();
            let r = verify_pure(b"x", &p, &signers, NS_STAGE);
            assert!(matches!(r, Err(VerifyError::Rejected { .. })), "case {i}: {r:?}");
        }
        // Truncated blob: valid armor around a chopped SSHSIG.
        let full = SkTestKey::new(1, "ssh:x").sign_armored(NS_STAGE, b"m", "sha512", 0x05, 1);
        let body: String = full.lines().filter(|l| !l.starts_with("-----")).collect();
        let blob = b64_decode(&body).unwrap();
        let truncated = &blob[..blob.len() - 10];
        let p = dir.path().join("trunc.sig");
        std::fs::write(&p, format!("{ARMOR_BEGIN}\n{}\n{ARMOR_END}\n", b64_encode(truncated)))
            .unwrap();
        let r = verify_pure(b"m", &p, &signers, NS_STAGE);
        assert!(matches!(r, Err(VerifyError::Rejected { .. })), "truncated: {r:?}");
    }

    #[test]
    fn wrong_version_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let signers = fixture_signers(dir.path(), NS_STAGE);
        let full = SkTestKey::new(1, "ssh:x").sign_armored(NS_STAGE, b"m", "sha512", 0x05, 1);
        let body: String = full.lines().filter(|l| !l.starts_with("-----")).collect();
        let mut blob = b64_decode(&body).unwrap();
        blob[9] = 2; // version u32 big-endian low byte: 1 → 2
        let p = dir.path().join("v2.sig");
        std::fs::write(&p, format!("{ARMOR_BEGIN}\n{}\n{ARMOR_END}\n", b64_encode(&blob)))
            .unwrap();
        let r = verify_pure(b"m", &p, &signers, NS_STAGE);
        match r {
            Err(VerifyError::Rejected { detail }) => {
                assert!(detail.contains("version"), "detail: {detail}")
            }
            other => panic!("expected version rejection, got {other:?}"),
        }
    }

    // -- allowed_signers parsing discipline. ----------------------------------

    #[test]
    fn unenforceable_signer_lines_are_dropped() {
        // cert-authority, valid-before, unknown options, glob principals,
        // and — hardware-mandatory — plain ssh-ed25519 keys: every one of
        // these lines must be IGNORED (narrowing trust).
        let pk_line = SkTestKey::new(1, "ssh:synthetic").publine();
        let content = format!(
            "{IDENTITY} cert-authority {pk_line}\n\
             {IDENTITY} valid-before=\"20301231\" {pk_line}\n\
             {IDENTITY} frobnicate=yes {pk_line}\n\
             rotten-* namespaces=\"{NS_STAGE}\" {pk_line}\n\
             {IDENTITY} namespaces=\"{NS_STAGE}\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIP15ZeSJYWryHN2WEHDlJbWk/vA+j5JFgb9RSzT1SHve software\n"
        );
        assert!(parse_signers(&content).is_empty());
        // And the same sk key on a clean line IS kept.
        let clean = format!("{IDENTITY} namespaces=\"{NS_STAGE}\" {pk_line}\n");
        assert_eq!(parse_signers(&clean).len(), 1);
    }

    #[test]
    fn repo_allowed_signers_parses_fully() {
        // Every line of the LIVE trust root must be enforceable by this
        // verifier — 4 pinned hardware keys, all bound to the three
        // namespaces.
        let content = std::fs::read_to_string(
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../release-signing/allowed_signers"),
        )
        .unwrap();
        let entries = parse_signers(&content);
        assert_eq!(entries.len(), 4, "expected all 4 enrolled keys to parse");
        for e in &entries {
            assert_eq!(e.principals, vec![IDENTITY.to_string()]);
            let ns = e.namespaces.as_ref().expect("namespaces option present");
            for want in [crate::NS_RELEASE, crate::NS_STAGE, crate::NS_ENROLL] {
                assert!(ns.iter().any(|n| n == want), "missing {want}");
            }
        }
    }

    #[test]
    fn base64_roundtrip() {
        for len in 0..40 {
            let data: Vec<u8> = (0..len as u8).collect();
            assert_eq!(b64_decode(&b64_encode(&data)).unwrap(), data, "len {len}");
        }
        assert!(b64_decode("A").is_err());
        assert!(b64_decode("AA==extra").is_err());
        assert!(b64_decode("A!").is_err());
    }
}
