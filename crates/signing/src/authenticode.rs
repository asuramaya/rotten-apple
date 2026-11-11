//! Is this PE binary signed, and is it still the thing we signed?
//!
//! Two questions about the hypervisor on the ESP, asked *after* the lift —
//! the window [`crate`]'s SSHSIG verification and `rotten-apple-detect` both
//! miss. `detect` runs before a lift; this runs whenever anyone asks.
//!
//! ## Why this is pure Rust and does NOT shell out to `sbverify`
//!
//! Because the check has to work in dom0, and **`sbverify` does not exist
//! there.** ThinDom0's package list (`thin_dom0_rootfs::RootfsSpec::packages`)
//! is busybox + xen-utils + a short deliberate tail; `sbsigntool` is not in
//! it, and dom0's rootfs cannot be rebuilt from inside until the signed push
//! channel closes (#20).
//!
//! A shell-out implementation would therefore report COULD-NOT-DETERMINE
//! *forever* on every lifted machine — honest, useless, and useless in
//! exactly the place the answer matters. Worse, fixing it would need a lift,
//! which is the very operation whose safety this check exists to guarantee.
//! An instrument whose repair requires the act it is meant to gate is not an
//! instrument.
//!
//! This is the same rule [`crate::sshsig`] already follows for a different
//! reason: ONE verifier that runs identically on the build box, in the
//! installer, and inside dropbear-only dom0. There, a shell-out was retired
//! so two verifiers could not diverge. Here, a shell-out would simply never
//! run. Both roads end at pure Rust.
//!
//! ## The honest limit of [`signature_state`], stated plainly
//!
//! It answers **"is there a signature here"**, by reading the PE Certificate
//! Table. It does NOT answer "is that signature cryptographically valid" or
//! "is the signer trusted". Those need the certificate chain and, for the
//! trust half, the firmware's `db` or shim's MOK — neither of which is ours
//! to evaluate. Firmware and shim answer that question, at boot, and their
//! answer is the only one that counts.
//!
//! Presence is nevertheless the question actually being asked here, because
//! the failure mode is **an unsigned binary arriving where a signed one was**
//! — apt replacing the package copy, or a reseal copying it over the ESP.
//! Detecting that needs presence, not validity. Do not grow this into a
//! validator without saying so at the call sites.
//!
//! ## Every variant that is a FINDING, and the one that is an inability
//!
//! On a lifted machine the lift is the ONLY writer of the ESP artifact
//! (measured: no hook under `/etc/kernel/postinst.d`,
//! `/etc/initramfs/post-update.d` or `/etc/apt/apt.conf.d` references a xen
//! `.efi`). So "the artifact is not there" is not an inability — it means the
//! lift did not happen or something removed it. That is a **finding wearing
//! an inability's clothes**, and collapsing it into "could not determine" is
//! how a real problem gets filed as a shrug.
//!
//! Both enums here therefore have exactly ONE variant that means "I could not
//! look" ([`SignatureState::Unreadable`], [`Provenance::Unreadable`]). Every
//! other variant is a statement about the world. Guard tests below pin that.

use std::fs;
use std::path::Path;

use sha2::{Digest, Sha256};

/// Offset of the PE header pointer in the DOS stub (`e_lfanew`).
const E_LFANEW: usize = 0x3c;
/// Data-directory index of the Certificate Table
/// (`IMAGE_DIRECTORY_ENTRY_SECURITY`).
const DD_SECURITY: usize = 4;
/// Optional-header size before the data directories, PE32 (`0x10b`).
const DD_START_PE32: usize = 96;
/// Optional-header size before the data directories, PE32+ (`0x20b`).
const DD_START_PE32PLUS: usize = 112;

/// Offset of `CheckSum` within the optional header — 64 for BOTH PE32 and
/// PE32+, since every field before it is the same width in the two layouts.
const OPT_CHECKSUM: usize = 64;

/// The Authenticode PE digest: the hash firmware and shim actually compute.
///
/// This is the DETECTOR for "is the ESP artifact a signed copy of exactly
/// this package binary", and it is strictly better than comparing a recorded
/// hash, because it derives the answer from the two files themselves. Ptah
/// VIII's argument (decision `50360d70`), which was right and which I took
/// only after reproducing the number independently: a provenance FILE makes
/// correctness depend on two files moving in lockstep, and silent divergence
/// between an artifact and its metadata is the very failure being fixed. A
/// provenance record can be updated without re-signing, or the artifact
/// re-signed without updating the record, and neither is detectable from the
/// pair. **The hash is the detector; provenance is only the explainer.**
///
/// Per the Authenticode spec the digest deliberately excludes the two fields
/// that signing itself rewrites:
///   * `CheckSum` (4 bytes at optional-header offset 64), and
///   * the Certificate Table data-directory entry (8 bytes),
/// and it stops before the certificate table itself.
///
/// ## The trap, and why `logical_len` is a parameter rather than derived here
///
/// Those exclusions make the digest look signing-invariant. **It is not**,
/// for exactly one reason: `sbsign` pads the file to 8-byte alignment BEFORE
/// digesting. Digest the unpadded package binary and you get a different
/// number — which would read as "diverged" for every correctly-signed
/// artifact in existence.
///
/// So the caller supplies the logical length, and the RIGHT way to obtain it
/// is from the signed artifact itself: `len(artifact) - cert_table_size`.
/// **Do not hardcode 8-byte alignment.** Hardcoding it would reproduce this
/// module's own original defect — a false positive that fires forever if a
/// future `sbsign` pads differently — and the assumption is unnecessary when
/// the artifact states the answer.
///
/// ## THIS IS A COMPARISON DIGEST, NOT A VALIDATION DIGEST
///
/// It hashes LINEARLY. True Authenticode walks the section table sorted by
/// `PointerToRawData` and hashes section bodies, then trailing data. **The two
/// agree exactly on a gap-free, in-order PE and diverge on any other.**
///
/// Ptah VIII measured why the three-way oracle below does not warn about this:
/// on `xen.efi`, `SizeOfHeaders = 1088`, the first section starts at 1088,
/// there are ZERO gaps through all sixteen sections, and then 383,699 trailing
/// bytes. So sbsigntool and this function agree **because that binary happens
/// to have no gaps** — the agreement is real but narrower than it reads, and a
/// fourth implementation would not broaden it.
///
/// For the COMPARE use this is sound, and soundly for a reason worth stating:
/// both sides go through THIS function, so the deviation is genuinely
/// two-sided and genuinely cancels. (Contrast the `NumberOfRvaAndSizes` defect
/// below, which could NOT be two-sided — that is the distinction that decides
/// whether a deviation is harmless.)
///
/// It becomes a real bug the instant anyone validates against a true
/// signature. `sbsign`'s own "gaps between PE/COFF sections" warning is the
/// signal, and it already fires on every run — including on the file that has
/// none — so it will not warn you either. **Do not reuse this to verify a
/// signature without walking the section table first.**
///
/// **THAT BOUNDARY IS A TESTED PROPERTY, NOT JUST THIS PARAGRAPH.**
/// `linear_and_section_walk_agree_without_gaps_and_diverge_with_them` holds a
/// section-walk reference implementation in the test module and asserts both
/// halves: identical on a gap-free PE, DIFFERENT on one with an inter-section
/// gap. It pins the divergence against the spec's algorithm rather than
/// against a tool version, so it cannot rot when sbsigntool changes — and it
/// needs no external binary, which matters for a crate that must build for a
/// dom0 where sbverify does not exist. Prose does not fail; that test does.
pub fn authenticode_digest(bytes: &[u8], logical_len: usize) -> Result<String, String> {
    let pe_off =
        u32_at(bytes, E_LFANEW).ok_or("truncated before the PE header pointer")? as usize;
    if bytes.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        return Err("no PE signature at e_lfanew (not a PE binary?)".into());
    }
    let opt_off = pe_off + 4 + 20;
    let magic = u16_at(bytes, opt_off).ok_or("truncated before the optional header")?;
    let dd_start = match magic {
        0x10b => opt_off + DD_START_PE32,
        0x20b => opt_off + DD_START_PE32PLUS,
        other => return Err(format!("unknown optional-header magic {other:#x}")),
    };
    let ck = opt_off + OPT_CHECKSUM;
    // NumberOfRvaAndSizes MUST be honoured before treating that offset as the
    // Certificate Table entry (Ptah VIII's hostile read, found first in their
    // own implementation). A PE declaring fewer than 5 data directories has no
    // cert-table slot, and `dd_start + 4*8` then lands IN THE SECTION TABLE —
    // so skipping 8 bytes there excludes real data and includes nothing it
    // should. No error, no refusal, just a wrong digest that looks fine.
    //
    // xen.efi declares 16, so nothing on this machine exposes it: the same
    // regime blindness as this module's other three specimens, one level down
    // in the input space rather than in time or place.
    //
    // SEVERITY, corrected. Ra XXXVII first wrote that this was only a BLIND
    // SPOT — reasoning that both digests come from this same function, so a
    // systematic deviation cancels and cannot produce a false "diverged".
    // THAT WAS WRONG, and Ptah VIII measured it rather than argued it.
    //
    // THE DEVIATION CANNOT BE TWO-SIDED, SO IT CANNOT CANCEL. A signed PE
    // *must* declare at least five data directories, because the certificate
    // table IS index 4 — so a PE carrying a signature is structurally
    // incapable of this malformation. Only the UNSIGNED SOURCE can exhibit
    // it. Verified here: shimx64.efi and xen-4.20-amd64.efi both declare 16.
    //
    // And in a genuine 4-directory PE the SECTION TABLE occupies that offset,
    // so the parser read the first section header's 8-byte NAME as
    // (rva, size). Ptah's measurement, forging only the source side:
    //     '.text'    -> cert_size = 116          FALSE DIVERGED
    //     '.reloc'   -> cert_size = 25455        FALSE DIVERGED
    //     '.buildid' -> cert_size = 1684628588   FALSE DIVERGED
    //     '.rodata'  -> cert_size = 6386785      FALSE DIVERGED
    //
    // So the real failure mode is the PERMANENT FALSE POSITIVE — precisely
    // the worst outcome for this instrument, the one that trains the operator
    // to ignore the only thing standing between them and an unbootable
    // reseal. The honest claim is LOW LIKELIHOOD, WORST SEVERITY: no real
    // toolchain emits fewer than 16 directories (it had to be forged), and if
    // one ever does, the check is permanently and confidently wrong.
    let n_dd = u32_at(bytes, dd_start - 4).ok_or("truncated before NumberOfRvaAndSizes")?;
    let sec = ((n_dd as usize) > DD_SECURITY).then(|| dd_start + DD_SECURITY * 8);
    let headers_end = sec.map_or(ck + 4, |s| s + 8);
    if logical_len < headers_end {
        return Err(format!(
            "logical length {logical_len} is shorter than the PE headers"
        ));
    }
    // NOTE: bytes BEYOND logical_len are deliberately ignored rather than
    // refused. For a signed artifact the excess IS the certificate table, and
    // excluding it is the entire point. An earlier revision errored here
    // instead — which broke the primary path for every signed artifact while
    // passing every test, because until something is signed
    // `logical_len == bytes.len()` and the branch is unreachable. That is the
    // SAME pre-signing/post-signing blindness this module was built to fix,
    // caught here only because `sign_like_sbsign` simulates the post-signing
    // world. Judging a source that is too long belongs to the CALLER, which
    // knows which file is which; see `provenance_state`.

    let mut h = Sha256::new();
    // The padding sbsign added is NUL, so a short source is digested as if it
    // already carried it — that is the whole point of the parameter.
    let byte_at = |i: usize| -> u8 { bytes.get(i).copied().unwrap_or(0) };
    let feed = |h: &mut Sha256, from: usize, to: usize| {
        let chunk: Vec<u8> = (from..to).map(byte_at).collect();
        h.update(&chunk);
    };
    feed(&mut h, 0, ck);
    match sec {
        // Skip CheckSum and the Certificate Table directory entry.
        Some(s) => {
            feed(&mut h, ck + 4, s);
            feed(&mut h, s + 8, logical_len);
        }
        // No cert-table slot declared: skip CheckSum only, and hash the rest
        // straight through. Nothing is excluded that is not actually there.
        None => feed(&mut h, ck + 4, logical_len),
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// The logical (pre-signature, padded) length of a signed artifact: the whole
/// file minus its certificate table. Authenticode places the certificate
/// table last, which is what makes this exact rather than an estimate.
pub fn logical_len_of(bytes: &[u8]) -> Result<usize, String> {
    let cert = certificate_table_size(bytes)? as usize;
    bytes
        .len()
        .checked_sub(cert)
        .ok_or_else(|| "certificate table larger than the file".to_string())
}

/// Does this PE binary carry a signature?
///
/// Exactly one variant ([`Self::Unreadable`]) means "I could not look". The
/// others are all statements about the world — see the module docs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureState {
    /// A Certificate Table is present and non-empty. Says nothing about
    /// whether the signature is valid or the signer trusted.
    Signed,
    /// A well-formed PE with no Certificate Table, or an empty one. This is
    /// the state that refuses a Secure Boot load.
    Unsigned,
    /// The file is not there at all. **A finding, not an inability**, on any
    /// machine where the lift is the only writer.
    Missing,
    /// A genuine inability: unreadable, or not a PE we can parse. The ONLY
    /// variant that means "I could not look".
    Unreadable(String),
}

impl SignatureState {
    /// True only for [`Self::Signed`]. Deliberately not `!= Unsigned`, so an
    /// unreadable file can never pass for a signed one.
    pub fn is_signed(&self) -> bool {
        matches!(self, Self::Signed)
    }

    /// Whether this state is a statement about the world rather than a
    /// confession about the instrument. Everything except
    /// [`Self::Unreadable`].
    pub fn is_finding(&self) -> bool {
        !matches!(self, Self::Unreadable(_))
    }
}

/// Read `path` and say whether it carries an Authenticode signature.
pub fn signature_state(path: &Path) -> SignatureState {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return SignatureState::Missing
        }
        Err(e) => return SignatureState::Unreadable(format!("{path:?}: {e}")),
    };
    match certificate_table_size(&bytes) {
        Ok(0) => SignatureState::Unsigned,
        Ok(_) => SignatureState::Signed,
        Err(why) => SignatureState::Unreadable(format!("{path:?}: {why}")),
    }
}

/// Size of the PE Certificate Table, or why we could not find out.
///
/// Bounds-checked at every step: a truncated or hostile file yields an error,
/// never a panic and never a confident zero. A confident zero here would read
/// as "definitely unsigned" and could send someone to re-sign a file whose
/// real problem is that it is corrupt.
fn certificate_table_size(bytes: &[u8]) -> Result<u32, String> {
    let pe_off = u32_at(bytes, E_LFANEW)
        .ok_or("truncated before the PE header pointer")? as usize;
    if bytes.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        return Err("no PE signature at e_lfanew (not a PE binary?)".into());
    }
    // COFF file header is 20 bytes; the optional header follows it.
    let opt_off = pe_off + 4 + 20;
    let magic = u16_at(bytes, opt_off).ok_or("truncated before the optional header")?;
    let dd_start = match magic {
        0x10b => opt_off + DD_START_PE32,
        0x20b => opt_off + DD_START_PE32PLUS,
        other => return Err(format!("unknown optional-header magic {other:#x}")),
    };
    // NumberOfRvaAndSizes sits immediately before the directories; a binary
    // with fewer than 5 entries has no Certificate Table *slot* at all, which
    // is a well-formed way of being unsigned rather than a parse failure.
    let n_dd_off = dd_start - 4;
    let n_dd = u32_at(bytes, n_dd_off).ok_or("truncated before NumberOfRvaAndSizes")?;
    if (n_dd as usize) <= DD_SECURITY {
        return Ok(0);
    }
    // Each directory entry is (VirtualAddress u32, Size u32). For the
    // security directory the first field is a FILE OFFSET, not an RVA — a
    // detail that matters if this ever grows into a validator.
    let entry = dd_start + DD_SECURITY * 8;
    let size = u32_at(bytes, entry + 4).ok_or("truncated inside the data directories")?;
    Ok(size)
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// Is the ESP artifact a signed copy of exactly the current package binary?
///
/// **Answered by comparing Authenticode digests, NOT by comparing bytes and
/// NOT by trusting a recorded hash.** Three designs were considered and two
/// were wrong:
///
/// 1. **Byte comparison** (both peers' first specification) — dead. Signing
///    rewrites the binary, so a signed artifact can never be byte-identical
///    to its unsigned source. It would report divergence permanently from the
///    first successful sign, AND would have tested clean until then, because
///    until something is signed both files are identical. Correct in the
///    pre-failure world, wrong in the post-failure world, and only the
///    pre-failure world is available to test against.
///
/// 2. **A recorded source hash beside the artifact** (this module's own first
///    design) — weaker, and wrong in a subtler way that Ptah VIII named
///    (decision `50360d70`): it makes correctness depend on TWO FILES MOVING
///    IN LOCKSTEP, and silent divergence between an artifact and its metadata
///    is the very failure being fixed. A record can be updated without
///    re-signing, or the artifact re-signed without updating the record, and
///    **neither is detectable from the pair.** The cure reintroduced its own
///    disease one level up.
///
/// 3. **Authenticode digest of both files** — what this is. The answer is
///    derived from the two binaries themselves, so there is no metadata to
///    fall out of step. See [`authenticode_digest`] for the padding trap that
///    makes this non-obvious.
///
/// [`ProvenanceRecord`] survives, demoted from detector to **explainer**: a
/// bare digest mismatch says "diverged" without saying from what, to what,
/// and the human sentence wants the package version. Record it; never let the
/// gate read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Provenance {
    /// The artifact's Authenticode digest equals the current package
    /// binary's, padded to the artifact's own logical length. The ESP holds a
    /// signed copy of exactly this binary.
    Current,
    /// The package has moved on. The ESP copy still boots; the next reseal
    /// copies this new binary over the signed one and the entry stops
    /// booting. Invisible while it accumulates, detonates on a routine act.
    Diverged { artifact: String, source: String },
    /// No package binary to compare against. **A finding**: something removed
    /// the hypervisor package from a machine whose ESP artifact came from it.
    SourceMissing,
    /// A genuine inability: either file unreadable or unparseable. The ONLY
    /// variant that means "I could not look".
    Unreadable(String),
}

impl Provenance {
    /// Whether this state is a statement about the world rather than a
    /// confession about the instrument.
    pub fn is_finding(&self) -> bool {
        !matches!(self, Self::Unreadable(_))
    }
}

/// What gets written beside a signed artifact, and read back to compare.
///
/// Text, one `key=value` per line, because dom0 has no serde-fed config
/// reader on this path and a format busybox `grep` can read is worth more
/// here than a tidy one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvenanceRecord {
    /// SHA-256 of the SOURCE binary at sign time (the unsigned package copy).
    pub source_sha256: String,
    /// Where that source was read from, for a human reading the file.
    pub source_path: String,
}

impl ProvenanceRecord {
    /// Filename suffix for the record beside an artifact: `xen.efi` gets
    /// `xen.efi.provenance`. Kept next to the artifact so it travels with it
    /// through the rename into `grubx64.efi`.
    ///
    /// EXPLAINER ONLY. Its absence is not a finding about drift, because
    /// [`provenance_state`] never consults it — see that type's docs.
    pub const SUFFIX: &'static str = ".provenance";

    pub fn render(&self) -> String {
        format!(
            "# rotten-apple: what this signed artifact was built from.\n\
             # Compared against the CURRENT package binary to detect drift.\n\
             source_sha256={}\nsource_path={}\n",
            self.source_sha256, self.source_path
        )
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let mut sha = None;
        let mut path = None;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match line.split_once('=') {
                Some(("source_sha256", v)) => sha = Some(v.trim().to_string()),
                Some(("source_path", v)) => path = Some(v.trim().to_string()),
                _ => {}
            }
        }
        Ok(Self {
            source_sha256: sha.ok_or("no source_sha256 line")?,
            source_path: path.unwrap_or_default(),
        })
    }
}

/// SHA-256 of a file, lowercase hex.
pub fn sha256_file(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("{path:?}: {e}"))?;
    let mut h = Sha256::new();
    h.update(&bytes);
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Is `artifact` a signed copy of exactly `source`?
///
/// Reads no metadata. The logical length is taken from the ARTIFACT
/// (`len - cert_table_size`), which is what makes the comparison
/// assumption-free: `sbsign`'s alignment padding is discovered rather than
/// presumed, so a future `sbsign` that pads differently cannot turn every
/// correctly-signed artifact into a false "diverged".
pub fn provenance_state(artifact: &Path, source: &Path) -> Provenance {
    let a_bytes = match fs::read(artifact) {
        Ok(b) => b,
        Err(e) => return Provenance::Unreadable(format!("{artifact:?}: {e}")),
    };
    let s_bytes = match fs::read(source) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Provenance::SourceMissing
        }
        Err(e) => return Provenance::Unreadable(format!("{source:?}: {e}")),
    };
    let logical = match logical_len_of(&a_bytes) {
        Ok(n) => n,
        Err(why) => return Provenance::Unreadable(format!("{artifact:?}: {why}")),
    };
    let a_digest = match authenticode_digest(&a_bytes, logical) {
        Ok(d) => d,
        Err(why) => return Provenance::Unreadable(format!("{artifact:?}: {why}")),
    };
    // A source LONGER than the artifact's logical length cannot be what was
    // signed, and this must be judged HERE rather than left to the digest:
    // the digest ignores bytes past `logical`, so a longer source would
    // otherwise hash its truncated prefix and could match, reporting Current
    // for a binary that is demonstrably not the one signed.
    if s_bytes.len() > logical {
        return Provenance::Diverged {
            artifact: a_digest,
            source: format!("(package is {} bytes, too long to be it)", s_bytes.len()),
        };
    }
    let s_digest = match authenticode_digest(&s_bytes, logical) {
        Ok(d) => d,
        Err(why) => return Provenance::Unreadable(format!("{source:?}: {why}")),
    };
    if a_digest == s_digest {
        Provenance::Current
    } else {
        Provenance::Diverged { artifact: a_digest, source: s_digest }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// Minimal PE32+ with `n_dd` data directories and the given Certificate
    /// Table size. Hand-built rather than pulled from a fixture so the test
    /// does not depend on a real binary being present.
    fn pe(n_dd: u32, cert_size: u32, magic: u16) -> Vec<u8> {
        let pe_off = 0x80usize;
        let opt_off = pe_off + 4 + 20;
        let dd_start = opt_off
            + if magic == 0x20b { DD_START_PE32PLUS } else { DD_START_PE32 };
        let mut b = vec![0u8; dd_start + 16 * 8];
        b[E_LFANEW..E_LFANEW + 4].copy_from_slice(&(pe_off as u32).to_le_bytes());
        b[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
        b[opt_off..opt_off + 2].copy_from_slice(&magic.to_le_bytes());
        b[dd_start - 4..dd_start].copy_from_slice(&n_dd.to_le_bytes());
        let entry = dd_start + DD_SECURITY * 8;
        b[entry + 4..entry + 8].copy_from_slice(&cert_size.to_le_bytes());
        b
    }

    fn write(dir: &Path, name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let p = dir.join(name);
        let mut f = fs::File::create(&p).unwrap();
        f.write_all(bytes).unwrap();
        p
    }

    #[test]
    fn a_nonzero_certificate_table_reads_as_signed() {
        assert_eq!(certificate_table_size(&pe(16, 0x1234, 0x20b)), Ok(0x1234));
        assert_eq!(certificate_table_size(&pe(16, 0x1234, 0x10b)), Ok(0x1234));
    }

    #[test]
    fn a_zero_certificate_table_reads_as_unsigned() {
        assert_eq!(certificate_table_size(&pe(16, 0, 0x20b)), Ok(0));
    }

    /// Fewer than 5 directories is a well-formed way of having no Certificate
    /// Table slot — unsigned, not a parse failure.
    #[test]
    fn too_few_data_directories_is_unsigned_not_an_error() {
        assert_eq!(certificate_table_size(&pe(4, 0x99, 0x20b)), Ok(0));
    }

    /// A truncated or non-PE file must NEVER yield a confident zero: that
    /// would read as "definitely unsigned" and send someone to re-sign a file
    /// whose real problem is corruption.
    #[test]
    fn garbage_is_unreadable_never_a_confident_zero() {
        assert!(certificate_table_size(&[]).is_err());
        assert!(certificate_table_size(&[0u8; 8]).is_err());
        assert!(certificate_table_size(&vec![0xffu8; 4096]).is_err());
        // Cut INTO the data directories, before the Certificate Table entry.
        let full = pe(16, 0x10, 0x20b);
        let dd_start = full.len() - 16 * 8;
        assert!(certificate_table_size(&full[..dd_start + DD_SECURITY * 8 + 2]).is_err());
    }

    /// DELIBERATE TOLERANCE, pinned because a reader would reasonably expect
    /// the opposite. The Certificate Table is the FIFTH of up to sixteen data
    /// directories, so a file truncated somewhere in the later directories
    /// still has a perfectly readable Certificate Table — and we report what
    /// we read rather than inventing an inability from damage that does not
    /// touch the field.
    ///
    /// This is the honest side of the same coin as the test above: we refuse
    /// to guess when the field is unreachable, and we refuse to pretend
    /// blindness when it is not. A check that widened "the file is damaged
    /// somewhere" into "I cannot tell if it is signed" would push real
    /// answers into COULD-NOT-DETERMINE, which is the failure this whole
    /// module exists to avoid.
    #[test]
    fn truncation_after_the_certificate_table_still_reads_it() {
        let mut b = pe(16, 0x1234, 0x20b);
        b.truncate(b.len() - 40);
        assert_eq!(certificate_table_size(&b), Ok(0x1234));
    }

    #[test]
    fn an_absent_file_is_missing_not_unreadable() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(
            signature_state(&d.path().join("nope.efi")),
            SignatureState::Missing
        );
    }

    #[test]
    fn is_signed_is_true_for_signed_only() {
        assert!(SignatureState::Signed.is_signed());
        assert!(!SignatureState::Unsigned.is_signed());
        assert!(!SignatureState::Missing.is_signed());
        assert!(!SignatureState::Unreadable("x".into()).is_signed());
    }

    /// THE THREE-WAY ORACLE, and the reason the digest design was adopted
    /// over this module's own first one.
    ///
    /// Ptah VIII measured these two values with an independent Python
    /// implementation and cross-checked the signed one against the number
    /// `sbverify` itself prints in its "got:" line on a tampered image. This
    /// asserts OUR implementation reproduces both — so three implementations
    /// agree, one of them being sbsigntool.
    ///
    /// The pair matters more than either value. `PADDED` is the correct
    /// answer; `UNPADDED` is the trap — the Authenticode digest already
    /// excludes CheckSum and the cert-table directory entry, so it LOOKS
    /// signing-invariant, and it is not, purely because sbsign pads to
    /// alignment before digesting. Pinning the wrong answer too means a
    /// future refactor that silently drops the padding fails loudly here
    /// instead of reporting every signed artifact as diverged.
    #[test]
    fn reproduces_sbsigntools_own_authenticode_digest() {
        const UNPADDED: &str =
            "f978faeaf9321374c4e5768ced48aa6041290e496f7bf20072442a18724d828d";
        const PADDED: &str =
            "151ea753e0cdc562ce549062024c4b8f326cc8caf60ad69856d0355af9b5d737";
        let pkg = Path::new("/boot/xen-4.20-amd64.efi");
        if !pkg.exists() {
            return; // honest on another machine
        }
        let bytes = fs::read(pkg).unwrap();
        assert_eq!(bytes.len(), 24_358_067, "different Xen build; digests will differ");
        assert_eq!(authenticode_digest(&bytes, bytes.len()).unwrap(), UNPADDED);
        assert_eq!(authenticode_digest(&bytes, 24_358_072).unwrap(), PADDED);
    }

    /// MALFORMED INPUT, which the three-way oracle cannot reach.
    ///
    /// Ptah VIII's generalisation of this module's own fourth specimen, and it
    /// is the sharpest version of it: **a fixture family that only constructs
    /// WELL-FORMED artifacts cannot detect a parser that is wrong about
    /// malformed ones.** All three implementations agree on valid input — that
    /// is what made the oracle worth having and also what makes it blind here.
    /// This parser decides whether a machine boots, so it gets hostile input.
    #[test]
    fn a_pe_declaring_no_certificate_slot_is_digested_without_skipping_one() {
        // Four data directories: `dd_start + 4*8` lands in the SECTION TABLE,
        // not in a Certificate Table entry. Skipping 8 bytes there would
        // exclude real data — silently, with no error.
        let few = pe(4, 0, 0x20b);
        let n = few.len();
        let d = authenticode_digest(&few, n).unwrap();

        // Perturbing the bytes AT that offset must change the digest, because
        // with only four directories declared they are section-table content
        // and nothing licences excluding them.
        let opt_off = 0x80 + 4 + 20;
        let dd_start = opt_off + DD_START_PE32PLUS;
        let mut poked = few.clone();
        poked[dd_start + DD_SECURITY * 8 + 4] ^= 0xff;
        assert_ne!(
            authenticode_digest(&poked, n).unwrap(),
            d,
            "with <5 data directories there is no cert-table entry to skip, so \
             those bytes are real content and MUST be covered"
        );

        // And the same perturbation on a 16-directory PE must NOT change it.
        let many = pe(16, 0, 0x20b);
        let n2 = many.len();
        let mut poked2 = many.clone();
        poked2[dd_start + DD_SECURITY * 8 + 4] ^= 0xff;
        assert_eq!(
            authenticode_digest(&poked2, n2).unwrap(),
            authenticode_digest(&many, n2).unwrap(),
            "with 16 declared, those same bytes ARE the cert-table entry"
        );
    }

    /// A corrupt certificate-table size must not wrap. In release Rust a bare
    /// `len - cert` underflows silently and yields a colossal length; in debug
    /// it panics. Neither is acceptable in something a boot path consults.
    #[test]
    fn a_certificate_table_larger_than_the_file_is_refused_not_wrapped() {
        let mut b = pe(16, 0, 0x20b);
        let opt_off = 0x80 + 4 + 20;
        let e = opt_off + DD_START_PE32PLUS + DD_SECURITY * 8;
        b[e + 4..e + 8].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        assert!(logical_len_of(&b).is_err(), "must refuse, never wrap");
    }

    /// Hostile headers must produce an inability, never a confident digest.
    #[test]
    fn hostile_headers_yield_errors_not_confident_digests() {
        for (name, bytes) in [
            ("empty", vec![]),
            ("all ones", vec![0xffu8; 512]),
            ("e_lfanew past EOF", {
                let mut b = vec![0u8; 64];
                b[E_LFANEW..E_LFANEW + 4].copy_from_slice(&0xffff_ff00u32.to_le_bytes());
                b
            }),
        ] {
            assert!(
                authenticode_digest(&bytes, bytes.len().max(1)).is_err(),
                "{name} must be an error, not a digest"
            );
        }
    }

    /// A GAPPED PE still COMPARES correctly, which is the property this
    /// module actually relies on — and the test exists to pin the boundary of
    /// the three-way oracle rather than to add another agreement to it.
    ///
    /// Our linear hash and true Authenticode part ways on any PE with
    /// inter-section gaps. That does not matter here, because both sides go
    /// through this same function and the deviation is two-sided. It would
    /// matter enormously if anyone validated against a real signature. Pinning
    /// the property we depend on documents the design choice instead of
    /// leaving it to be rediscovered by whoever tries.
    #[test]
    fn a_gapped_pe_still_compares_correctly_even_though_we_are_not_spec_here() {
        let d = tempfile::tempdir().unwrap();
        // A "gap": payload with a hole of zeros no section would describe.
        let mut src_bytes = pe(16, 0, 0x20b);
        src_bytes.extend(std::iter::repeat(0).take(64));
        src_bytes.extend(b"payload-after-the-gap");
        let source = write(&d.path(), "xen.efi", &src_bytes);
        let artifact =
            write(&d.path(), "grubx64.efi", &sign_like_sbsign(&src_bytes, 0x40, 0));

        assert_eq!(
            provenance_state(&artifact, &source),
            Provenance::Current,
            "the COMPARE use must survive gaps -- both sides use this same \
             function, so the linear-vs-spec deviation is two-sided"
        );

        // And it must still DETECT a change on the far side of the gap,
        // otherwise "compares correctly" would be vacuous.
        let mut moved = src_bytes.clone();
        *moved.last_mut().unwrap() ^= 0xff;
        let moved_src = write(&d.path(), "xen-moved.efi", &moved);
        assert!(matches!(
            provenance_state(&artifact, &moved_src),
            Provenance::Diverged { .. }
        ));
    }


    /// A SECTION-WALK reference implementation of the Authenticode digest,
    /// living in the test module so the production path stays linear.
    ///
    /// Ptah VIII's third option, and it defeats the objection I raised to
    /// their first. Pinning our disagreement against *sbsigntool* would need
    /// openssl + sbsign + a throwaway key generated at test time — three
    /// external binaries this crate's tests would then require, in a crate
    /// that must build for a dom0 where sbverify does not exist at all. This
    /// needs nothing, and it pins the boundary against **the spec's
    /// algorithm** rather than a tool version, so it cannot rot when
    /// sbsigntool changes.
    ///
    /// Walks: headers (minus CheckSum, minus DataDirectory[4]) up to
    /// `SizeOfHeaders`, then section bodies in `PointerToRawData` order, then
    /// whatever trails them.
    fn section_walk_digest(b: &[u8], logical_len: usize) -> String {
        let pe = u32_at(b, E_LFANEW).unwrap() as usize;
        let opt = pe + 4 + 20;
        let n_sections = u16_at(b, pe + 4 + 2).unwrap() as usize;
        let opt_size = u16_at(b, pe + 4 + 16).unwrap() as usize;
        let dd_start = opt + DD_START_PE32PLUS;
        let ck = opt + OPT_CHECKSUM;
        let sec = dd_start + DD_SECURITY * 8;
        let size_of_headers = u32_at(b, opt + 60).unwrap() as usize;

        let mut h = Sha256::new();
        let at = |i: usize| b.get(i).copied().unwrap_or(0);
        let mut feed = |h: &mut Sha256, from: usize, to: usize| {
            let v: Vec<u8> = (from..to).map(at).collect();
            h.update(&v);
        };
        feed(&mut h, 0, ck);
        feed(&mut h, ck + 4, sec);
        feed(&mut h, sec + 8, size_of_headers);

        // Section headers start after the optional header; 40 bytes each.
        let sec_table = opt + opt_size;
        let mut bodies: Vec<(usize, usize)> = (0..n_sections)
            .map(|i| {
                let e = sec_table + i * 40;
                (
                    u32_at(b, e + 20).unwrap() as usize, // PointerToRawData
                    u32_at(b, e + 16).unwrap() as usize, // SizeOfRawData
                )
            })
            .filter(|(ptr, size)| *ptr != 0 && *size != 0)
            .collect();
        bodies.sort();
        let mut consumed = size_of_headers;
        for (ptr, size) in bodies {
            feed(&mut h, ptr, ptr + size);
            consumed = consumed.max(ptr + size);
        }
        // Trailing data beyond the last section, up to the logical length.
        if logical_len > consumed {
            feed(&mut h, consumed, logical_len);
        }
        h.finalize().iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Build a PE with real section headers, optionally leaving a GAP between
    /// the headers and the first section body.
    fn pe_with_sections(gap: usize) -> Vec<u8> {
        let pe_off = 0x80usize;
        let opt_off = pe_off + 4 + 20;
        let opt_size = DD_START_PE32PLUS + 16 * 8;
        let sec_table = opt_off + opt_size;
        let headers_end = sec_table + 40;
        let size_of_headers = headers_end;
        let body_at = size_of_headers + gap;
        let body_len = 64usize;

        let mut b = vec![0u8; body_at + body_len];
        b[E_LFANEW..E_LFANEW + 4].copy_from_slice(&(pe_off as u32).to_le_bytes());
        b[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
        b[pe_off + 4 + 2..pe_off + 4 + 4].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections
        b[pe_off + 4 + 16..pe_off + 4 + 18]
            .copy_from_slice(&(opt_size as u16).to_le_bytes());
        b[opt_off..opt_off + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        b[opt_off + 60..opt_off + 64]
            .copy_from_slice(&(size_of_headers as u32).to_le_bytes());
        let dd_start = opt_off + DD_START_PE32PLUS;
        b[dd_start - 4..dd_start].copy_from_slice(&16u32.to_le_bytes());
        b[sec_table..sec_table + 5].copy_from_slice(b".text");
        b[sec_table + 16..sec_table + 20].copy_from_slice(&(body_len as u32).to_le_bytes());
        b[sec_table + 20..sec_table + 24].copy_from_slice(&(body_at as u32).to_le_bytes());
        for (i, byte) in b[body_at..].iter_mut().enumerate() {
            *byte = (i % 251) as u8;
        }
        // Make any gap non-zero, so including or excluding it CHANGES the hash
        // -- a gap of zeros would let both algorithms agree by accident and
        // this whole test would prove nothing.
        for byte in b[size_of_headers..body_at].iter_mut() {
            *byte = 0xdd;
        }
        b
    }

    /// THE BOUNDARY, NOW A TESTED PROPERTY RATHER THAN A PROSE CLAIM.
    ///
    /// The docs say this is a COMPARISON digest and not a VALIDATION digest.
    /// Prose does not fail. Without this, the next reader sees "cross-checked
    /// three ways against sbsigntool" and reaches for it as a validator, and
    /// every test passes while they do.
    #[test]
    fn linear_and_section_walk_agree_without_gaps_and_diverge_with_them() {
        let flat = pe_with_sections(0);
        assert_eq!(
            authenticode_digest(&flat, flat.len()).unwrap(),
            section_walk_digest(&flat, flat.len()),
            "on a gap-free PE the two algorithms MUST agree -- this is the \
             basis on which the sbsigntool oracle holds for xen.efi"
        );

        let gapped = pe_with_sections(32);
        assert_ne!(
            authenticode_digest(&gapped, gapped.len()).unwrap(),
            section_walk_digest(&gapped, gapped.len()),
            "with an inter-section gap the linear digest covers bytes the \
             spec's section walk does not -- THIS is why the production \
             function must never be used to validate a real signature"
        );
    }

    /// And the same reference confirms the oracle's own basis on the REAL
    /// binary: xen.efi is gap-free, which is the measured reason three
    /// implementations agreed. Skips where the file is absent.
    #[test]
    fn the_hosts_real_hypervisor_is_gap_free_which_is_why_the_oracle_held() {
        let p = Path::new("/boot/xen-4.20-amd64.efi");
        if !p.exists() {
            return;
        }
        let b = fs::read(p).unwrap();
        assert_eq!(
            authenticode_digest(&b, b.len()).unwrap(),
            section_walk_digest(&b, b.len()),
            "if this ever fails, xen.efi has grown a gap and the three-way \
             oracle's agreement no longer means what its comment claims"
        );
    }

    /// The padding must be DERIVED, never presumed. A signed artifact states
    /// its own logical length, so an sbsign that padded to 16 bytes instead
    /// of 8 must still verify — hardcoding the alignment would reproduce this
    /// module's original defect, a false positive that fires forever.
    #[test]
    fn the_logical_length_comes_from_the_artifact_not_an_assumption() {
        let mut signed = pe(16, 0x40, 0x20b);
        signed.extend_from_slice(&[0u8; 0x40]); // the "certificate table"
        assert_eq!(logical_len_of(&signed).unwrap(), signed.len() - 0x40);

        // Same headers, no cert table: logical length is the whole file.
        let unsigned = pe(16, 0, 0x20b);
        assert_eq!(logical_len_of(&unsigned).unwrap(), unsigned.len());
    }

    /// Digesting must ignore precisely the two fields signing rewrites, and
    /// nothing else. Perturb CheckSum and the cert-table directory entry:
    /// digest unchanged. Perturb a payload byte: digest changes.
    #[test]
    fn the_digest_ignores_only_what_signing_rewrites() {
        let base = pe(16, 0, 0x20b);
        let n = base.len();
        let d0 = authenticode_digest(&base, n).unwrap();

        let opt_off = 0x80 + 4 + 20;
        let mut ck = base.clone();
        ck[opt_off + OPT_CHECKSUM] ^= 0xff;
        assert_eq!(authenticode_digest(&ck, n).unwrap(), d0, "CheckSum must be excluded");

        let dd_start = opt_off + DD_START_PE32PLUS;
        let mut sec = base.clone();
        sec[dd_start + DD_SECURITY * 8 + 4] ^= 0xff;
        assert_eq!(
            authenticode_digest(&sec, n).unwrap(),
            d0,
            "the cert-table directory entry must be excluded"
        );

        let mut payload = base.clone();
        let last = payload.len() - 1;
        payload[last] ^= 0xff;
        assert_ne!(
            authenticode_digest(&payload, n).unwrap(),
            d0,
            "a payload byte MUST change the digest -- otherwise this detects nothing"
        );
    }

    /// THE GUARD. Exactly one variant of each enum may mean "I could not
    /// look". If someone adds a variant, this fails until they classify it —
    /// which is the whole discipline: an absence on a lifted machine is a
    /// finding, and quietly filing it as an inability is how a real problem
    /// becomes a shrug.
    #[test]
    fn exactly_one_variant_per_enum_is_an_inability() {
        let sig = [
            SignatureState::Signed,
            SignatureState::Unsigned,
            SignatureState::Missing,
            SignatureState::Unreadable(String::new()),
        ];
        assert_eq!(sig.iter().filter(|s| !s.is_finding()).count(), 1);
        assert_eq!(
            sig.iter().filter(|s| !s.is_finding()).next(),
            Some(&SignatureState::Unreadable(String::new()))
        );

        let prov = [
            Provenance::Current,
            Provenance::Diverged { artifact: String::new(), source: String::new() },
            Provenance::SourceMissing,
            Provenance::Unreadable(String::new()),
        ];
        assert_eq!(prov.iter().filter(|p| !p.is_finding()).count(), 1);
    }

    #[test]
    fn a_provenance_record_round_trips() {
        let r = ProvenanceRecord {
            source_sha256: "abc123".into(),
            source_path: "/boot/xen-4.20-amd64.efi".into(),
        };
        assert_eq!(ProvenanceRecord::parse(&r.render()).unwrap(), r);
    }

    #[test]
    fn a_record_without_a_hash_is_an_error_not_an_empty_hash() {
        assert!(ProvenanceRecord::parse("# just a comment\nsource_path=/x\n").is_err());
    }

    /// What `sbsign` does, reduced to the two parts that matter here: pad to
    /// 8-byte alignment, then append a certificate table and record its size.
    /// `extra` perturbs the payload, to build an artifact that is NOT a signed
    /// copy of the source.
    fn sign_like_sbsign(source: &[u8], cert: usize, extra: u8) -> Vec<u8> {
        let mut b = source.to_vec();
        if extra != 0 {
            *b.last_mut().unwrap() ^= extra;
        }
        while b.len() % 8 != 0 {
            b.push(0);
        }
        let opt_off = 0x80 + 4 + 20;
        let dd_start = opt_off + DD_START_PE32PLUS;
        let e = dd_start + DD_SECURITY * 8;
        let at = b.len() as u32;
        b[e..e + 4].copy_from_slice(&at.to_le_bytes());
        b[e + 4..e + 8].copy_from_slice(&(cert as u32).to_le_bytes());
        b.extend(std::iter::repeat(0xab).take(cert));
        b
    }

    /// THE REGRESSION THAT MOTIVATED THE WHOLE MODULE, now proved against the
    /// digest detector rather than a recorded hash: signing changes the bytes
    /// AND the artifact gets renamed, and the verdict must survive both with
    /// no metadata whatsoever.
    #[test]
    fn the_digest_detector_survives_signing_and_renaming_with_no_metadata() {
        let d = tempfile::tempdir().unwrap();
        // A source whose length is deliberately NOT 8-aligned, so the padding
        // path is actually exercised.
        let mut src_bytes = pe(16, 0, 0x20b);
        src_bytes.push(0x5a);
        let source = write(&d.path(), "xen-4.20-amd64.efi", &src_bytes);
        let artifact = write(
            &d.path(),
            "grubx64.efi",
            &sign_like_sbsign(&src_bytes, 0x40, 0),
        );

        assert_ne!(src_bytes.len() % 8, 0, "the padding path must be exercised");
        assert_ne!(
            fs::read(&artifact).unwrap(),
            fs::read(&source).unwrap(),
            "a signed artifact must differ from its source -- if these were \
             equal a byte comparison would look fine and this test would \
             prove nothing"
        );
        assert!(signature_state(&artifact).is_signed());
        // No .provenance file exists anywhere in this test, on purpose.
        assert_eq!(provenance_state(&artifact, &source), Provenance::Current);
    }

    #[test]
    fn a_moved_package_reads_as_diverged() {
        let d = tempfile::tempdir().unwrap();
        let src_bytes = pe(16, 0, 0x20b);
        let source = write(&d.path(), "xen.efi", &src_bytes);
        // Signed from a DIFFERENT payload than the source now holds.
        let artifact = write(
            &d.path(),
            "grubx64.efi",
            &sign_like_sbsign(&src_bytes, 0x40, 0xff),
        );
        assert!(matches!(
            provenance_state(&artifact, &source),
            Provenance::Diverged { .. }
        ));
    }

    /// A missing provenance record must NOT change the verdict, because the
    /// detector never reads one. This is the whole reason the recorded-hash
    /// design was replaced: it made correctness depend on two files moving in
    /// lockstep, which is the failure being fixed.
    #[test]
    fn a_missing_provenance_record_does_not_affect_the_verdict() {
        let d = tempfile::tempdir().unwrap();
        let src_bytes = pe(16, 0, 0x20b);
        let source = write(&d.path(), "xen.efi", &src_bytes);
        let artifact = write(
            &d.path(),
            "grubx64.efi",
            &sign_like_sbsign(&src_bytes, 0x40, 0),
        );
        assert_eq!(provenance_state(&artifact, &source), Provenance::Current);

        // And a CORRUPT record must not either -- an explainer that lies
        // cannot be allowed to change an answer it does not participate in.
        fs::write(d.path().join("grubx64.efi.provenance"), "source_sha256=lies\n")
            .unwrap();
        assert_eq!(provenance_state(&artifact, &source), Provenance::Current);
    }

    #[test]
    fn a_record_with_no_source_to_compare_is_source_missing() {
        let d = tempfile::tempdir().unwrap();
        let artifact = write(&d.path(), "grubx64.efi", &pe(16, 0x800, 0x20b));
        fs::write(
            d.path().join("grubx64.efi.provenance"),
            ProvenanceRecord {
                source_sha256: "0".repeat(64),
                source_path: "/boot/gone.efi".into(),
            }
            .render(),
        )
        .unwrap();
        assert_eq!(
            provenance_state(&artifact, &d.path().join("gone.efi")),
            Provenance::SourceMissing
        );
    }

    /// THE HOST ORACLE. This machine's real shim IS signed and its real
    /// hypervisor is NOT -- the two facts the whole Secure Boot lane rests
    /// on. Our pure-Rust reader must agree with `sbverify` on both, or it is
    /// not a replacement for it. Skips rather than fails where the files are
    /// absent, so it stays honest on another machine.
    #[test]
    fn agrees_with_sbverify_on_this_hosts_real_binaries() {
        let shim = Path::new("/boot/efi/EFI/ubuntu/shimx64.efi");
        if shim.exists() {
            assert_eq!(
                signature_state(shim),
                SignatureState::Signed,
                "sbverify reports 'signature 1' on Ubuntu's shim"
            );
        }
        // The distro hypervisor is always unsigned. The ESP copy is whatever
        // the operator last installed (unsigned until 2026-09-14, signed
        // since), so for it ask sbverify itself rather than pin a state a
        // routine install flips.
        let distro = Path::new("/boot/xen-4.20-amd64.efi");
        if distro.exists() {
            assert_eq!(signature_state(distro), SignatureState::Unsigned,
                "sbverify reports 'No signature table present' on {}", distro.display());
        }
        let esp = Path::new("/boot/efi/EFI/xen/xen.efi");
        let listed = std::process::Command::new("sbverify").arg("--list").arg(esp).output();
        if let (true, Ok(out)) = (esp.exists(), listed) {
            let text = String::from_utf8_lossy(&out.stdout).to_string()
                + &String::from_utf8_lossy(&out.stderr);
            let want = if text.contains("No signature table present") {
                SignatureState::Unsigned
            } else {
                SignatureState::Signed
            };
            assert_eq!(signature_state(esp), want, "sbverify --list on {}: {text}", esp.display());
        }
    }
}
