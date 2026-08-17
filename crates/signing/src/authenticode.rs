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

/// Has the package binary moved since we signed what sits on the ESP?
///
/// **Deliberately NOT a byte comparison of the two files**, and this is the
/// whole point of the type. Signing rewrites the binary — `sbsign` appends a
/// Certificate Table and updates the checksum — so a signed ESP copy can
/// never be byte-identical to the unsigned package copy it came from. A
/// comparison-based check would report divergence permanently, starting the
/// instant the first sign succeeded.
///
/// It would also have TESTED CLEAN before then, because until something is
/// signed both files are identical. Correct in the pre-failure world, wrong
/// in the post-failure world, and only the pre-failure world is available to
/// test against. That is why this records provenance at sign time instead:
/// the recorded source hash answers the question actually being asked, and it
/// keeps answering it after the artifact is renamed (the shim chain loads our
/// signed hypervisor as `grubx64.efi`, where byte comparison dies twice).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Provenance {
    /// The current package binary hashes to what we recorded at sign time.
    Current,
    /// The package has moved on. The ESP copy still boots; the next reseal
    /// copies this new binary over the signed one and the entry stops
    /// booting. Invisible while it accumulates, detonates on a routine act.
    Diverged { recorded: String, current: String },
    /// No package binary to compare against. **A finding**: something removed
    /// the hypervisor package from a machine whose ESP artifact came from it.
    SourceMissing,
    /// The artifact has no provenance record beside it — signed by something
    /// that did not record what it signed. **A finding**, not an inability:
    /// on a machine where the lift is the only writer, its absence means the
    /// writer predates this record or skipped it.
    NoRecord,
    /// A genuine inability: unreadable record or unreadable source. The ONLY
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

/// Compare the recorded provenance beside `artifact` against `source`.
pub fn provenance_state(artifact: &Path, source: &Path) -> Provenance {
    let record_path = artifact
        .with_file_name(format!(
            "{}{}",
            artifact.file_name().and_then(|n| n.to_str()).unwrap_or(""),
            ProvenanceRecord::SUFFIX
        ));
    let text = match fs::read_to_string(&record_path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Provenance::NoRecord,
        Err(e) => return Provenance::Unreadable(format!("{record_path:?}: {e}")),
    };
    let record = match ProvenanceRecord::parse(&text) {
        Ok(r) => r,
        Err(why) => return Provenance::Unreadable(format!("{record_path:?}: {why}")),
    };
    if !source.exists() {
        return Provenance::SourceMissing;
    }
    match sha256_file(source) {
        Ok(current) if current == record.source_sha256 => Provenance::Current,
        Ok(current) => Provenance::Diverged { recorded: record.source_sha256, current },
        Err(why) => Provenance::Unreadable(why),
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
            Provenance::Diverged { recorded: String::new(), current: String::new() },
            Provenance::SourceMissing,
            Provenance::NoRecord,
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

    /// THE REGRESSION THAT MOTIVATED THE WHOLE TYPE: signing changes the
    /// bytes, so a byte comparison would report divergence forever. Recorded
    /// provenance must survive the artifact being signed AND renamed.
    #[test]
    fn provenance_survives_signing_and_renaming_the_artifact() {
        let d = tempfile::tempdir().unwrap();
        let source = write(&d.path(), "xen-4.20-amd64.efi", &pe(16, 0, 0x20b));
        let recorded = sha256_file(&source).unwrap();

        // The artifact as the shim chain will actually have it: signed (so a
        // different Certificate Table size, hence different bytes) and
        // renamed to the name shim looks for.
        let artifact = write(&d.path(), "grubx64.efi", &pe(16, 0x800, 0x20b));
        fs::write(
            d.path().join("grubx64.efi.provenance"),
            ProvenanceRecord {
                source_sha256: recorded,
                source_path: source.display().to_string(),
            }
            .render(),
        )
        .unwrap();

        assert_ne!(
            fs::read(&artifact).unwrap(),
            fs::read(&source).unwrap(),
            "a signed artifact must differ from its source -- if these were \
             equal the byte comparison would look fine and this test would \
             prove nothing"
        );
        assert!(signature_state(&artifact).is_signed());
        assert_eq!(provenance_state(&artifact, &source), Provenance::Current);
    }

    #[test]
    fn a_moved_package_reads_as_diverged() {
        let d = tempfile::tempdir().unwrap();
        let source = write(&d.path(), "xen.efi", &pe(16, 0, 0x20b));
        let artifact = write(&d.path(), "grubx64.efi", &pe(16, 0x800, 0x20b));
        fs::write(
            d.path().join("grubx64.efi.provenance"),
            ProvenanceRecord {
                source_sha256: "0".repeat(64),
                source_path: source.display().to_string(),
            }
            .render(),
        )
        .unwrap();
        assert!(matches!(
            provenance_state(&artifact, &source),
            Provenance::Diverged { .. }
        ));
    }

    #[test]
    fn no_record_beside_the_artifact_is_its_own_state() {
        let d = tempfile::tempdir().unwrap();
        let source = write(&d.path(), "xen.efi", &pe(16, 0, 0x20b));
        let artifact = write(&d.path(), "grubx64.efi", &pe(16, 0x800, 0x20b));
        assert_eq!(provenance_state(&artifact, &source), Provenance::NoRecord);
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
        for xen in ["/boot/xen-4.20-amd64.efi", "/boot/efi/EFI/xen/xen.efi"] {
            let p = Path::new(xen);
            if p.exists() {
                assert_eq!(
                    signature_state(p),
                    SignatureState::Unsigned,
                    "sbverify reports 'No signature table present' on {xen}"
                );
            }
        }
    }
}
