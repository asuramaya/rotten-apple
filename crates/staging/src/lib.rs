//! Boot-asset staging — the pending→live state machine behind build-from-inside
//! (#20, docs/TRUST.md §7).
//!
//! A candidate set of dom0 boot assets (a rebuilt `thin-dom0.cpio.gz`, kernel,
//! …) is STAGED to a pending area, then PROMOTED to the live location (the ESP)
//! only after an operator signature over its `SHA256SUMS` verifies under the
//! `rotten-apple-stage` namespace. The guest builds and submits; dom0, gated by
//! the operator's physical touch, promotes. The guest never reaches the live
//! path.
//!
//! This crate is the reusable CORE, deliberately narrow:
//! - **Transport-agnostic** — HOW the candidate arrives (an outbox vdisk the
//!   guest writes, a shared artifact, …) and the panel UX live above this.
//! - **Mechanism-agnostic about the signature** — it calls
//!   `rotten-apple-signing`'s pure-Rust Phase 2 verifier ([`verify_file_pure`]),
//!   which runs in dom0 (dropbear-only, no ssh-keygen) and everywhere else.
//! - **Inert until enrolled** — with no key pinned, [`Staging::authorize`]
//!   returns [`Verdict::NoSignersPinned`] and promotes NOTHING. The
//!   stage-from-inside path is simply unavailable until a key is enrolled; boot
//!   assets are updated with the bare-metal `lift` until then.
//!
//! Same promote a future `lift` refactor can call, so bare-metal and
//! build-from-inside share one pending→live code path (follow-up, not done
//! here).

use std::io::Read;
use std::path::{Path, PathBuf};

use rotten_apple_signing::{verify_file_pure, Verdict, VerifyError, NS_STAGE};
use sha2::{Digest, Sha256};

const SUMS: &str = "SHA256SUMS";
const SIG: &str = "SHA256SUMS.sig";
const KIND: &str = "KIND";

/// A staged candidate: its assets, their hashes, and what kind of update it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// Deterministic id — short hex of `sha256(SHA256SUMS)`. Identical
    /// candidates dedup to the same pending slot.
    pub id: String,
    /// Human label recorded for the panel, e.g. `"dom0-core"` or
    /// `"daemon:orchestratord"`. Reboot-vs-hot-swap is the caller's decision;
    /// this records intent (docs/TRUST.md §7 update spectrum).
    pub kind: String,
    /// `(filename, sha256-hex)` per asset, parsed from `SHA256SUMS`.
    pub assets: Vec<(String, String)>,
}

#[derive(Debug)]
pub enum StageError {
    /// An asset's bytes did not match its `SHA256SUMS` line.
    HashMismatch { asset: String },
    /// `SHA256SUMS` missing or malformed.
    BadManifest(String),
    /// No such pending candidate.
    NotFound(String),
    /// A signature was present but rejected — fail-closed, no promote.
    Rejected(String),
    /// `ssh-keygen` absent (the Phase 1 verifier). Not hit by dom0's Phase 2.
    ToolMissing,
    Io(std::io::Error),
}

impl std::fmt::Display for StageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StageError::HashMismatch { asset } => write!(f, "hash mismatch for {asset}"),
            StageError::BadManifest(m) => write!(f, "bad manifest: {m}"),
            StageError::NotFound(id) => write!(f, "no pending candidate {id}"),
            StageError::Rejected(d) => write!(f, "signature rejected: {d}"),
            StageError::ToolMissing => f.write_str("ssh-keygen not found"),
            StageError::Io(e) => write!(f, "io error: {e}"),
        }
    }
}

impl std::error::Error for StageError {}

impl From<VerifyError> for StageError {
    fn from(e: VerifyError) -> Self {
        match e {
            VerifyError::Rejected { detail } => StageError::Rejected(detail),
            VerifyError::ToolMissing => StageError::ToolMissing,
            VerifyError::Io(e) => StageError::Io(e),
        }
    }
}

/// Staging rooted at a `pending` area and a `live` root (the ESP mount in
/// production; any dir in tests).
pub struct Staging {
    pending_root: PathBuf,
    live_root: PathBuf,
}

impl Staging {
    pub fn new(pending_root: impl Into<PathBuf>, live_root: impl Into<PathBuf>) -> Self {
        Self { pending_root: pending_root.into(), live_root: live_root.into() }
    }

    /// Stage the candidate in `src_dir` (must contain `SHA256SUMS` and the named
    /// assets) under label `kind`. Every asset's bytes are verified against
    /// `SHA256SUMS` BEFORE acceptance — a candidate that doesn't match its own
    /// manifest is refused here, not discovered at promote time. Returns the
    /// [`Candidate`]. Idempotent: identical content maps to the same slot.
    pub fn stage(&self, src_dir: &Path, kind: &str) -> Result<Candidate, StageError> {
        let sums = std::fs::read_to_string(src_dir.join(SUMS))
            .map_err(|e| StageError::BadManifest(format!("read {SUMS}: {e}")))?;
        let assets = parse_sums(&sums)?;
        for (name, want) in &assets {
            if &sha256_file(&src_dir.join(name))? != want {
                return Err(StageError::HashMismatch { asset: name.clone() });
            }
        }

        let id = short_id(&sums);
        let dst = self.pending_root.join(&id);
        if dst.exists() {
            std::fs::remove_dir_all(&dst).map_err(StageError::Io)?;
        }
        std::fs::create_dir_all(&dst).map_err(StageError::Io)?;
        std::fs::write(dst.join(SUMS), &sums).map_err(StageError::Io)?;
        std::fs::write(dst.join(KIND), kind).map_err(StageError::Io)?;
        for (name, _) in &assets {
            std::fs::copy(src_dir.join(name), dst.join(name)).map_err(StageError::Io)?;
        }
        Ok(Candidate { id, kind: kind.to_string(), assets })
    }

    /// Load one pending candidate.
    pub fn get(&self, id: &str) -> Result<Candidate, StageError> {
        let dir = self.pending_root.join(id);
        if !dir.is_dir() {
            return Err(StageError::NotFound(id.to_string()));
        }
        let sums = std::fs::read_to_string(dir.join(SUMS))
            .map_err(|e| StageError::BadManifest(format!("read {SUMS}: {e}")))?;
        let assets = parse_sums(&sums)?;
        let kind = std::fs::read_to_string(dir.join(KIND))
            .unwrap_or_default().trim().to_string();
        Ok(Candidate { id: id.to_string(), kind, assets })
    }

    /// Every pending candidate awaiting authorization.
    pub fn list(&self) -> Result<Vec<Candidate>, StageError> {
        let mut out = Vec::new();
        let rd = match std::fs::read_dir(&self.pending_root) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(StageError::Io(e)),
        };
        for ent in rd.flatten() {
            if ent.path().is_dir()
                && let Some(id) = ent.file_name().to_str()
                && let Ok(c) = self.get(id)
            {
                out.push(c);
            }
        }
        Ok(out)
    }

    /// Verify `signature` over the pending candidate's `SHA256SUMS` under
    /// `rotten-apple-stage`, and PROMOTE on success. Returns the [`Verdict`]:
    ///   - [`Verdict::Verified`] → assets copied to the live root; the
    ///     signature is archived beside the candidate for audit.
    ///   - [`Verdict::NoSignersPinned`] → nothing pinned yet; promotes NOTHING.
    ///
    /// A rejected signature is [`StageError::Rejected`] (fail-closed) — the live
    /// root is never touched.
    pub fn authorize(
        &self,
        id: &str,
        signature: &Path,
        allowed_signers: &Path,
    ) -> Result<Verdict, StageError> {
        let cand = self.get(id)?;
        let sums_path = self.pending_root.join(id).join(SUMS);
        let verdict = verify_file_pure(&sums_path, signature, allowed_signers, NS_STAGE)?;
        if let Verdict::Verified { .. } = verdict {
            self.promote(&cand)?;
            // Archive the signature next to the candidate (audit trail). Best
            // effort — a failed archive must not undo a good promote.
            let _ = std::fs::copy(signature, self.pending_root.join(id).join(SIG));
        }
        Ok(verdict)
    }

    /// Copy each asset from `pending/<id>` to the live root, re-verifying its
    /// hash immediately before writing (defends against a pending-area tamper
    /// between stage and promote) and via temp+rename (a crash never leaves a
    /// half-written live asset).
    fn promote(&self, cand: &Candidate) -> Result<(), StageError> {
        std::fs::create_dir_all(&self.live_root).map_err(StageError::Io)?;
        let src = self.pending_root.join(&cand.id);
        for (name, want) in &cand.assets {
            if &sha256_file(&src.join(name))? != want {
                return Err(StageError::HashMismatch { asset: name.clone() });
            }
            let tmp = self.live_root.join(format!(".{name}.staging"));
            std::fs::copy(src.join(name), &tmp).map_err(StageError::Io)?;
            std::fs::rename(&tmp, self.live_root.join(name)).map_err(StageError::Io)?;
        }
        Ok(())
    }

    /// Drop a pending candidate (operator rejected it, or it expired).
    pub fn reject(&self, id: &str) -> Result<(), StageError> {
        let dir = self.pending_root.join(id);
        if !dir.is_dir() {
            return Err(StageError::NotFound(id.to_string()));
        }
        std::fs::remove_dir_all(dir).map_err(StageError::Io)
    }
}

/// Short deterministic id: first 6 bytes of `sha256(SHA256SUMS)`, hex.
fn short_id(sums: &str) -> String {
    let mut h = Sha256::new();
    h.update(sums.as_bytes());
    hex::encode(&h.finalize()[..6])
}

/// Stream a file through SHA-256 (boot images are ~100 MB — never buffer whole).
fn sha256_file(p: &Path) -> Result<String, StageError> {
    let mut f = std::fs::File::open(p).map_err(StageError::Io)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(StageError::Io)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// Parse coreutils `SHA256SUMS` lines: `<64-hex><spaces>[*]<name>`.
fn parse_sums(s: &str) -> Result<Vec<(String, String)>, StageError> {
    let mut out = Vec::new();
    for line in s.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut it = line.split_whitespace();
        let hash = it.next().ok_or_else(|| StageError::BadManifest("empty line".into()))?;
        let name = it
            .next()
            .ok_or_else(|| StageError::BadManifest(format!("no filename: {line}")))?;
        let name = name.strip_prefix('*').unwrap_or(name); // binary-mode marker
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(StageError::BadManifest(format!("bad hash: {hash}")));
        }
        out.push((name.to_string(), hash.to_ascii_lowercase()));
    }
    if out.is_empty() {
        return Err(StageError::BadManifest("no entries".into()));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Tests. Hash/state-machine tests need no external tools. The signature tests
// shell to ssh-keygen with a SOFTWARE ed25519 key (via crates/signing's Phase 1
// verifier) and self-skip if ssh-keygen is absent.

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn have_ssh_keygen() -> bool {
        !matches!(
            Command::new("ssh-keygen").arg("-Y").output(),
            Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
        )
    }

    /// Write a candidate source dir with the given (name, contents) assets and
    /// a correct SHA256SUMS.
    fn make_src(dir: &Path, assets: &[(&str, &[u8])]) {
        std::fs::create_dir_all(dir).unwrap();
        let mut sums = String::new();
        for (name, body) in assets {
            std::fs::write(dir.join(name), body).unwrap();
            let mut h = Sha256::new();
            h.update(body);
            sums.push_str(&format!("{}  {}\n", hex::encode(h.finalize()), name));
        }
        std::fs::write(dir.join(SUMS), sums).unwrap();
    }

    fn gen_key(dir: &Path) -> (PathBuf, String) {
        let key = dir.join("k");
        let st = Command::new("ssh-keygen")
            .args(["-t", "ed25519", "-N", "", "-C", "t", "-f"])
            .arg(&key)
            .output()
            .unwrap();
        assert!(st.status.success());
        let publine = std::fs::read_to_string(dir.join("k.pub")).unwrap();
        (key, publine.trim().to_string())
    }

    fn signers(dir: &Path, publine: &str, namespaces: &str) -> PathBuf {
        let p = dir.join("allowed_signers");
        std::fs::write(&p, format!("rotten-apple namespaces=\"{namespaces}\" {publine}\n")).unwrap();
        p
    }

    /// Sign `path`'s bytes under `namespace`, returning the .sig path.
    fn sign(key: &Path, path: &Path, namespace: &str) -> PathBuf {
        let st = Command::new("ssh-keygen")
            .args(["-Y", "sign", "-n", namespace, "-f"])
            .arg(key)
            .arg(path)
            .output()
            .unwrap();
        assert!(st.status.success(), "sign failed: {st:?}");
        PathBuf::from(format!("{}.sig", path.display()))
    }

    #[test]
    fn stage_accepts_matching_and_lists() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        make_src(&src, &[("thin-dom0.cpio.gz", b"fake cpio bytes"), ("vmlinuz", b"fake kernel")]);
        let st = Staging::new(tmp.path().join("pending"), tmp.path().join("live"));
        let c = st.stage(&src, "dom0-core").unwrap();
        assert_eq!(c.assets.len(), 2);
        assert_eq!(c.kind, "dom0-core");
        assert_eq!(st.list().unwrap().len(), 1);
        assert_eq!(st.get(&c.id).unwrap(), c);
    }

    #[test]
    fn stage_rejects_hash_mismatch() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        make_src(&src, &[("a", b"real")]);
        // Corrupt the asset AFTER writing SHA256SUMS so bytes ≠ manifest.
        std::fs::write(src.join("a"), b"tampered").unwrap();
        let st = Staging::new(tmp.path().join("pending"), tmp.path().join("live"));
        assert!(matches!(st.stage(&src, "dom0-core"), Err(StageError::HashMismatch { .. })));
    }

    #[test]
    fn authorize_inert_promotes_nothing() {
        // No key pinned: NoSignersPinned, and the live root stays empty.
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        make_src(&src, &[("thin-dom0.cpio.gz", b"payload")]);
        let live = tmp.path().join("live");
        let st = Staging::new(tmp.path().join("pending"), &live);
        let c = st.stage(&src, "dom0-core").unwrap();
        let empty = tmp.path().join("allowed_signers");
        std::fs::write(&empty, "# nothing pinned\n").unwrap();
        let v = st.authorize(&c.id, &tmp.path().join("nope.sig"), &empty).unwrap();
        assert_eq!(v, Verdict::NoSignersPinned);
        assert!(!live.join("thin-dom0.cpio.gz").exists(), "inert must promote nothing");
    }

    #[test]
    fn authorize_valid_signature_promotes() {
        if !have_ssh_keygen() { return; }
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        make_src(&src, &[("thin-dom0.cpio.gz", b"the new dom0"), ("vmlinuz", b"the kernel")]);
        let live = tmp.path().join("live");
        let st = Staging::new(tmp.path().join("pending"), &live);
        let c = st.stage(&src, "dom0-core").unwrap();

        let (key, publine) = gen_key(tmp.path());
        let signers = signers(tmp.path(), &publine, NS_STAGE);
        // Operator signs the STAGED SHA256SUMS under the stage namespace.
        let staged_sums = tmp.path().join("pending").join(&c.id).join(SUMS);
        let sig = sign(&key, &staged_sums, NS_STAGE);

        let v = st.authorize(&c.id, &sig, &signers).unwrap();
        assert!(matches!(v, Verdict::Verified { .. }));
        // Promoted with correct content.
        assert_eq!(std::fs::read(live.join("thin-dom0.cpio.gz")).unwrap(), b"the new dom0");
        assert_eq!(std::fs::read(live.join("vmlinuz")).unwrap(), b"the kernel");
    }

    #[test]
    fn authorize_wrong_namespace_does_not_promote() {
        // A -release signature must NOT authorize a stage. Fail-closed, live empty.
        if !have_ssh_keygen() { return; }
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        make_src(&src, &[("thin-dom0.cpio.gz", b"payload")]);
        let live = tmp.path().join("live");
        let st = Staging::new(tmp.path().join("pending"), &live);
        let c = st.stage(&src, "dom0-core").unwrap();

        let (key, publine) = gen_key(tmp.path());
        // Pin for both namespaces so the failure is the signature's binding.
        let signers = signers(tmp.path(), &publine, "rotten-apple-release,rotten-apple-stage");
        let staged_sums = tmp.path().join("pending").join(&c.id).join(SUMS);
        let sig = sign(&key, &staged_sums, "rotten-apple-release"); // WRONG namespace

        let r = st.authorize(&c.id, &sig, &signers);
        assert!(matches!(r, Err(StageError::Rejected(_))), "got {r:?}");
        assert!(!live.join("thin-dom0.cpio.gz").exists(), "rejected sig must promote nothing");
    }

    #[test]
    fn reject_removes_pending() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        make_src(&src, &[("a", b"x")]);
        let st = Staging::new(tmp.path().join("pending"), tmp.path().join("live"));
        let c = st.stage(&src, "dom0-core").unwrap();
        st.reject(&c.id).unwrap();
        assert!(st.list().unwrap().is_empty());
        assert!(matches!(st.get(&c.id), Err(StageError::NotFound(_))));
    }
}
