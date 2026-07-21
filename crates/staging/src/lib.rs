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
//! - **Transport-thin** — the outbox is just a directory tree by the time it
//!   reaches [`Staging::scan_outbox`]; attaching the vdisk to the guest and
//!   mounting it read-only in dom0 live above this crate. The panel UX too.
//! - **Mechanism-agnostic about the signature** — it calls
//!   `rotten-apple-signing`'s pure-Rust Phase 2 verifier ([`verify_file_pure`]),
//!   which runs in dom0 (dropbear-only, no ssh-keygen) and everywhere else.
//! - **Inert until enrolled** — with no key pinned, [`Staging::authorize`]
//!   returns [`Verdict::NoSignersPinned`] and promotes NOTHING. The
//!   stage-from-inside path is simply unavailable until a key is enrolled; boot
//!   assets are updated with the bare-metal `lift` until then.
//!
//! ## The outbox protocol (guest side)
//! The guest mounts its outbox vdisk and writes each candidate as
//! `candidates/<label>/` containing the assets, `SHA256SUMS`, `KIND`, and —
//! written LAST, after an fsync — an empty `COMMIT` marker. dom0 mounts the
//! same filesystem read-only and [`Staging::scan_outbox`] considers ONLY
//! committed candidates; anything half-written either lacks `COMMIT` or fails
//! its own `SHA256SUMS` at [`Staging::stage`] and is refused. dom0 never
//! writes to the outbox — the guest cleans up its own submissions. Staging is
//! idempotent (the id is content-derived), so rescanning is always safe.
//!
//! ## Two promote paths, one implementation
//! - [`Staging::authorize`] — the guest-submitted path: operator signature
//!   under `rotten-apple-stage`, fail-closed.
//! - [`Staging::promote_local`] — the bare-metal `lift`'s path: the operator
//!   running lift on their own machine IS the trusted local context (#11's
//!   unix-socket trust, same doctrine), so no signature is demanded. Nothing
//!   guest-reachable calls this: it exists so both paths share the same
//!   hash-reverify + temp+rename promote.

use std::io::Read;
use std::path::{Path, PathBuf};

use rotten_apple_signing::{verify_file_pure, VerifyError, NS_STAGE};
// Re-exported: callers (the cockpit panel) match on the authorize() verdict
// without needing the signing crate as a direct dependency.
pub use rotten_apple_signing::Verdict;
use sha2::{Digest, Sha256};

pub const SUMS: &str = "SHA256SUMS";
pub const SIG: &str = "SHA256SUMS.sig";
pub const KIND: &str = "KIND";
/// Subdirectory of the outbox filesystem holding candidate dirs.
pub const OUTBOX_CANDIDATES: &str = "candidates";

/// The only asset names a `dom0-core` candidate may carry — the files the
/// ESP boot path actually loads (thin_dom0_efi: xen.efi reads xen.cfg,
/// which names vmlinuz + initrd.cpio.gz). Promote copies assets BY NAME
/// into the live root, so any other name would verify, promote, and then
/// sit beside the real boot set as a file NOTHING boots — a signed update
/// the next reboot silently ignores. Caught 2026-07-20: four candidates
/// were staged as "dom0-pruned.cpio.gz" before anything ever promoted.
pub const DOM0_CORE_ASSET_NAMES: &[&str] =
    &["xen.efi", "vmlinuz", "initrd.cpio.gz", "xen.cfg"];
/// Empty marker the guest writes LAST; dom0 ignores candidate dirs without it.
pub const COMMIT: &str = "COMMIT";
/// Marker written LAST in a pending candidate once all assets are copied —
/// proves the copy is complete, so a re-scan of unchanged content skips the
/// wholesale recopy (thread e324e953) while an interrupted stage is redone.
pub const STAGED: &str = ".staged";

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

/// One outbox scan's outcome: `(candidate dir label, stage result)` per
/// committed candidate found.
pub type OutboxScan = Vec<(String, Result<Candidate, StageError>)>;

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
    ///
    /// IDEMPOTENT WITHOUT FLASH CHURN (thread e324e953, 2026-07-21): a candidate
    /// the guest keeps in its outbox is re-scanned every cockpit pass (~20s). If
    /// we already hold this exact content (same id = same `SHA256SUMS`) AND our
    /// copy is complete (the `.staged` marker), we do NOT wipe-and-recopy the
    /// assets (~143 MB) onto the ESP every pass — that was writing+erasing a
    /// candidate-sized blob on flash every 20s, plus wiping the `.promoted`
    /// marker so a spent candidate looked live-able again. We only bring a fresh
    /// SIGNATURE across if one arrived (the seal-after-scan flow), and leave the
    /// existing dir — markers and all — untouched.
    pub fn stage(&self, src_dir: &Path, kind: &str) -> Result<Candidate, StageError> {
        let sums = std::fs::read_to_string(src_dir.join(SUMS))
            .map_err(|e| StageError::BadManifest(format!("read {SUMS}: {e}")))?;
        let assets = parse_sums(&sums)?;

        let id = short_id(&sums);
        let dst = self.pending_root.join(&id);

        // Fast path: identical content already fully staged. The `.staged`
        // marker is written LAST on a good stage, so an INTERRUPTED prior
        // stage (partial assets, no marker) falls through to a clean redo
        // rather than being skipped forever.
        let complete = dst.join(STAGED).is_file()
            && std::fs::read_to_string(dst.join(SUMS)).ok().as_deref() == Some(sums.as_str());
        if complete {
            refresh_sig(src_dir, &dst)?;
            let kind = std::fs::read_to_string(dst.join(KIND))
                .unwrap_or_default().trim().to_string();
            let cand = Candidate { id, kind, assets };
            // Re-verify the invariant even on the cache-hit path: cheap
            // (a list() + a few get()s, no asset bytes touched), and it
            // closes any gap where a same-kind sibling appeared through a
            // path other than this candidate's own original stage().
            self.reap_superseded(&cand);
            return Ok(cand);
        }

        // Fresh (or redo): verify every asset's bytes, then copy wholesale.
        for (name, want) in &assets {
            if &sha256_file(&src_dir.join(name))? != want {
                return Err(StageError::HashMismatch { asset: name.clone() });
            }
        }
        if dst.exists() {
            std::fs::remove_dir_all(&dst).map_err(StageError::Io)?;
        }
        std::fs::create_dir_all(&dst).map_err(StageError::Io)?;
        std::fs::write(dst.join(SUMS), &sums).map_err(StageError::Io)?;
        std::fs::write(dst.join(KIND), kind).map_err(StageError::Io)?;
        for (name, _) in &assets {
            std::fs::copy(src_dir.join(name), dst.join(name)).map_err(StageError::Io)?;
        }
        // Sidecar: a signature submitted WITH the candidate rides along. The
        // guest is a courier, never a signer — carrying the signature is safe
        // because verification (authorize) is what gates, and a signature is
        // public data. Its presence saves the operator a manual file drop.
        refresh_sig(src_dir, &dst)?;
        // Completion marker LAST: its presence is the proof that every asset
        // was fully copied, which is what the fast path above trusts.
        std::fs::write(dst.join(STAGED), b"").map_err(StageError::Io)?;
        let cand = Candidate { id, kind: kind.to_string(), assets };
        self.reap_superseded(&cand);
        Ok(cand)
    }

    /// Enforce the single-candidate-per-KIND invariant (operator ruling
    /// 04b2b477): the ESP is tiny and only one image of a given kind ever
    /// boots, so a superseded pending candidate is dead weight — worse,
    /// dead weight that can fill the ESP out from under a live authorize.
    /// The operator's actual incident: a superseded 144M candidate sat
    /// behind the current one, and `authorize()` failed ENOSPC trying to
    /// promote past it. Called after every successful [`Staging::stage`]:
    /// drop every OTHER pending candidate whose kind matches `keep`'s.
    /// Per-KIND, not global — a `daemon:*` candidate coexists with
    /// `dom0-core`; they are different boot decisions, each capped at one.
    ///
    /// Best-effort: a reap that fails to remove a directory is logged
    /// (stderr — this crate is deliberately narrow/log-agnostic, and
    /// stderr is dom0's own forensic surface, same as `fbview`'s
    /// diagnostics) and does not fail the stage that triggered it; the
    /// worst case is the ESP stays tighter than it should, not a promote
    /// that silently didn't happen.
    fn reap_superseded(&self, keep: &Candidate) {
        let Ok(pending) = self.list() else { return };
        for other in pending {
            if other.kind != keep.kind || other.id == keep.id {
                continue;
            }
            let dir = self.pending_root.join(&other.id);
            match std::fs::remove_dir_all(&dir) {
                Ok(()) => eprintln!(
                    "staging: reaped superseded pending candidate {} (kind={}, \
                     superseded by {})",
                    other.id, other.kind, keep.id
                ),
                Err(e) => eprintln!(
                    "staging: superseded candidate {} (kind={}) could not be reaped: {e}",
                    other.id, other.kind
                ),
            }
        }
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
            // effort — a failed archive must not undo a good promote. Skipped
            // when the signature already IS the archive path (the courier'd
            // sidecar): fs::copy onto itself truncates the file mid-read.
            let archive = self.pending_root.join(id).join(SIG);
            if signature != archive {
                let _ = std::fs::copy(signature, &archive);
            }
        }
        Ok(verdict)
    }

    /// Move each asset from `pending/<id>` to the live root, re-verifying its
    /// hash immediately before the move (defends against a pending-area
    /// tamper between stage and promote).
    ///
    /// RENAME, NOT COPY (operator ruling 04b2b477's ESP-headroom half): in
    /// production `pending_root` and `live_root` are the SAME filesystem
    /// (both the ESP vfat), so a `rename()` between them is one atomic
    /// metadata op — crash-safe, like the old temp+copy+rename, but needing
    /// ZERO transient extra space. The old path briefly needed a full
    /// second copy of the asset (144M for dom0-core) — headroom the ESP
    /// doesn't have, which is exactly the ENOSPC class of incident this
    /// ruling exists to close. Fall back to copy-to-temp+rename on ANY
    /// rename failure (not just EXDEV — the temp+copy path is always
    /// correct, just sometimes unnecessary, so there's no reason to
    /// pattern-match the OS error to decide when it's safe to use it): a
    /// dev box's tempdir-based tests usually put pending/live on the same
    /// fs (rename succeeds directly), but production is not guaranteed to
    /// keep them there forever, and a cross-device pending/live pairing in
    /// a dev or test harness must still promote correctly.
    fn promote(&self, cand: &Candidate) -> Result<(), StageError> {
        std::fs::create_dir_all(&self.live_root).map_err(StageError::Io)?;
        let src = self.pending_root.join(&cand.id);
        for (name, want) in &cand.assets {
            if &sha256_file(&src.join(name))? != want {
                return Err(StageError::HashMismatch { asset: name.clone() });
            }
            let from = src.join(name);
            let to = self.live_root.join(name);
            if std::fs::rename(&from, &to).is_err() {
                copy_then_rename(&from, &to, &self.live_root, name)?;
            }
        }
        Ok(())
    }

    /// The bare-metal `lift`'s promote: hash-reverified temp+rename copy to
    /// the live root with NO signature demand. The operator running lift on
    /// their own machine is the trusted local context (docs/TRUST.md §6) —
    /// this is the same trust that lets the cockpit's unix socket call
    /// privileged verbs unsigned. Nothing guest-reachable calls this; the
    /// guest-submitted path is [`Staging::authorize`], always.
    pub fn promote_local(&self, id: &str) -> Result<Candidate, StageError> {
        let cand = self.get(id)?;
        self.promote(&cand)?;
        Ok(cand)
    }

    /// Drop a promoted candidate's ASSET files, keeping the bookkeeping
    /// (SHA256SUMS, KIND, the archived signature). The pending copy's job
    /// ends at the live rename; its audit trail is the signed manifest,
    /// not the bytes — and on a ~390 MB ESP a dead 143 MB twin of the
    /// live initrd is a fill risk, which is exactly the failure class
    /// that moved pending off the 104 MiB state volume (2026-07-20).
    pub fn trim_promoted_assets(&self, id: &str) -> Result<(), StageError> {
        let cand = self.get(id)?;
        let dir = self.pending_root.join(id);
        for (name, _) in &cand.assets {
            let p = dir.join(name);
            if p.is_file() {
                std::fs::remove_file(&p).map_err(StageError::Io)?;
            }
        }
        Ok(())
    }

    /// Are this pending candidate's assets ALREADY the live ones, byte for
    /// byte? True only when every asset named in its `SHA256SUMS` hashes
    /// identically at the live root. The cockpit's auto-promote uses this
    /// to stay quiet across a reboot: the guest's outbox still holds the
    /// promoted candidate until its next `submit --clean`, and while
    /// re-promoting identical bytes is harmless, re-announcing "reboot
    /// when ready" on the boot that already runs them is a lie.
    pub fn assets_match_live(&self, id: &str) -> Result<bool, StageError> {
        let cand = self.get(id)?;
        for (name, want) in &cand.assets {
            let live = self.live_root.join(name);
            if !live.is_file() || &sha256_file(&live)? != want {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Scan a read-only mount of the guest's outbox and [`Staging::stage`]
    /// every COMMITTED candidate found under `candidates/`. Returns one
    /// `(label, result)` per committed candidate dir — a bad candidate is
    /// reported, not fatal to the scan, and never blocks its siblings.
    /// Uncommitted dirs (no `COMMIT` marker: still being written, or torn)
    /// are skipped silently; a rescan picks them up once committed.
    pub fn scan_outbox(&self, outbox_root: &Path) -> Result<OutboxScan, StageError> {
        let candidates = outbox_root.join(OUTBOX_CANDIDATES);
        let rd = match std::fs::read_dir(&candidates) {
            Ok(rd) => rd,
            // No candidates dir = an empty (or freshly formatted) outbox.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(StageError::Io(e)),
        };
        let mut out = Vec::new();
        for ent in rd.flatten() {
            let dir = ent.path();
            if !dir.is_dir() || !dir.join(COMMIT).is_file() {
                continue;
            }
            let label = ent.file_name().to_string_lossy().into_owned();
            // KIND is part of the candidate; a committed candidate without one
            // is malformed (the guest's submit tool always writes it).
            let kind = match std::fs::read_to_string(dir.join(KIND)) {
                Ok(k) if !k.trim().is_empty() => k.trim().to_string(),
                Ok(_) | Err(_) => {
                    out.push((label, Err(StageError::BadManifest("missing KIND".into()))));
                    continue;
                }
            };
            let staged = self.stage(&dir, &kind);
            out.push((label, staged));
        }
        Ok(out)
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

/// `promote`'s fallback for when a plain `rename()` can't place the asset
/// directly (cross-device pending/live, or any other rename failure) —
/// copy the bytes into a same-dir temp file, then rename THAT into place,
/// so a crash mid-copy leaves only a `.{name}.staging` orphan behind, never
/// a half-written `name` (the one thing anything actually boots from).
/// A free function (not a `Staging` method) because it needs no state
/// beyond its arguments — which also makes it directly unit-testable
/// without a `Staging` instance or a manufactured cross-device mount.
fn copy_then_rename(from: &Path, to: &Path, live_dir: &Path, name: &str) -> Result<(), StageError> {
    let tmp = live_dir.join(format!(".{name}.staging"));
    std::fs::copy(from, &tmp).map_err(StageError::Io)?;
    std::fs::rename(&tmp, to).map_err(StageError::Io)
}

/// Generate `SHA256SUMS` for every regular file in `dir` (excluding the
/// staging bookkeeping names), write it into the dir, and return the
/// content. Shared by everything that ASSEMBLES a candidate — the lift's
/// ESP staging and the guest's `submit` tool — so the manifest format has
/// exactly one producer. Names are the flat basenames `parse_sums` will
/// re-validate on ingest.
/// Bring a candidate's signature sidecar across only when it is new or
/// changed — the seal-after-scan flow (the signature lands in the outbox
/// AFTER the first stage) must reach pending without triggering a full
/// asset recopy. Absent source signature = nothing to do.
fn refresh_sig(src_dir: &Path, dst: &Path) -> Result<(), StageError> {
    let sig_src = src_dir.join(SIG);
    if !sig_src.is_file() {
        return Ok(());
    }
    let dst_sig = dst.join(SIG);
    let unchanged = dst_sig.is_file()
        && std::fs::read(&sig_src).ok() == std::fs::read(&dst_sig).ok();
    if !unchanged {
        std::fs::copy(&sig_src, &dst_sig).map_err(StageError::Io)?;
    }
    Ok(())
}

pub fn write_sums(dir: &Path) -> Result<String, StageError> {
    let mut names = Vec::new();
    for ent in std::fs::read_dir(dir).map_err(StageError::Io)?.flatten() {
        if !ent.path().is_file() {
            continue;
        }
        let name = ent.file_name().to_string_lossy().into_owned();
        if [SUMS, SIG, KIND, COMMIT].contains(&name.as_str()) || name.starts_with('.') {
            continue;
        }
        names.push(name);
    }
    if names.is_empty() {
        return Err(StageError::BadManifest("no assets to sum".into()));
    }
    names.sort();
    let mut sums = String::new();
    for name in &names {
        sums.push_str(&format!("{}  {name}\n", sha256_file(&dir.join(name))?));
    }
    std::fs::write(dir.join(SUMS), &sums).map_err(StageError::Io)?;
    Ok(sums)
}

/// The candidate id a given `SHA256SUMS` content maps to — what the
/// cockpit's pending list will show. Exposed so the guest's `submit` tool
/// can print the id the operator should expect (and sign for).
pub fn candidate_id(sums: &str) -> String {
    short_id(sums)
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
        // The manifest is guest-authored once the outbox exists, and asset
        // names are joined onto dom0 paths (pending AND the live ESP root).
        // Constrain to a flat namespace: no separators (no escape from the
        // roots), no leading dot (reserved for promote's temp files), and
        // none of the staging bookkeeping names.
        if name.is_empty()
            || name.contains('/')
            || name.contains('\\')
            || name.starts_with('.')
            || [SUMS, SIG, KIND, COMMIT].contains(&name)
        {
            return Err(StageError::BadManifest(format!("asset name not allowed: {name}")));
        }
        out.push((name.to_string(), hash.to_ascii_lowercase()));
    }
    if out.is_empty() {
        return Err(StageError::BadManifest("no entries".into()));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Tests. Hash/state-machine tests need no external tools; signature tests use
// crates/signing's testkit (software-emulated sk credentials — the trust root
// is hardware-mandatory, and the testkit produces the sk wire format the
// verifier honors). No ssh-keygen dependency: these run everywhere.

#[cfg(test)]
mod tests {
    use super::*;
    use rotten_apple_signing::testkit::SkTestKey;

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

    fn signers(dir: &Path, key: &SkTestKey, namespaces: &str) -> PathBuf {
        let p = dir.join("allowed_signers");
        std::fs::write(
            &p,
            format!("rotten-apple namespaces=\"{namespaces}\" {}\n", key.publine()),
        )
        .unwrap();
        p
    }

    /// Sign `path`'s bytes under `namespace`, returning the .sig path.
    fn sign(key: &SkTestKey, path: &Path, namespace: &str) -> PathBuf {
        key.sign_file(namespace, path).expect("testkit sign")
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
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        make_src(&src, &[("thin-dom0.cpio.gz", b"the new dom0"), ("vmlinuz", b"the kernel")]);
        let live = tmp.path().join("live");
        let st = Staging::new(tmp.path().join("pending"), &live);
        let c = st.stage(&src, "dom0-core").unwrap();

        let key = SkTestKey::new(1, "ssh:staging-test");
        let signers = signers(tmp.path(), &key, NS_STAGE);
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
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        make_src(&src, &[("thin-dom0.cpio.gz", b"payload")]);
        let live = tmp.path().join("live");
        let st = Staging::new(tmp.path().join("pending"), &live);
        let c = st.stage(&src, "dom0-core").unwrap();

        let key = SkTestKey::new(1, "ssh:staging-test");
        // Pin for both namespaces so the failure is the signature's binding.
        let signers = signers(tmp.path(), &key, "rotten-apple-release,rotten-apple-stage");
        let staged_sums = tmp.path().join("pending").join(&c.id).join(SUMS);
        let sig = sign(&key, &staged_sums, "rotten-apple-release"); // WRONG namespace

        let r = st.authorize(&c.id, &sig, &signers);
        assert!(matches!(r, Err(StageError::Rejected(_))), "got {r:?}");
        assert!(!live.join("thin-dom0.cpio.gz").exists(), "rejected sig must promote nothing");
    }

    /// Write a guest-style outbox candidate: assets + SHA256SUMS + KIND, and
    /// COMMIT last when `committed`.
    fn make_outbox_candidate(
        outbox: &Path,
        label: &str,
        kind: &str,
        assets: &[(&str, &[u8])],
        committed: bool,
    ) {
        let dir = outbox.join(OUTBOX_CANDIDATES).join(label);
        make_src(&dir, assets);
        std::fs::write(dir.join(KIND), kind).unwrap();
        if committed {
            std::fs::write(dir.join(COMMIT), b"").unwrap();
        }
    }

    #[test]
    fn scan_outbox_stages_committed_skips_uncommitted() {
        let tmp = tempfile::tempdir().unwrap();
        let outbox = tmp.path().join("outbox");
        make_outbox_candidate(&outbox, "good", "dom0-core", &[("vmlinuz", b"k")], true);
        make_outbox_candidate(&outbox, "torn", "dom0-core", &[("vmlinuz", b"half-writ")], false);
        let st = Staging::new(tmp.path().join("pending"), tmp.path().join("live"));
        let results = st.scan_outbox(&outbox).unwrap();
        // Only the committed candidate is even reported.
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].0, "good");
        let cand = results[0].1.as_ref().unwrap();
        assert_eq!(cand.kind, "dom0-core");
        assert_eq!(st.list().unwrap().len(), 1);
        // Rescan is idempotent: same content, same slot.
        let again = st.scan_outbox(&outbox).unwrap();
        assert_eq!(again[0].1.as_ref().unwrap().id, cand.id);
        assert_eq!(st.list().unwrap().len(), 1);
    }

    #[test]
    fn scan_outbox_reports_bad_candidate_without_blocking_siblings() {
        let tmp = tempfile::tempdir().unwrap();
        let outbox = tmp.path().join("outbox");
        make_outbox_candidate(&outbox, "good", "dom0-core", &[("vmlinuz", b"k")], true);
        // Committed but self-inconsistent: bytes tampered after the manifest.
        make_outbox_candidate(&outbox, "bad", "dom0-core", &[("vmlinuz", b"orig")], true);
        std::fs::write(
            outbox.join(OUTBOX_CANDIDATES).join("bad").join("vmlinuz"),
            b"tampered",
        )
        .unwrap();
        // Committed but no KIND.
        make_outbox_candidate(&outbox, "unkinded", "x", &[("a", b"x")], true);
        std::fs::remove_file(outbox.join(OUTBOX_CANDIDATES).join("unkinded").join(KIND)).unwrap();

        let st = Staging::new(tmp.path().join("pending"), tmp.path().join("live"));
        let mut results = st.scan_outbox(&outbox).unwrap();
        results.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(results.len(), 3);
        assert_eq!(results[0].0, "bad");
        assert!(matches!(&results[0].1, Err(StageError::HashMismatch { .. })));
        assert!(results[1].1.is_ok(), "good must stage despite bad siblings");
        assert!(matches!(&results[2].1, Err(StageError::BadManifest(_))));
        assert_eq!(st.list().unwrap().len(), 1, "only the good candidate lands in pending");
    }

    #[test]
    fn scan_outbox_empty_or_missing_is_clean() {
        let tmp = tempfile::tempdir().unwrap();
        let st = Staging::new(tmp.path().join("pending"), tmp.path().join("live"));
        assert!(st.scan_outbox(&tmp.path().join("nonexistent")).unwrap().is_empty());
        let empty = tmp.path().join("outbox");
        std::fs::create_dir_all(empty.join(OUTBOX_CANDIDATES)).unwrap();
        assert!(st.scan_outbox(&empty).unwrap().is_empty());
    }

    #[test]
    fn courier_signature_rides_with_the_candidate_and_authorizes() {
        // The guest submits SHA256SUMS.sig WITH the candidate; stage()
        // carries it into pending, and authorize() can consume it from
        // there — including the same-path archive case, which must not
        // corrupt the signature file.
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        make_src(&src, &[("thin-dom0.cpio.gz", b"guest-built dom0")]);
        let key = SkTestKey::new(1, "ssh:staging-test");
        let signers = signers(tmp.path(), &key, NS_STAGE);
        // Sign the candidate's own SHA256SUMS and leave the .sig beside it,
        // exactly as the guest's submit step would.
        let sig = sign(&key, &src.join(SUMS), NS_STAGE);
        assert_eq!(sig, src.join("SHA256SUMS.sig"));

        let live = tmp.path().join("live");
        let st = Staging::new(tmp.path().join("pending"), &live);
        let c = st.stage(&src, "dom0-core").unwrap();
        let carried = tmp.path().join("pending").join(&c.id).join(SIG);
        assert!(carried.is_file(), "sidecar signature must ride into pending");

        let sig_bytes = std::fs::read(&carried).unwrap();
        let v = st.authorize(&c.id, &carried, &signers).unwrap();
        assert!(matches!(v, Verdict::Verified { .. }));
        assert_eq!(std::fs::read(live.join("thin-dom0.cpio.gz")).unwrap(), b"guest-built dom0");
        // Same-path archive must leave the signature intact (audit trail).
        assert_eq!(std::fs::read(&carried).unwrap(), sig_bytes,
                   "archive-onto-itself must not corrupt the signature");
    }

    #[test]
    fn promote_local_promotes_without_signature() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        make_src(&src, &[("thin-dom0.cpio.gz", b"lift-built dom0")]);
        let live = tmp.path().join("live");
        let st = Staging::new(tmp.path().join("pending"), &live);
        let c = st.stage(&src, "dom0-core").unwrap();
        st.promote_local(&c.id).unwrap();
        assert_eq!(std::fs::read(live.join("thin-dom0.cpio.gz")).unwrap(), b"lift-built dom0");
        // Unknown id still fails loudly.
        assert!(matches!(st.promote_local("ffffff000000"), Err(StageError::NotFound(_))));
    }

    #[test]
    fn guest_authored_asset_names_are_constrained() {
        // The manifest is guest-authored via the outbox: separator/dot/reserved
        // names must be refused before any path is joined.
        let tmp = tempfile::tempdir().unwrap();
        let st = Staging::new(tmp.path().join("pending"), tmp.path().join("live"));
        let h = "0".repeat(64);
        for bad in ["../escape", "a/b", "a\\b", ".hidden", "..", "SHA256SUMS", "KIND", "COMMIT",
                    "SHA256SUMS.sig"] {
            let src = tmp.path().join("src");
            let _ = std::fs::remove_dir_all(&src);
            std::fs::create_dir_all(&src).unwrap();
            std::fs::write(src.join(SUMS), format!("{h}  {bad}\n")).unwrap();
            let r = st.stage(&src, "dom0-core");
            assert!(matches!(r, Err(StageError::BadManifest(_))), "{bad:?} accepted: {r:?}");
        }
    }

    #[test]
    fn write_sums_produces_stageable_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("vmlinuz"), b"kernel").unwrap();
        std::fs::write(src.join("initrd.cpio.gz"), b"rootfs").unwrap();
        std::fs::write(src.join(".hidden"), b"skip me").unwrap();
        let sums = write_sums(&src).unwrap();
        assert_eq!(sums.lines().count(), 2, "bookkeeping/dot names excluded");
        // The manifest it writes must round-trip through stage() unchanged.
        let st = Staging::new(tmp.path().join("pending"), tmp.path().join("live"));
        let c = st.stage(&src, "dom0-core").unwrap();
        assert_eq!(c.assets.len(), 2);
        // Empty dir refuses.
        let empty = tmp.path().join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        assert!(matches!(write_sums(&empty), Err(StageError::BadManifest(_))));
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

    #[test]
    fn restaging_identical_content_skips_the_recopy_and_preserves_markers() {
        // Thread e324e953: the guest keeps a promoted candidate in its
        // outbox, so every ~20s pass re-staged it — wiping .promoted and
        // rewriting 143MB onto ESP flash. A re-stage of identical content
        // must touch NEITHER the assets nor the markers, only refresh a
        // newly-arrived signature.
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        make_src(&src, &[("initrd.cpio.gz", b"rootfs-bytes")]);
        let st = Staging::new(tmp.path().join("pending"), tmp.path().join("live"));
        let c = st.stage(&src, "dom0-core").unwrap();
        let pdir = tmp.path().join("pending").join(&c.id);
        assert!(pdir.join(STAGED).is_file(), "first stage writes the completion marker");

        // Simulate the cockpit having promoted + trimmed it: drop the asset
        // bytes, leave a .promoted marker. A naive re-stage would resurrect
        // the 143MB and wipe .promoted.
        std::fs::remove_file(pdir.join("initrd.cpio.gz")).unwrap();
        std::fs::write(pdir.join(".promoted"), b"").unwrap();

        // Re-stage identical content (what every pass does).
        st.stage(&src, "dom0-core").unwrap();
        assert!(pdir.join(".promoted").is_file(),
                "the promoted marker must survive a re-stage");
        assert!(!pdir.join("initrd.cpio.gz").is_file(),
                "trimmed assets must NOT be resurrected onto flash");

        // But a signature that ARRIVES after the first stage must cross.
        std::fs::write(src.join(SIG), b"sig-bytes").unwrap();
        st.stage(&src, "dom0-core").unwrap();
        assert_eq!(std::fs::read(pdir.join(SIG)).unwrap(), b"sig-bytes",
                   "a newly-arrived signature must reach pending without a recopy");
    }

    #[test]
    fn an_interrupted_stage_is_redone_not_skipped() {
        // The completion marker is what makes the skip safe: a partial
        // stage (no marker) must be fully redone, never trusted.
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        make_src(&src, &[("a", b"aaa"), ("b", b"bbb")]);
        let st = Staging::new(tmp.path().join("pending"), tmp.path().join("live"));
        let id = short_id(&std::fs::read_to_string(src.join(SUMS)).unwrap());
        let pdir = tmp.path().join("pending").join(&id);
        // Forge a partial pending: SUMS present, one asset, NO .staged marker.
        std::fs::create_dir_all(&pdir).unwrap();
        std::fs::copy(src.join(SUMS), pdir.join(SUMS)).unwrap();
        std::fs::write(pdir.join("a"), b"aaa").unwrap();
        // Stage must redo it completely (both assets + marker).
        st.stage(&src, "dom0-core").unwrap();
        assert!(pdir.join("b").is_file(), "the missing asset must be recopied");
        assert!(pdir.join(STAGED).is_file(), "and the completion marker written");
    }

    #[test]
    fn trimming_a_promoted_candidate_keeps_the_audit_and_drops_the_bytes() {
        // Pending lives on the ~390MB-free ESP after the state-volume
        // ENOSPC (2026-07-20): a dead twin of a promoted 143MB initrd is
        // a fill risk. The signed manifest IS the audit; the bytes are not.
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        make_src(&src, &[("initrd.cpio.gz", b"rootfs"), ("vmlinuz", b"kernel")]);
        let st = Staging::new(tmp.path().join("pending"), tmp.path().join("live"));
        let c = st.stage(&src, "dom0-core").unwrap();

        st.trim_promoted_assets(&c.id).unwrap();
        let dir = tmp.path().join("pending").join(&c.id);
        assert!(!dir.join("initrd.cpio.gz").exists(), "asset bytes dropped");
        assert!(!dir.join("vmlinuz").exists(), "asset bytes dropped");
        assert!(dir.join(SUMS).is_file(), "the signed manifest stays");
        assert!(dir.join(KIND).is_file(), "bookkeeping stays");
        // And the trimmed entry still lists (get() reads SUMS, not assets)
        // so the panel can keep showing what went live.
        assert_eq!(st.get(&c.id).unwrap().assets.len(), 2);
        // assets_match_live still answers from the LIVE side only.
        st.promote(&st.get(&c.id).unwrap()).unwrap_err(); // assets gone → promote refuses
    }

    #[test]
    fn assets_match_live_tells_a_promoted_candidate_from_a_new_one() {
        // The auto-promote's silence-after-reboot guard: on the boot that
        // already runs the candidate, it must read as "already live" — not
        // re-announce "reboot when ready". Any byte of difference (or a
        // missing live asset) must read as NOT live.
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        make_src(&src, &[("initrd.cpio.gz", b"rootfs-v2"), ("vmlinuz", b"kernel")]);
        let st = Staging::new(tmp.path().join("pending"), tmp.path().join("live"));
        let c = st.stage(&src, "dom0-core").unwrap();

        // Nothing live yet.
        assert!(!st.assets_match_live(&c.id).unwrap());
        // One asset live, one missing: still not live.
        std::fs::create_dir_all(tmp.path().join("live")).unwrap();
        std::fs::write(tmp.path().join("live/vmlinuz"), b"kernel").unwrap();
        assert!(!st.assets_match_live(&c.id).unwrap());
        // All assets live but one differs: not live.
        std::fs::write(tmp.path().join("live/initrd.cpio.gz"), b"rootfs-v1").unwrap();
        assert!(!st.assets_match_live(&c.id).unwrap());
        // Byte-identical: live.
        std::fs::write(tmp.path().join("live/initrd.cpio.gz"), b"rootfs-v2").unwrap();
        assert!(st.assets_match_live(&c.id).unwrap());
    }

    #[test]
    fn staging_superseded_same_kind_candidate_is_reaped() {
        // Operator ruling 04b2b477 / the actual incident: a superseded
        // 144M candidate sat behind the current one and filled the ESP,
        // so authorize() failed ENOSPC. One candidate per KIND, not one
        // total — a different-kind candidate must survive untouched.
        let tmp = tempfile::tempdir().unwrap();
        let st = Staging::new(tmp.path().join("pending"), tmp.path().join("live"));

        let src_a = tmp.path().join("src_a");
        make_src(&src_a, &[("vmlinuz", b"kernel A")]);
        let a = st.stage(&src_a, "dom0-core").unwrap();

        let src_daemon = tmp.path().join("src_daemon");
        make_src(&src_daemon, &[("orchestratord", b"daemon bytes")]);
        let d = st.stage(&src_daemon, "daemon:orchestratord").unwrap();

        // A second, DIFFERENT-content dom0-core candidate supersedes A.
        let src_b = tmp.path().join("src_b");
        make_src(&src_b, &[("vmlinuz", b"kernel B - different bytes entirely")]);
        let b = st.stage(&src_b, "dom0-core").unwrap();
        assert_ne!(a.id, b.id, "different content must land in a different slot");

        let pending = st.list().unwrap();
        let ids: Vec<&str> = pending.iter().map(|c| c.id.as_str()).collect();
        assert!(ids.contains(&b.id.as_str()), "the new dom0-core candidate stays");
        assert!(!ids.contains(&a.id.as_str()), "the superseded dom0-core candidate is reaped");
        assert!(ids.contains(&d.id.as_str()), "a different-kind candidate is untouched");
        assert_eq!(pending.len(), 2, "exactly one dom0-core + the daemon candidate");
        assert!(!tmp.path().join("pending").join(&a.id).exists(),
                "the reaped candidate's directory must actually be gone — that's the \
                 ESP space the ENOSPC incident needed back");
    }

    #[test]
    fn restaging_identical_content_does_not_reap_itself() {
        // The cache-hit fast path also re-verifies the invariant (belt);
        // it must never treat the candidate it's about to return as its
        // own superseded sibling.
        let tmp = tempfile::tempdir().unwrap();
        let st = Staging::new(tmp.path().join("pending"), tmp.path().join("live"));
        let src = tmp.path().join("src");
        make_src(&src, &[("vmlinuz", b"kernel")]);
        let c1 = st.stage(&src, "dom0-core").unwrap();
        let c2 = st.stage(&src, "dom0-core").unwrap(); // identical content -> fast path
        assert_eq!(c1.id, c2.id);
        assert_eq!(st.list().unwrap().len(), 1, "restaging itself must not reap itself");
    }

    #[test]
    fn promote_via_rename_moves_the_asset_and_stays_idempotent() {
        // pending_root and live_root as siblings under one tempdir are the
        // SAME filesystem — exactly the production shape (both the ESP
        // vfat) this fix targets, so this exercises the rename path
        // directly, not the copy fallback.
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        make_src(&src, &[("vmlinuz", b"kernel bytes")]);
        let live = tmp.path().join("live");
        let st = Staging::new(tmp.path().join("pending"), &live);
        let c = st.stage(&src, "dom0-core").unwrap();
        let pending_asset = tmp.path().join("pending").join(&c.id).join("vmlinuz");
        assert!(pending_asset.is_file(), "staged asset starts out in pending");

        st.promote_local(&c.id).unwrap();

        // (rename semantics) asset moved OUT of pending, INTO live.
        assert!(!pending_asset.exists(), "rename must remove the pending copy");
        assert_eq!(std::fs::read(live.join("vmlinuz")).unwrap(), b"kernel bytes");

        // (interaction a) trim_promoted_assets on an already-absent asset
        // must be a clean no-op, not an error — the cockpit calls this
        // best-effort after every promote regardless of which path moved
        // the bytes.
        st.trim_promoted_assets(&c.id).unwrap();

        // (interaction b) the .staged fast path must still short-circuit a
        // re-scan even though the asset is gone from pending — it must NOT
        // resurrect the asset onto the ESP.
        st.stage(&src, "dom0-core").unwrap();
        assert!(!pending_asset.exists(),
                "a re-stage of identical content must not resurrect a promoted asset");

        // (interaction c) assets_match_live reads live, not pending — must
        // still say yes, and stay idempotent on a second look.
        assert!(st.assets_match_live(&c.id).unwrap());
        assert!(st.assets_match_live(&c.id).unwrap(), "idempotent on repeat calls");
    }

    #[test]
    fn copy_then_rename_places_correct_bytes_and_leaves_no_temp_behind() {
        // Direct coverage of promote()'s fallback branch. Manufacturing a
        // genuine cross-device rename FAILURE needs a real second mount
        // (root, unavailable in this sandbox), so this can't force
        // std::fs::rename to actually hit EXDEV — but that trigger
        // condition is Linux's own documented rename() semantics, not our
        // logic. What IS our logic, and what's worth pinning directly, is
        // that the fallback writes byte-correct content at the real name
        // and doesn't leave its `.{name}.staging` intermediate behind.
        let tmp = tempfile::tempdir().unwrap();
        let live = tmp.path().join("live");
        std::fs::create_dir_all(&live).unwrap();
        let from = tmp.path().join("src_asset");
        std::fs::write(&from, b"payload bytes").unwrap();
        let to = live.join("vmlinuz");
        copy_then_rename(&from, &to, &live, "vmlinuz").unwrap();
        assert_eq!(std::fs::read(&to).unwrap(), b"payload bytes");
        assert!(!live.join(".vmlinuz.staging").exists(), "temp file must not linger");
    }
}
