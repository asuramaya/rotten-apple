//! Boot-asset staging — the background verify-and-promote mechanism (#20).
//!
//! The guest pushes candidate boot-asset sets directly into dom0's pending
//! area over ssh (ruling 943edd00); a background pass in the cockpit's run
//! loop (`auto_pass`) is now the ONLY consumer — there is no interactive
//! panel (the `[S]` TUI menu retired, ruling 4f6f4ab1: the operator "had
//! to go look," and a refusal was only visible if they asked). The
//! mechanism:
//!
//! - **list** — read the pending candidates back off the ESP.
//! - **authorize** — verify the candidate's `SHA256SUMS.sig` (pushed
//!   alongside the candidate by an atomic `seal`, or courier-dropped by
//!   the operator over dropbear) against the trust root baked into the
//!   cpio, and promote to the live ESP boot dir on success. Fail-closed:
//!   everything except a verified signature refuses and leaves the live
//!   path untouched.
//!
//! Every outcome still lands in `staging.log` (the same forensic pattern
//! as the init/cockpit logs, and what the sim's STAGING-VERIFY greps) AND,
//! for the two outcomes that matter to a person at a glance — a fresh
//! promote or a fresh refusal — a banner in the cockpit's guidance band
//! (`lib.rs`'s `guidance()`). Manual reject is gone with the panel: a
//! corrected, signed candidate reaps the bad one on its own (the
//! single-candidate ESP invariant), and the `[!]` dom0 break-glass shell
//! covers the rest.

use std::path::Path;

use rotten_apple_staging::{Candidate, Staging, Verdict, SIG, SUMS};

/// Pending candidates live on the ESP — dom0-private (the guest gets
/// loop-attached images, never the raw ESP), survives reboot, and above
/// all BIG ENOUGH: staging copies the whole candidate here (TOCTOU —
/// bytes are verified INTO dom0-private space and re-verified at promote
/// FROM it), and a candidate is ~143 MB. The first home was the state
/// volume, which is 104 MiB total: the operator's first signed candidate
/// ENOSPC'd mid-stage, filled the volume to 100%, and xenconsoled's
/// error spew corrupted their console mid-ceremony (2026-07-20).
pub const PENDING_ROOT: &str = "/esp/rotten-apple/pending";
/// The live boot assets on this machine: the ESP's \EFI\xen — the copy the
/// chainload entry actually boots (thin_dom0_efi rationale). /init leaves
/// the ESP mounted at /esp for the life of dom0.
pub const LIVE_ROOT: &str = "/esp/EFI/xen";
/// The trust root, baked into the cpio at lift time from the repo's
/// release-signing/allowed_signers (compile-time embed).
pub const ALLOWED_SIGNERS: &str = "/etc/rotten-apple/allowed_signers";
/// Forensic log on the state volume.
pub const STAGING_LOG: &str = "/var/lib/rotten-apple/log/staging.log";
/// The one marker that proves this is a ThinDom0 with its ESP claimed —
/// the same file /init trusts. Gates the startup auto-scan so a dev box
/// never implicitly mounts loop devices.
const DOM0_MARKER: &str = "/esp/EFI/xen/xen.efi";

/// Cockpit bookkeeping beside a pending candidate: touched on a successful
/// promote so a later pass never re-promotes what already went live.
/// Dot-named, so it is invisible to the manifest/asset machinery.
pub const PROMOTED_MARKER: &str = ".promoted";

/// One pending candidate, as tracked across background passes.
#[derive(Debug, Clone)]
pub struct Entry {
    pub cand: Candidate,
    /// Whether a courier'd/dropped signature is already sitting beside the
    /// staged candidate (authorize consumes it from there).
    pub has_sig: bool,
    /// Whether this candidate already promoted (marker present).
    pub promoted: bool,
    /// When this candidate was staged, Unix seconds (operator ask,
    /// 2026-07-21: same-looking candidates are indistinguishable without
    /// one). See [`candidate_staged_at`] for exactly which mtime this is
    /// and why. None only if even the pending dir's own metadata can't be
    /// read (unusual filesystem trouble) — never a reason to hide the row.
    pub staged_at: Option<u64>,
}

fn staging() -> Staging {
    Staging::new(PENDING_ROOT, LIVE_ROOT)
}

/// Best-effort append to the staging log. Never load-bearing.
pub fn log_line(s: &str) {
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(STAGING_LOG)
    {
        let _ = writeln!(f, "[staging] {s}");
    }
}

/// The startup scan: on a real ThinDom0, log what's already pending before
/// the first background pass runs. A no-op anywhere the dom0 marker is
/// absent. Used to also mount+scan the guest's outbox first; the ssh-push
/// transport (ruling 943edd00) writes directly into pending, and the
/// outbox transport itself retired (ruling 4f6f4ab1), so there is nothing
/// left to ingest here — pending already holds whatever arrived.
pub fn startup_scan() {
    if !Path::new(DOM0_MARKER).is_file() {
        return;
    }
    log_line(&startup_line(&list_pending()));
}

/// The startup log line. Counts only candidates still awaiting promotion:
/// a promoted candidate keeps its directory (and its `.promoted` marker)
/// in pending, and counting it read as "1 pending" on every boot for an
/// update promoted months earlier (state.img, 2026-11-11).
fn startup_line(entries: &[Entry]) -> String {
    let promoted = entries.iter().filter(|e| e.promoted).count();
    format!(
        "startup: {} candidate(s) pending authorization ({} already promoted)",
        entries.len() - promoted,
        promoted
    )
}

/// Pending entries that still need to be watched, split by WHY — a
/// combined count can't tell "needs your seal" apart from "already
/// signed, wait a few seconds" (Ra XXXI catch, 2026-07-21: B2's first cut
/// used one count for both and the guidance band told the operator their
/// candidate was UNSIGNED — and to re-seal it, an unwanted YubiKey touch —
/// for up to `STAGING_PASS_INTERVAL` after every ordinary, successful
/// seal). `unsigned` is blocked on the guest signing it — post-collapse
/// (ruling 875f4b8b) this is an ANOMALY, since `seal` normally pushes and
/// signs atomically. `signed_pending` is the NORMAL wait between a
/// successful seal and the next background pass finishing the promote —
/// non-alarming, needs nothing from the operator.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PendingAttention {
    pub unsigned: usize,
    pub signed_pending: usize,
}

/// Split `entries` into [`PendingAttention`]'s two counts. A pure function
/// over the same `Entry` list `auto_pass` builds, so it's unit-testable
/// without a fixture pending dir.
pub fn pending_attention(entries: &[Entry]) -> PendingAttention {
    let mut out = PendingAttention::default();
    for e in entries {
        if e.promoted {
            continue;
        }
        if e.has_sig {
            out.signed_pending += 1;
        } else {
            out.unsigned += 1;
        }
    }
    out
}

/// Pending candidates, stably ordered, with their signature presence.
pub fn list_pending() -> Vec<Entry> {
    let cands = match staging().list() {
        Ok(c) => c,
        Err(e) => {
            // A real read failure (permission denied, I/O error — NOT
            // the pending dir simply not existing yet, which Staging::
            // list() already treats as Ok(empty)) used to be invisible
            // to every caller here: auto_pass, the guidance band's
            // pending count, cockpit's startup scan all read it as
            // "nothing pending" (Ra XXXI, 2026-07-22 — the same swallow
            // shape as the rest of that night). Logged rather than
            // threaded through the return type: Entry's callers are
            // numerous and none handle a Result today, and staging.log
            // is already the forensic trail for exactly this class of
            // event.
            log_line(&format!("list_pending: could not read {PENDING_ROOT}: {e}"));
            Vec::new()
        }
    };
    let mut v: Vec<Entry> = cands
        .into_iter()
        .map(|cand| {
            let dir = Path::new(PENDING_ROOT).join(&cand.id);
            let has_sig = dir.join(SIG).is_file();
            let promoted = dir.join(PROMOTED_MARKER).is_file();
            let staged_at = candidate_staged_at(&cand.id);
            Entry { cand, has_sig, promoted, staged_at }
        })
        .collect();
    v.sort_by(|a, b| a.cand.id.cmp(&b.cand.id));
    v
}

/// The pending candidate's stage-time mtime, in Unix seconds: `SHA256SUMS`'s
/// mtime — written once, at stage time, and untouched by a cache-hit
/// re-stage (`Staging::stage`'s fast path never rewrites it) — or, failing
/// that, the candidate dir's own mtime. NOT the guest's `COMMIT` marker
/// time: dom0 never copies `COMMIT` into pending (only the assets, SUMS,
/// KIND, and the sidecar signature do), so this is the truest submit time
/// this side of the outbox actually has, exactly as the operator ask
/// anticipated ("the outbox COMMIT is the truest submit time but pending
/// is what you have").
fn candidate_staged_at(id: &str) -> Option<u64> {
    let dir = Path::new(PENDING_ROOT).join(id);
    let mtime = dir.join(SUMS).metadata().and_then(|m| m.modified())
        .or_else(|_| dir.metadata().and_then(|m| m.modified()))
        .ok()?;
    mtime.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs())
}

/// Format a Unix timestamp as `YYYY-MM-DD HH:MM:SS` (UTC), down to the
/// second — the bar the operator set: two candidates staged seconds apart
/// must be visually distinguishable. No `chrono`/`time` dependency for one
/// string: a small proleptic-Gregorian civil-date algorithm (Howard
/// Hinnant's `civil_from_days`) instead.
pub fn format_epoch_secs(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let (y, mo, d) = civil_from_days(days);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}")
}

/// Civil (year, month, day) from days-since-1970-01-01 — Howard Hinnant's
/// `civil_from_days`, proleptic Gregorian and exact for any day this
/// pipeline will ever see (candidates are staged well after 1970, and this
/// box will be long retired before the algorithm's own limits matter).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

/// Verify + promote one candidate. Returns the log note, whether the
/// promote actually happened, and — ONLY on a genuine cryptographic
/// refusal (a bad or forged signature; distinct from "not signed yet" or
/// "trust root empty", neither of which is an alarm) — the reason, so
/// `auto_pass` can raise the guidance-band refused banner without parsing
/// English back out of the log line. Fail-closed at every branch except a
/// verified signature.
pub fn authorize_entry(id: &str) -> (String, bool, Option<String>) {
    // Already promoted: verifying again would only fail on the trimmed
    // assets and read as a scary REFUSED for a candidate that already
    // went live.
    if Path::new(PENDING_ROOT).join(id).join(PROMOTED_MARKER).is_file() {
        return (format!("{id}: already promoted — the next boot runs it"), false, None);
    }
    let sig = Path::new(PENDING_ROOT).join(id).join(SIG);
    let (note, promoted, refused) = if !sig.is_file() {
        (
            format!(
                "{id}: no signature — sign the staged SHA256SUMS under the \
                 rotten-apple-stage namespace and place it at {}",
                sig.display()
            ),
            false,
            None,
        )
    } else {
        match staging().authorize(id, &sig, Path::new(ALLOWED_SIGNERS)) {
            Ok(Verdict::Verified { signer }) => (
                format!("{id}: AUTHORIZED — promoted to {LIVE_ROOT} ({signer})"),
                true,
                None,
            ),
            Ok(Verdict::NoSignersPinned) => (
                format!(
                    "{id}: trust root empty ({ALLOWED_SIGNERS}) — stage gate inert, \
                     nothing promoted"
                ),
                false,
                None,
            ),
            Err(e) => {
                let reason = e.to_string();
                (format!("{id}: REFUSED — {reason}"), false, Some(reason))
            }
        }
    };
    if promoted {
        mark_promoted(id);
    }
    log_line(&note);
    (note, promoted, refused)
}

fn mark_promoted(id: &str) {
    let _ = std::fs::write(
        Path::new(PENDING_ROOT).join(id).join(PROMOTED_MARKER),
        b"",
    );
    // The live rename already happened (or the assets already ARE live);
    // the pending twin is now just ESP fill risk. Best-effort.
    let _ = staging().trim_promoted_assets(id);
}

/// What one background staging pass did.
#[derive(Debug, Default)]
pub struct AutoPass {
    /// Log-worthy notes (new stagings, refusals, promotes). Empty on the
    /// overwhelmingly common nothing-happened pass — and only events are
    /// logged, because a 20s-cadence "nothing happened" line would turn
    /// staging.log into the next unrotated console log.
    pub notes: Vec<String>,
    /// A candidate that went live THIS pass — the promoted-banner + toast
    /// trigger.
    pub promoted: Option<String>,
    /// A candidate whose signature was cryptographically REFUSED this
    /// pass — `(id, reason)`, the refused-banner + toast trigger. Only a
    /// genuine `Err` from `authorize_entry` sets this; "not signed yet"
    /// and "trust root empty" are not refusals. If more than one refusal
    /// happens in a single pass this holds the last — the same
    /// last-one-wins simplification `promoted` already makes.
    pub refused: Option<(String, String)>,
}

/// The background pass that makes the operator's signature the LAST human
/// act (their ask, 2026-07-20: console-only, every extra rune is an error
/// budget): verify-and-promote any pending candidate whose signature
/// arrived — dropbear courier (the ssh-push transport writes straight into
/// pending, ruling 943edd00) or a hand-dropped sidecar alike. The
/// signature IS the authorization (trust posture 5e83f0b6: the hardware
/// key gates what boots, a keypress gates nothing) — there is no manual
/// path anymore (the `[S]` panel's `[a]` key retired with it, ruling
/// 4f6f4ab1); this pass is the only promoter left. Used to also mount +
/// rescan the guest's outbox first; that transport retired too, so there
/// is nothing left to ingest here beyond what's already pending.
///
/// `attempted` remembers signatures that already failed verification
/// (keyed by candidate id, valued by a hash of the sig bytes) so a bad
/// signature is refused ONCE, not re-verified every pass forever; a fixed
/// signature (different bytes) retries immediately.
pub fn auto_pass(attempted: &mut std::collections::HashMap<String, u64>) -> AutoPass {
    let mut out = AutoPass::default();
    // Same gate as startup_scan: never touch loop devices on a dev box.
    if !Path::new(DOM0_MARKER).is_file() {
        return out;
    }

    for e in list_pending() {
        if !e.has_sig || e.promoted {
            continue;
        }
        let id = e.cand.id.clone();
        let sig_path = Path::new(PENDING_ROOT).join(&id).join(SIG);
        let sig_fp = match std::fs::read(&sig_path) {
            Ok(bytes) => fingerprint(&bytes),
            Err(_) => continue,
        };
        if attempted.get(&id) == Some(&sig_fp) {
            continue; // this exact signature already failed — don't spin
        }

        // The boot that already runs this candidate: mark, never
        // re-announce — a pending entry can outlive its own promote (e.g.
        // this is the first pass since it went live) without the
        // `.promoted` marker having caught up yet.
        if staging().assets_match_live(&id).unwrap_or(false) {
            mark_promoted(&id);
            log_line(&format!("{id}: already live — marked promoted, nothing to do"));
            continue;
        }

        let (note, promoted, refused) = authorize_entry(&id);
        out.notes.push(note);
        if promoted {
            out.promoted = Some(id);
        } else {
            attempted.insert(id.clone(), sig_fp);
            if let Some(reason) = refused {
                out.refused = Some((id, reason));
            }
        }
    }
    out
}

/// Change-detection hash of signature bytes (not security — verification
/// is the security; this only answers "same sig we already refused?").
fn fingerprint(bytes: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut h);
    h.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str, has_sig: bool, promoted: bool) -> Entry {
        Entry {
            cand: Candidate { id: id.into(), kind: "dom0-core".into(), assets: Vec::new() },
            has_sig,
            promoted,
            staged_at: None,
        }
    }

    #[test]
    fn pending_attention_splits_unsigned_from_signed_pending() {
        // The split IS the fix: unsigned needs the operator (their seal),
        // signed-pending needs nothing (the next pass finishes it) — a
        // combined count can't tell those apart, which is exactly the bug
        // Ra XXXI caught in the guidance band.
        let unsigned = entry("a", false, false);
        let signed_pending = entry("b", true, false);
        let promoted = entry("c", true, true);
        let att = pending_attention(&[unsigned, signed_pending, promoted]);
        assert_eq!(att.unsigned, 1, "only the unsigned entry counts as unsigned");
        assert_eq!(att.signed_pending, 1, "only the signed-not-yet-promoted entry counts here");
    }

    #[test]
    fn pending_attention_is_zero_when_all_promoted() {
        let all_live = [entry("a", true, true), entry("b", true, true)];
        let att = pending_attention(&all_live);
        assert_eq!(att.unsigned, 0);
        assert_eq!(att.signed_pending, 0);
    }

    #[test]
    fn startup_line_does_not_count_promoted_candidates_as_pending() {
        let line = startup_line(&[entry("a", true, true), entry("b", true, false)]);
        assert_eq!(line,
            "startup: 1 candidate(s) pending authorization (1 already promoted)");
    }

    #[test]
    fn pending_attention_is_zero_on_an_empty_list() {
        let att = pending_attention(&[]);
        assert_eq!(att.unsigned, 0);
        assert_eq!(att.signed_pending, 0);
    }

    #[test]
    fn format_epoch_secs_matches_known_utc_wall_clock() {
        // Cross-checked against `date -u -d @<epoch>` — including a leap
        // day, since a hand-rolled civil-date algorithm is exactly where a
        // Feb 29 bug would hide.
        assert_eq!(format_epoch_secs(0), "1970-01-01 00:00:00");
        assert_eq!(format_epoch_secs(1_753_084_623), "2025-07-21 07:57:03");
        assert_eq!(format_epoch_secs(1_700_000_000), "2023-11-14 22:13:20");
        assert_eq!(format_epoch_secs(951_825_600), "2000-02-29 12:00:00"); // leap day
        assert_eq!(format_epoch_secs(1_735_689_600), "2025-01-01 00:00:00");
    }

    #[test]
    fn two_candidates_seconds_apart_are_distinguishable() {
        // The actual bar the operator set: same-looking candidates must be
        // tellable apart down to the second.
        let a = format_epoch_secs(1_753_084_623);
        let b = format_epoch_secs(1_753_084_624);
        assert_ne!(a, b);
        assert_eq!(a, "2025-07-21 07:57:03");
        assert_eq!(b, "2025-07-21 07:57:04");
    }
}
