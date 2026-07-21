//! The [S]taging panel — the cockpit face of build-from-inside (#20).
//!
//! The guest writes candidate boot-asset sets into its outbox vdisk; this
//! panel is where dom0's operator sees them and decides. Three verbs:
//!
//! - **scan** — mount the outbox loop device read-only (`ro,noload`: dom0
//!   must never write here, and must not replay the journal of a filesystem
//!   the guest may hold rw right now), `Staging::scan_outbox` committed
//!   candidates into the pending area on the state volume, unmount.
//! - **authorize** — verify the candidate's `SHA256SUMS.sig` (courier'd by
//!   the guest alongside the candidate, or dropped in by the operator over
//!   dropbear) against the trust root baked into the cpio, and promote to
//!   the live ESP boot dir on success. Fail-closed: everything except a
//!   verified signature refuses and leaves the live path untouched.
//! - **reject** — drop a pending candidate.
//!
//! Every outcome is appended to `staging.log` on the state volume — the
//! same forensic pattern as the init/cockpit logs, and what the sim's
//! STAGING-VERIFY greps.

use std::path::{Path, PathBuf};
use std::process::Command;

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph};

use rotten_apple_bootstrapper::thin_dom0_esp_state::{OUTBOX_LOOP_DEV, OUTBOX_MARKER};
use rotten_apple_staging::{Candidate, Staging, Verdict, SIG, SUMS};

use crate::widgets::centered_rect_abs;

/// Where the outbox is mounted for the duration of a scan.
pub const OUTBOX_MNT: &str = "/run/rotten-apple/outbox";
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
/// promote (auto or [a]) so neither path re-promotes what already went
/// live. Dot-named, so it is invisible to the manifest/asset machinery.
const PROMOTED_MARKER: &str = ".promoted";

/// One pending candidate as the panel shows it.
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

/// The startup scan: on a real ThinDom0, ingest whatever the guest left in
/// the outbox before the operator even opens the panel, and log the count.
/// A no-op anywhere the dom0 marker is absent.
pub fn startup_scan() {
    if !Path::new(DOM0_MARKER).is_file() {
        return;
    }
    let (entries, _) = scan_and_list();
    log_line(&format!(
        "startup scan: {} candidate(s) pending authorization",
        entries.len()
    ));
}

/// Mount → scan committed candidates into pending → unmount → list pending.
/// Every outcome is a returned note AND a staging.log line.
pub fn scan_and_list() -> (Vec<Entry>, Vec<String>) {
    let mut notes = Vec::new();
    match mount_outbox() {
        Ok(Some(mnt)) => {
            match staging().scan_outbox(&mnt) {
                Ok(results) if results.is_empty() => {
                    notes.push("outbox: no committed candidates".to_string());
                }
                Ok(results) => {
                    for (label, r) in results {
                        match r {
                            Ok(c) => notes.push(format!(
                                "outbox '{label}': staged {} ({}, {} asset(s))",
                                c.id, c.kind, c.assets.len()
                            )),
                            Err(e) => notes.push(format!("outbox '{label}': REFUSED — {e}")),
                        }
                    }
                }
                Err(e) => notes.push(format!("outbox scan failed: {e}")),
            }
            umount_outbox();
        }
        Ok(None) => notes.push(format!(
            "no outbox ({OUTBOX_LOOP_DEV} absent) — guest submissions unavailable"
        )),
        Err(e) => notes.push(format!("outbox mount failed: {e}")),
    }
    for n in &notes {
        log_line(n);
    }
    (list_pending(), notes)
}

/// How many pending entries still need the OPERATOR's attention, not just
/// time: everything that hasn't gone live yet. Once `auto_pass` promotes a
/// signed candidate it drops out of this count; what's left is either
/// unsigned (blocked on the guest signing it) or signed-but-not-yet-
/// promoted (the next background pass finishes it without help). Either
/// way the cockpit's [S] hint should stand out until this hits zero — a
/// pure function over the same `Entry` list the panel already renders, so
/// it's unit-testable without a fixture outbox.
pub fn pending_attention_count(entries: &[Entry]) -> usize {
    entries.iter().filter(|e| !e.promoted).count()
}

/// Pending candidates, stably ordered, with their signature presence.
pub fn list_pending() -> Vec<Entry> {
    let mut v: Vec<Entry> = staging()
        .list()
        .unwrap_or_default()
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
/// must be visually distinguishable in the [S] list. No `chrono`/`time`
/// dependency for one string: a small proleptic-Gregorian civil-date
/// algorithm (Howard Hinnant's `civil_from_days`) instead.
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

/// Verify + promote one candidate. Returns the note for the panel (also
/// logged) and whether the promote actually happened. Fail-closed at
/// every branch except a verified signature.
pub fn authorize_entry(id: &str) -> (String, bool) {
    // Already promoted: verifying again would only fail on the trimmed
    // assets and read as a scary REFUSED for a candidate that already
    // went live.
    if Path::new(PENDING_ROOT).join(id).join(PROMOTED_MARKER).is_file() {
        return (format!("{id}: already promoted — the next boot runs it"), false);
    }
    let sig = Path::new(PENDING_ROOT).join(id).join(SIG);
    let (note, promoted) = if !sig.is_file() {
        (
            format!(
                "{id}: no signature — sign the staged SHA256SUMS under the \
                 rotten-apple-stage namespace and place it at {}",
                sig.display()
            ),
            false,
        )
    } else {
        match staging().authorize(id, &sig, Path::new(ALLOWED_SIGNERS)) {
            Ok(Verdict::Verified { signer }) => (
                format!("{id}: AUTHORIZED — promoted to {LIVE_ROOT} ({signer})"),
                true,
            ),
            Ok(Verdict::NoSignersPinned) => (
                format!(
                    "{id}: trust root empty ({ALLOWED_SIGNERS}) — stage gate inert, \
                     nothing promoted"
                ),
                false,
            ),
            Err(e) => (format!("{id}: REFUSED — {e}"), false),
        }
    };
    if promoted {
        mark_promoted(id);
    }
    log_line(&note);
    (note, promoted)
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
    /// Panel-worthy notes (new stagings, refusals, promotes). Empty on the
    /// overwhelmingly common nothing-happened pass — and only events are
    /// logged, because a 20s-cadence "nothing happened" line would turn
    /// staging.log into the next unrotated console log.
    pub notes: Vec<String>,
    /// A candidate that went live THIS pass — the banner + toast trigger.
    pub promoted: Option<String>,
    /// False when the outbox mount failed (the caller backs off).
    pub outbox_ok: bool,
}

/// The background pass that makes the operator's signature the LAST human
/// act (their ask, 2026-07-20: console-only, every extra rune is an error
/// budget): rescan the outbox, then verify-and-promote any pending
/// candidate whose signature arrived — by outbox sidecar or dropbear
/// courier alike. The signature IS the authorization (trust posture
/// 5e83f0b6: the hardware key gates what boots, a keypress gates nothing)
/// — [a] remains as the manual path, this just stops demanding it.
///
/// `attempted` remembers signatures that already failed verification
/// (keyed by candidate id, valued by a hash of the sig bytes) so a bad
/// signature is refused ONCE, not re-verified every pass forever; a fixed
/// signature (different bytes) retries immediately.
pub fn auto_pass(attempted: &mut std::collections::HashMap<String, u64>) -> AutoPass {
    let mut out = AutoPass { outbox_ok: true, ..Default::default() };
    // Same gate as startup_scan: never mount loop devices on a dev box.
    if !Path::new(DOM0_MARKER).is_file() {
        return out;
    }

    // Ingest whatever the guest committed (or signed) since last pass.
    match mount_outbox() {
        Ok(Some(mnt)) => {
            if let Ok(results) = staging().scan_outbox(&mnt) {
                for (label, r) in results {
                    match r {
                        // Staging is idempotent by content id; only report
                        // arrivals the pending area didn't already hold in
                        // this exact shape (sig included).
                        Ok(_) => {}
                        Err(e) => out.notes.push(format!("outbox '{label}': REFUSED — {e}")),
                    }
                }
            }
            umount_outbox();
        }
        Ok(None) => {} // no outbox on this machine — quietly done
        Err(e) => {
            out.outbox_ok = false;
            out.notes.push(format!("outbox mount failed: {e}"));
        }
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
        // re-announce. (The guest's outbox keeps the candidate until its
        // next `submit --clean`, so every boot re-stages it.)
        if staging().assets_match_live(&id).unwrap_or(false) {
            mark_promoted(&id);
            log_line(&format!("{id}: already live — marked promoted, nothing to do"));
            continue;
        }

        let (note, promoted) = authorize_entry(&id);
        out.notes.push(note);
        if promoted {
            out.promoted = Some(id);
        } else {
            attempted.insert(id, sig_fp);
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

/// Drop one pending candidate.
pub fn reject_entry(id: &str) -> String {
    let note = match staging().reject(id) {
        Ok(()) => format!("{id}: rejected — removed from pending"),
        Err(e) => format!("{id}: reject failed — {e}"),
    };
    log_line(&note);
    note
}

/// Mount the outbox read-only. `Ok(None)` = no outbox device on this
/// machine (not an error: the guest simply can't submit here).
fn mount_outbox() -> Result<Option<PathBuf>, String> {
    if !Path::new(OUTBOX_LOOP_DEV).exists() {
        return Ok(None);
    }
    let mnt = PathBuf::from(OUTBOX_MNT);
    std::fs::create_dir_all(&mnt).map_err(|e| format!("mkdir {OUTBOX_MNT}: {e}"))?;
    let out = Command::new("timeout")
        .args(["5", "mount", "-o", "ro,noload", OUTBOX_LOOP_DEV, OUTBOX_MNT])
        .output()
        .map_err(|e| format!("spawn mount: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "mount {OUTBOX_LOOP_DEV}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    // Prove it's OUR filesystem before trusting a byte of it.
    if !mnt.join(OUTBOX_MARKER).is_file() {
        umount_outbox();
        return Err("mounted filesystem carries no outbox marker".to_string());
    }
    Ok(Some(mnt))
}

fn umount_outbox() {
    let _ = Command::new("umount").arg(OUTBOX_MNT).output();
}

/// The panel overlay. Follows the host-resources overlay shape: centered,
/// cleared, bordered paragraph over the Normal body.
pub fn render(f: &mut Frame, area: Rect, entries: &[Entry], notes: &[String], selected: usize) {
    let w = area.width.min(96);
    let h = area.height.min(30);
    let overlay = centered_rect_abs(w, h, area);
    f.render_widget(Clear, overlay);

    let dim = Style::default().fg(Color::DarkGray);
    let mut lines: Vec<Line> = vec![
        Line::from(Span::styled(
            " guest-built boot assets awaiting your authorization",
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )),
        Line::raw(""),
    ];

    if entries.is_empty() {
        lines.push(Line::from(Span::styled(
            "  none pending — [S] rescans the guest's outbox",
            dim,
        )));
    }
    // Window the list around the selection. Rendering every entry made the
    // selected row scroll below the fold once a few candidates existed —
    // unreachable, the same class of bug as the un-scrollable overlays
    // (operator report 2026-07-20). Mirrors net_panel's windowing.
    const LIST_ROWS: usize = 8;
    let visible = LIST_ROWS.min(entries.len().max(1));
    let top = selected.saturating_sub(visible.saturating_sub(1));
    if top > 0 {
        lines.push(Line::from(Span::styled(
            format!("  ↑ {top} more above"), dim)));
    }
    for (i, e) in entries.iter().enumerate().skip(top).take(visible) {
        let marker = if i == selected { "▸ " } else { "  " };
        let sig_span = if e.promoted {
            Span::styled(
                "promoted ✓",
                Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
            )
        } else if e.has_sig {
            Span::styled("signed", Style::default().fg(Color::Green))
        } else {
            Span::styled("no signature", dim)
        };
        // Down to the second — same-looking candidates staged seconds
        // apart must be tellable apart (operator ask, 2026-07-21).
        let staged = e.staged_at.map(format_epoch_secs)
            .unwrap_or_else(|| "unknown stage time".to_string());
        let row = format!(
            "{marker}{}  {:<14} {} asset(s)  {staged}  ",
            e.cand.id,
            e.cand.kind,
            e.cand.assets.len()
        );
        let style = if i == selected {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        };
        lines.push(Line::from(vec![Span::styled(row, style), sig_span]));
    }
    let shown_end = top + visible;
    if entries.len() > shown_end {
        lines.push(Line::from(Span::styled(
            format!("  ↓ {} more below", entries.len() - shown_end), dim)));
    }

    if let Some(e) = entries.get(selected) {
        lines.push(Line::raw(""));
        for (name, hash) in &e.cand.assets {
            lines.push(Line::from(Span::styled(
                format!("      {name}  {}…", &hash[..16.min(hash.len())]),
                dim,
            )));
        }
        if e.promoted {
            lines.push(Line::from(Span::styled(
                "      live on the ESP — the next boot runs it".to_string(),
                Style::default().fg(Color::Green),
            )));
        } else if !e.has_sig {
            lines.push(Line::from(Span::styled(
                format!(
                    "      awaiting signature — in the guest: sudo rotten-apple seal \
                     (pending/{}/{SIG})",
                    e.cand.id
                ),
                Style::default().fg(Color::Yellow),
            )));
        }
    }

    if !notes.is_empty() {
        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled(" recent:", dim)));
        let start = notes.len().saturating_sub(6);
        for n in &notes[start..] {
            lines.push(Line::from(Span::styled(format!("  {n}"), dim)));
        }
    }

    let p = Paragraph::new(lines).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" boot-asset staging (#20) ")
            .border_style(Style::default().fg(Color::Cyan)),
    );
    f.render_widget(p, overlay);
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
    fn pending_attention_counts_everything_not_yet_live() {
        // Unsigned: blocked on the guest. Signed-not-promoted: will clear on
        // its own next pass. Both still count — only `promoted` clears one.
        let unsigned = entry("a", false, false);
        let signed_pending = entry("b", true, false);
        let promoted = entry("c", true, true);
        assert_eq!(
            pending_attention_count(&[unsigned, signed_pending, promoted]),
            2,
            "everything short of promoted still needs a look"
        );
    }

    #[test]
    fn pending_attention_is_zero_when_all_promoted() {
        let all_live = [entry("a", true, true), entry("b", true, true)];
        assert_eq!(pending_attention_count(&all_live), 0);
    }

    #[test]
    fn pending_attention_is_zero_on_an_empty_list() {
        assert_eq!(pending_attention_count(&[]), 0);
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
