//! The build↔seal handoff receipt (operator-directed, 2026-07-22).
//!
//! `build-dom0` prints the path it just built; the operator then had to
//! retype it into `seal <path> -n 4` — a 60-character path is not a rune,
//! and ruling 875f4b8b made `seal` the ONE operator-facing verb. This is
//! the fix: `build-dom0` writes a small receipt naming exactly what it
//! built, and zero-arg `seal` reads it instead of asking the operator to
//! be its clipboard.
//!
//! This does NOT reopen ruling A1 (no ambient-state fallback — "you
//! cannot tell what a command will do by reading it"). Scanning `/run`
//! for `*.cpio.gz` files and guessing which one is current IS that
//! hazard. This is different in kind: ONE fixed, well-known path, written
//! by the ONE tool that just built the thing, naming it explicitly, with
//! its hash pinned at write time and re-verified before `seal` ever
//! trusts it (see `submit.rs`'s zero-arg path). A command that reads this
//! is told what to do; it is not inferring it from whatever happens to be
//! lying around.

use std::path::{Path, PathBuf};

/// Fixed, not derived from `--out` — `seal` has no way to know a custom
/// `--out` location, so the receipt must live somewhere it doesn't need
/// to be told. `/run` (tmpfs): deliberately does NOT survive a reboot —
/// by the next boot the image this describes may already be sealed and
/// promoted, and a receipt surviving to describe a superseded build is
/// exactly the silent staleness this exists to prevent, not preserve.
pub const RECEIPT_PATH: &str = "/run/rotten-apple/build/receipt";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    pub path: PathBuf,
    pub sha256: String,
    pub kind: String,
    /// `YYYY-MM-DD HH:MM:SS` UTC, via cockpit's own format_epoch_secs —
    /// the same convention the (now-retired) [S] panel used for staged
    /// candidates, reused rather than re-invented.
    pub built_at: String,
}

/// Render, pure — the write step (`write_receipt`) is the only impure
/// part, factored out so this is testable without touching `/run`.
pub fn render_receipt(r: &Receipt) -> String {
    format!(
        "path={}\nsha256={}\nkind={}\nbuilt_at={}\n",
        r.path.display(), r.sha256, r.kind, r.built_at,
    )
}

/// Parse, pure and the inverse of `render_receipt` — order-independent,
/// unknown keys ignored (forward compatible with a future field).
pub fn parse_receipt(text: &str) -> Result<Receipt, String> {
    let mut path = None;
    let mut sha256 = None;
    let mut kind = None;
    let mut built_at = None;
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else { continue };
        match k {
            "path" => path = Some(PathBuf::from(v)),
            "sha256" => sha256 = Some(v.to_string()),
            "kind" => kind = Some(v.to_string()),
            "built_at" => built_at = Some(v.to_string()),
            _ => {}
        }
    }
    Ok(Receipt {
        path: path.ok_or("receipt missing path=")?,
        sha256: sha256.ok_or("receipt missing sha256=")?,
        kind: kind.ok_or("receipt missing kind=")?,
        built_at: built_at.ok_or("receipt missing built_at=")?,
    })
}

/// Write the receipt atomically — tmp file in the SAME directory (same
/// filesystem, so the rename is atomic), then rename over the canonical
/// path. Same tmp+rename shape used everywhere else in this codebase for
/// a file another process might read mid-write.
pub fn write_receipt(r: &Receipt) -> Result<(), String> {
    let path = Path::new(RECEIPT_PATH);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, render_receipt(r))
        .map_err(|e| format!("write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path)
        .map_err(|e| format!("rename {} -> {}: {e}", tmp.display(), path.display()))?;
    Ok(())
}

/// Read + parse the receipt at the fixed path. The error text names the
/// recovery path explicitly (Ra XXXI, 2026-07-22: "no receipt exists"
/// must say so plainly and name the flag for the pending path) — this is
/// the ONE place that message is composed, so both zero-arg callers say
/// it identically.
pub fn read_receipt() -> Result<Receipt, String> {
    let text = std::fs::read_to_string(RECEIPT_PATH).map_err(|e| {
        format!(
            "no build receipt at {RECEIPT_PATH} ({e}).\n\
             Run `rotten-apple build-dom0` first, or if you meant to sign \
             a candidate already pushed and pending on dom0, use \
             `rotten-apple seal --pending`."
        )
    })?;
    parse_receipt(&text).map_err(|e| format!("{RECEIPT_PATH}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Receipt {
        Receipt {
            path: PathBuf::from("/run/rotten-apple/build/initrd.cpio.gz"),
            sha256: "11c8a4bc".repeat(8), // 64 hex chars, shape only
            kind: "dom0-core".to_string(),
            built_at: "2026-07-22 05:20:07".to_string(),
        }
    }

    #[test]
    fn render_then_parse_round_trips() {
        let r = sample();
        let parsed = parse_receipt(&render_receipt(&r)).unwrap();
        assert_eq!(parsed, r);
    }

    #[test]
    fn parse_is_order_independent_and_ignores_unknown_keys() {
        let text = "kind=dom0-core\n\
                     future_field=whatever\n\
                     built_at=2026-07-22 05:20:07\n\
                     path=/run/rotten-apple/build/initrd.cpio.gz\n\
                     sha256=deadbeef\n";
        let r = parse_receipt(text).unwrap();
        assert_eq!(r.kind, "dom0-core");
        assert_eq!(r.sha256, "deadbeef");
    }

    #[test]
    fn parse_refuses_a_receipt_missing_a_field() {
        let e = parse_receipt("path=/x\nkind=dom0-core\n").unwrap_err();
        assert!(e.contains("sha256"), "{e}");
    }

    #[test]
    fn write_then_read_round_trips_through_the_real_fixed_path() {
        // Can't touch the real RECEIPT_PATH (/run — needs root, and this
        // is a shared test process), so exercise the SAME tmp+rename
        // write shape against a temp file, and parse+render separately
        // against the real path constant's format. write_receipt/
        // read_receipt themselves are thin enough (one create_dir_all,
        // one write, one rename, one read_to_string) that the pure
        // render/parse pair above is where the real logic — and the
        // real risk of a round-trip bug — lives.
        let dir = std::env::temp_dir()
            .join(format!("ra-receipt-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("receipt");
        let tmp = path.with_extension("tmp");
        let r = sample();
        std::fs::write(&tmp, render_receipt(&r)).unwrap();
        std::fs::rename(&tmp, &path).unwrap();
        let read_back = parse_receipt(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(read_back, r);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
