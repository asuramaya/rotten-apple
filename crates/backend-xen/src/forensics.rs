//! Make a failed `libxl_domain_create_new` explain itself.
//!
//! Three guest-create attempts on metal (2026-07-11, -12, -13) all died the
//! same way: `libxl error code 6 (rc=-6)` — ERROR_INVAL, with **nothing on
//! stderr**, nothing in the logs, and no indication of which field libxl
//! objected to. Each time we diagnosed by reading code, found a real bug
//! (pygrub with no python; a by-id path in a udev-less dom0), fixed it,
//! rebuilt, rebooted — and got the identical silent -6 back.
//!
//! That is the actual defect, and it is not in the config: **we cannot see
//! what libxl sees.** A one-line rc is not a diagnosis, and inspection-based
//! debugging across a reboot cycle costs an hour per guess. So before
//! guessing a fourth time, make the failure self-describing.
//!
//! On failure we write, to dom0's state volume (which now survives the boot
//! — see thin_dom0_esp_state):
//!
//!   * `libxl_error_to_string(rc)` — the symbolic name, not just the integer.
//!   * **`libxl_domain_config_to_json()`** — libxl's OWN serialization of the
//!     exact struct we handed it, every field including the ones libxl
//!     defaulted. This is the decisive artifact: it is the difference between
//!     "libxl said INVAL" and "libxl was handed `type: invalid`".
//!   * the `DomainConfigPlan` we built it from, so intent and materialization
//!     can be compared side by side.
//!
//! Written with a direct file write, NOT through stderr. libxl's xtl logger
//! goes to stderr and the cockpit TUI owns that terminal; we already route it
//! to a file, but a report that depends on stdio buffering surviving a TUI is
//! a report that can be empty exactly when you need it. This one cannot.
//!
//! Logging must never change the outcome: every failure here is swallowed.

use crate::config::DomainConfigPlan;
use crate::sys;
use std::ffi::CStr;
use std::io::Write;
use std::path::PathBuf;

/// Where the report lands. dom0's state volume when it is mounted (the ESP's
/// state.img), else /tmp — a dev box has no state volume and must not fail.
fn report_path(guest: &str) -> PathBuf {
    let dir = PathBuf::from("/var/lib/rotten-apple/log");
    if dir.is_dir() {
        return dir.join(format!("guest-create-{guest}.log"));
    }
    std::env::temp_dir().join(format!("rotten-apple-guest-create-{guest}.log"))
}

/// libxl's symbolic name for a return code (`ERROR_INVAL`, not `-6`).
///
/// SAFETY: `libxl_error_to_string` returns a pointer to a static string table
/// or NULL for an unknown code; we never free it.
pub fn error_name(rc: i32) -> String {
    // libxl_error's values are negative (ERROR_INVAL = -6). Pass rc straight
    // through — abs()ing it first yields a code libxl has never heard of, and
    // libxl_error_to_string dutifully returns NULL, which is how the first
    // report on metal managed to say "<unknown libxl error -6>" about the
    // single most common libxl error there is.
    let code = sys::libxl_error(rc);
    let p = unsafe { sys::libxl_error_to_string(code) };
    if p.is_null() {
        return format!("<unknown libxl error {rc}>");
    }
    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}

/// libxl's own JSON serialization of the domain config — the exact struct it
/// is about to validate, with every default it has already filled in.
///
/// SAFETY: `ctx` must be a live `libxl_ctx` and `dc` a fully-initialized
/// `libxl_domain_config`. libxl mallocs the string; we free it.
pub unsafe fn config_to_json(
    ctx: *mut sys::libxl_ctx,
    dc: *mut sys::libxl_domain_config,
) -> Option<String> {
    let p = unsafe { sys::libxl_domain_config_to_json(ctx, dc) };
    if p.is_null() {
        return None;
    }
    let s = unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned();
    unsafe { libc::free(p as *mut libc::c_void) };
    Some(s)
}

/// A successful create retracts the failure report: the file's contract is
/// "the LAST attempt at this guest failed, and here is why". Without this,
/// a report from an earlier boot outlives the bug it described, and the
/// forensics script announces a failure the machine no longer has.
/// Never fails the caller; missing file is the common case.
pub fn clear_create_failure(guest: &str) {
    let _ = std::fs::remove_file(report_path(guest));
}

/// Write the full failure report. Never fails the caller.
pub fn dump_create_failure(
    guest: &str,
    rc: i32,
    plan: &DomainConfigPlan,
    config_json: Option<&str>,
) {
    let path = report_path(guest);
    let _ = (|| -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut f = std::fs::File::create(&path)?;
        writeln!(f, "=== rotten-apple: libxl_domain_create_new FAILED ===")?;
        writeln!(f, "guest : {guest}")?;
        writeln!(f, "rc    : {rc}  ({})", error_name(rc))?;
        writeln!(f)?;
        writeln!(f, "--- the config libxl actually saw (its own JSON) ---")?;
        match config_json {
            Some(j) => writeln!(f, "{j}")?,
            None => writeln!(f, "<libxl_domain_config_to_json returned NULL>")?,
        }
        writeln!(f)?;
        writeln!(f, "--- the plan we built it from (our intent) ---")?;
        writeln!(f, "{plan:#?}")?;

        // fsync, then sync the world. This report exists to survive a boot
        // that ends badly, and a ThinDom0 that has just failed its only job
        // is exactly the machine an operator power-cycles. A report still
        // sitting in the page cache when the power drops is a report that was
        // never written — and it would cost another reboot cycle to learn
        // that, which is the whole cost this file exists to avoid.
        f.sync_all()?;
        Ok(())
    })();
    // SAFETY: sync(2) takes no arguments and cannot fail. Flushes the ext4
    // journal inside state.img AND the vfat write of the image file itself.
    unsafe { libc::sync() };

    // Also to stderr, which the cockpit routes to a file on the same volume.
    // Belt and braces: if one path is empty the other still speaks.
    eprintln!(
        "create_guest {guest}: libxl_domain_create_new rc={rc} ({}) — full \
         config + plan written to {}",
        error_name(rc), path.display());
    let _ = std::io::stderr().flush();
    unsafe { libc::sync() };
}
