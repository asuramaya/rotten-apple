//! Guest-side USB key-bridge watcher (ruling 3f874cdb, decision 560d310b).
//!
//! dom0's `/etc/rotten-apple/usb-key-export.sh` keeps a plugged Yubico
//! master key exported WHEREVER it lands: busids renumber on every move
//! and every replug clears the usbip binding, so it remembers nothing and
//! just rediscovers fresh every ~3s. Before this watcher the guest had no
//! counterpart: dom0 re-exported within 3 seconds of any replug and the
//! guest never re-attached, so the import died and stayed dead until a
//! human ran `modprobe vhci-hcd` + `usbip attach` + `setfacl` by hand —
//! twice, the same night this was built. This is that counterpart,
//! copying dom0's discipline verbatim: rediscover fresh, remember
//! nothing, root-owned, always running.
//!
//! Logging: plain println!/eprintln! to stdout/stderr. The systemd unit
//! (crates/bootstrapper/src/autowire.rs) routes both into the journal —
//! already size-capped by journald, so this doesn't need a bespoke capped
//! writer of its own (that machinery — crates/bootstrapper's
//! state-log-cap.sh — exists for dom0's constrained 104 MiB state volume;
//! this daemon runs in the guest, on the guest's own disk, through the
//! logging path every other systemd service on that machine already
//! uses).
//!
//! TESTABILITY: the decision logic (`decide_pass_outcome`,
//! `classify_modprobe`) is PURE over already-gathered facts — no I/O, no
//! real usbip/modprobe/hardware needed. `run_watch_pass`/`modprobe_vhci_hcd`
//! are the thin shells that gather those facts for real and act on the
//! decision. Every error path has its own distinct, testable message.

use std::process::{Command, ExitCode, Output};
use std::time::Duration;

use crate::usbip_yubikey::{guest_sees_yubico, parse_exported_yubico_busids, DOM0_USBIP_HOST};

pub fn cmd_key_bridge(watch: bool, user: String) -> ExitCode {
    if !watch {
        eprintln!("key-bridge: nothing to do without --watch (no other mode yet)");
        return ExitCode::from(2);
    }
    match classify_modprobe(&run_modprobe_vhci_hcd()) {
        ModprobeOutcome::Loaded => println!("key-bridge: vhci-hcd loaded"),
        ModprobeOutcome::Failed(msg) => {
            // Not fatal: vhci-hcd may already be loaded (modprobe of an
            // already-loaded module still exits 0 on most systems, but
            // don't bet the daemon's life on that everywhere), and even
            // if it truly is missing, every attach attempt below fails on
            // its own and reports itself — no reason to exit a
            // long-running watcher over one startup hiccup.
            eprintln!("key-bridge: {msg}");
        }
    }
    println!("key-bridge: watching dom0 ({DOM0_USBIP_HOST}) for user={user}");
    loop {
        run_watch_pass(&user);
        std::thread::sleep(Duration::from_secs(3));
    }
}

// ---------------------------------------------------------------------------
// modprobe — capture and report, never `let _ =` (ruling 3f874cdb's whole
// point: the old code discarded exactly this and reported "check dmesg"
// for what was actually EPERM).

enum ModprobeOutcome {
    Loaded,
    Failed(String),
}

fn classify_modprobe(result: &Result<Output, String>) -> ModprobeOutcome {
    match result {
        Ok(out) if out.status.success() => ModprobeOutcome::Loaded,
        Ok(out) => ModprobeOutcome::Failed(format!(
            "modprobe vhci-hcd failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        )),
        Err(e) => ModprobeOutcome::Failed(format!("could not run modprobe: {e}")),
    }
}

fn run_modprobe_vhci_hcd() -> Result<Output, String> {
    Command::new("modprobe").arg("vhci-hcd").output().map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// The watch pass — pure decision over gathered facts, then a thin shell
// that gathers them for real and acts on the decision.

/// One pass's outcome. Each variant is exactly one of the distinct,
/// self-explaining messages this patch exists to produce.
#[derive(Debug, PartialEq, Eq)]
enum PassOutcome {
    /// Already attached (or never left) — nothing to do this pass.
    NoOp,
    /// `usbip list -r` itself could not run at all.
    ListFailed(String),
    /// Ran fine; dom0 has nothing Yubico exported right now. Deliberately
    /// silent at the call site (see run_watch_pass) — this is the common
    /// idle case at a 3s cadence, and logging it every pass is exactly
    /// the unbounded-noise shape tonight's log-cap work exists to stop,
    /// journal-capped or not.
    NothingExported,
    /// Attach succeeded and the guest can now see the key — apply the
    /// hidraw ACL.
    AttachedCleanly(Vec<String>),
    /// One or more `usbip attach` invocations reported their own failure.
    AttachCommandsFailed(Vec<(String, String)>),
    /// Every attach command reported success, but the device never
    /// actually enumerated in sysfs — the "attached but no device"
    /// symptom that used to read as "check dmesg" with nothing there.
    NeverEnumerated(Vec<String>),
}

/// Facts gathered for one pass, already-obtained so the decision itself
/// needs no I/O and is directly unit-testable.
struct PassFacts {
    already_visible: bool,
    list_result: Result<String, String>,
    attach_attempts: Vec<(String, Result<(), String>)>,
    visible_after_attach: bool,
}

fn decide_pass_outcome(facts: &PassFacts) -> PassOutcome {
    if facts.already_visible {
        return PassOutcome::NoOp;
    }
    let text = match &facts.list_result {
        Ok(t) => t,
        Err(e) => return PassOutcome::ListFailed(e.clone()),
    };
    let busids = parse_exported_yubico_busids(text);
    if busids.is_empty() {
        return PassOutcome::NothingExported;
    }
    let failed: Vec<(String, String)> = facts.attach_attempts.iter()
        .filter_map(|(b, r)| r.as_ref().err().map(|e| (b.clone(), e.clone())))
        .collect();
    if !failed.is_empty() {
        return PassOutcome::AttachCommandsFailed(failed);
    }
    if !facts.visible_after_attach {
        return PassOutcome::NeverEnumerated(busids);
    }
    PassOutcome::AttachedCleanly(busids)
}

fn run_watch_pass(user: &str) {
    let already_visible = guest_sees_yubico();
    let list_result = if already_visible {
        Ok(String::new()) // not consulted — decide_pass_outcome short-circuits on already_visible
    } else {
        Command::new("usbip")
            .args(["list", "-r", DOM0_USBIP_HOST])
            .output()
            .map(|out| String::from_utf8_lossy(&out.stdout).into_owned())
            .map_err(|e| e.to_string())
    };
    let busids = list_result.as_ref().map(|t| parse_exported_yubico_busids(t)).unwrap_or_default();
    let attach_attempts: Vec<(String, Result<(), String>)> = if already_visible {
        Vec::new()
    } else {
        busids.iter().map(|b| {
            let r = Command::new("usbip")
                .args(["attach", "-r", DOM0_USBIP_HOST, "-b", b])
                .output();
            let outcome = match r {
                Ok(out) if out.status.success() => Ok(()),
                Ok(out) => Err(String::from_utf8_lossy(&out.stderr).trim().to_string()),
                Err(e) => Err(e.to_string()),
            };
            (b.clone(), outcome)
        }).collect()
    };
    let visible_after_attach = if already_visible { true } else { guest_sees_yubico() };

    let facts = PassFacts { already_visible, list_result, attach_attempts, visible_after_attach };
    match decide_pass_outcome(&facts) {
        PassOutcome::NoOp | PassOutcome::NothingExported => {}
        PassOutcome::ListFailed(e) => eprintln!("key-bridge: could not run usbip list: {e}"),
        PassOutcome::AttachCommandsFailed(fails) => {
            for (b, e) in fails {
                eprintln!("key-bridge: attach {b} failed: {e}");
            }
        }
        PassOutcome::NeverEnumerated(busids) => eprintln!(
            "key-bridge: attached {} but no Yubico device enumerated — \
             check dmesg for vhci_hcd errors",
            busids.join(", ")
        ),
        PassOutcome::AttachedCleanly(busids) => {
            println!("key-bridge: attached {} — re-applying hidraw ACL for {user}",
                      busids.join(", "));
            grant_hidraw_to_user(user);
        }
    }
}

/// One `setfacl` attempt's outcome, in a form that names the failing
/// node and carries the command's own stderr — Ra XXXI, 2026-07-22: a
/// silently discarded (`let _ =`) setfacl failure here is THE bug this
/// whole patch exists to stop reproducing. A watcher that silently fails
/// to grant is a watcher that lies about having done its job.
fn classify_setfacl(path: &std::path::Path, result: &Result<Output, String>) -> Option<String> {
    match result {
        Ok(out) if out.status.success() => None,
        Ok(out) => Some(format!(
            "setfacl on {} failed: {}",
            path.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        )),
        Err(e) => Some(format!("could not run setfacl on {}: {e}", path.display())),
    }
}

/// FIDO access for the human: logind grants uaccess only to graphical
/// seats, and the operator's session may be a console — ACL the hidraw
/// nodes to the configured user. Re-applied after EVERY successful
/// attach, not once at install: the /dev/hidrawN node is created FRESH
/// each time, so the ACL never survives a replug (the exact bug behind
/// tonight's "seal -n 4: device not found" with the key sitting there
/// enumerated).
fn grant_hidraw_to_user(user: &str) {
    let Ok(rd) = std::fs::read_dir("/dev") else {
        eprintln!("key-bridge: could not list /dev to apply the hidraw ACL");
        return;
    };
    for e in rd.flatten() {
        if e.file_name().to_string_lossy().starts_with("hidraw") {
            let result = Command::new("setfacl")
                .arg("-m")
                .arg(format!("u:{user}:rw"))
                .arg(e.path())
                .output()
                .map_err(|err| err.to_string());
            if let Some(msg) = classify_setfacl(&e.path(), &result) {
                eprintln!("key-bridge: {msg}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    fn status(code: i32) -> std::process::ExitStatus {
        std::process::ExitStatus::from_raw(code)
    }
    fn output(code: i32, stderr: &str) -> Output {
        Output { status: status(code), stdout: Vec::new(), stderr: stderr.as_bytes().to_vec() }
    }

    #[test]
    fn modprobe_success_reports_loaded() {
        assert!(matches!(classify_modprobe(&Ok(output(0, ""))), ModprobeOutcome::Loaded));
    }

    #[test]
    fn modprobe_eperm_names_itself_not_check_dmesg() {
        // The exact bug this patch deletes: submit.rs's `let _ =` turned a
        // real EPERM into total silence. The message must say WHY.
        let out = output(1, "modprobe: ERROR: could not insert 'vhci_hcd': Operation not permitted");
        let ModprobeOutcome::Failed(msg) = classify_modprobe(&Ok(out)) else {
            panic!("expected Failed");
        };
        assert!(msg.contains("Operation not permitted"), "{msg}");
        assert!(!msg.to_lowercase().contains("check dmesg"), "{msg}");
    }

    #[test]
    fn modprobe_spawn_failure_is_distinct_from_a_bad_exit() {
        let ModprobeOutcome::Failed(msg) =
            classify_modprobe(&Err("No such file or directory (os error 2)".to_string()))
        else { panic!("expected Failed") };
        assert!(msg.contains("could not run modprobe"), "{msg}");
    }

    #[test]
    fn setfacl_success_is_silent() {
        assert_eq!(classify_setfacl(std::path::Path::new("/dev/hidraw0"), &Ok(output(0, ""))), None);
    }

    #[test]
    fn setfacl_failure_names_the_node_and_carries_stderr() {
        // The exact bug this task exists to stop: a `let _ =` here once
        // let a bad ACL grant vanish with no trace anywhere.
        let out = output(1, "setfacl: /dev/hidraw3: Operation not permitted");
        let msg = classify_setfacl(std::path::Path::new("/dev/hidraw3"), &Ok(out))
            .expect("a failed setfacl must produce a message");
        assert!(msg.contains("/dev/hidraw3"), "{msg}");
        assert!(msg.contains("Operation not permitted"), "{msg}");
    }

    #[test]
    fn setfacl_spawn_failure_is_distinct_from_a_bad_exit() {
        let msg = classify_setfacl(
            std::path::Path::new("/dev/hidraw0"),
            &Err("No such file or directory (os error 2)".to_string()),
        ).expect("a spawn failure must produce a message");
        assert!(msg.contains("could not run setfacl"), "{msg}");
    }

    fn facts(already_visible: bool, list: Result<&str, &str>,
              attach: &[(&str, Result<(), &str>)], visible_after: bool) -> PassFacts {
        PassFacts {
            already_visible,
            list_result: list.map(str::to_string).map_err(str::to_string),
            attach_attempts: attach.iter()
                .map(|(b, r)| ((*b).to_string(), r.map_err(|e| e.to_string())))
                .collect(),
            visible_after_attach: visible_after,
        }
    }

    #[test]
    fn already_visible_is_a_clean_noop() {
        let f = facts(true, Ok(""), &[], true);
        assert_eq!(decide_pass_outcome(&f), PassOutcome::NoOp);
    }

    #[test]
    fn list_command_failure_is_its_own_distinct_message() {
        let f = facts(false, Err("No such file or directory (os error 2)"), &[], false);
        assert_eq!(
            decide_pass_outcome(&f),
            PassOutcome::ListFailed("No such file or directory (os error 2)".to_string())
        );
    }

    #[test]
    fn nothing_exported_is_its_own_case() {
        // "Is a key plugged in?" — dom0 ran fine, just has nothing for us.
        let f = facts(false, Ok("Exportable USB devices\n======================\n"), &[], false);
        assert_eq!(decide_pass_outcome(&f), PassOutcome::NothingExported);
    }

    #[test]
    fn attach_command_failure_surfaces_usbips_own_stderr() {
        let list = "        1-3: Yubico.com : YubiKey (1050:0402)\n";
        let f = facts(false, Ok(list),
                       &[("1-3", Err("usbip: error: could not connect to 10.42.0.1:3240"))],
                       false);
        assert_eq!(
            decide_pass_outcome(&f),
            PassOutcome::AttachCommandsFailed(vec![
                ("1-3".to_string(), "usbip: error: could not connect to 10.42.0.1:3240".to_string())
            ])
        );
    }

    #[test]
    fn attach_reports_success_but_device_never_enumerates() {
        // The exact symptom that used to read "check dmesg" with nothing
        // there: usbip attach exits 0, but the device isn't in sysfs.
        let list = "        1-3: Yubico.com : YubiKey (1050:0402)\n";
        let f = facts(false, Ok(list), &[("1-3", Ok(()))], false);
        assert_eq!(
            decide_pass_outcome(&f),
            PassOutcome::NeverEnumerated(vec!["1-3".to_string()])
        );
    }

    #[test]
    fn clean_attach_is_reported_with_its_busids() {
        let list = "        1-3: Yubico.com : YubiKey (1050:0402)\n";
        let f = facts(false, Ok(list), &[("1-3", Ok(()))], true);
        assert_eq!(
            decide_pass_outcome(&f),
            PassOutcome::AttachedCleanly(vec!["1-3".to_string()])
        );
    }

    #[test]
    fn a_moved_key_with_a_different_busid_still_attaches_cleanly() {
        // Ties to the parser's own moved-key test — the watcher's own
        // decision logic must not care WHICH busid it got, only that it
        // matches what usbip list -r just said and that it worked.
        let list = "        4-2.1: Yubico.com : YubiKey OTP+FIDO+CCID (1050:0407)\n";
        let f = facts(false, Ok(list), &[("4-2.1", Ok(()))], true);
        assert_eq!(
            decide_pass_outcome(&f),
            PassOutcome::AttachedCleanly(vec!["4-2.1".to_string()])
        );
    }
}
