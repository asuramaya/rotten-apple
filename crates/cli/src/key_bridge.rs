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

use std::path::Path;
use std::process::{Command, ExitCode, Output};
use std::time::{Duration, Instant};

use crate::usbip_yubikey::{guest_sees_yubico, parse_exported_yubico_busids, DOM0_USBIP_HOST};

pub fn cmd_key_bridge(watch: bool, gate: bool, timeout_secs: u64, user: String) -> ExitCode {
    if gate {
        return run_login_gate(&user, Duration::from_secs(timeout_secs));
    }
    if !watch {
        eprintln!("key-bridge: nothing to do without --watch or --gate");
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
// Login gate (ruling eb9e6e03)
//
// This machine's PAM is HARDWARE-KEY-ONLY at the graphical login:
// /etc/pam.d/gdm-password is `pam_u2f.so cue` (sufficient) then
// `pam_deny.so` (requisite), with `@include common-auth` REMOVED — a typed
// password never reaches a password-checking module. On bare metal that is
// fine: the YubiKey sits on USB and pam_u2f reads it directly.
//
// Under ThinDom0 it is a LOCKOUT waiting to happen. dom0 owns all USB, so
// the guest has no key until the watcher above usbip-imports it — and the
// watcher is `Type=simple` (systemd calls it started at exec, not at
// attach), waits on `network-online.target` (usbip is a NETWORK import from
// dom0), and is ordered against NOTHING on the display-manager side. So the
// greeter can appear before the key exists, pam_u2f fails, pam_deny denies,
// and there is no password to fall back to.
//
// This gate is what display-manager.service waits behind. Two properties
// matter more than speed:
//
//   FAIL OPEN. It exits 0 on EVERY path, including timeout. A gate that
//   can block boot forever is a worse bug than the race it fixes — the
//   operator must always reach a greeter, even a greeter that cannot yet
//   authenticate them, because from there they can still reboot and pick
//   the bare-metal entry.
//
//   COST NOTHING ON BARE METAL. dom0's guest and the operator's bare-metal
//   Ubuntu are ONE filesystem with two boot paths, so this same unit runs
//   on both. Under no hypervisor there is nothing to wait for and it
//   returns immediately rather than delaying a normal boot by its timeout.

/// What the guest's OWN login stack actually requires, derived by reading
/// it — never assumed, never hardcoded (operator, 2026-08-16: "ra has to
/// support whatever configuration the lifted guest already has, it has to
/// just work and match"). This is the same law as
/// config-is-derived-machine-state (ruling 2103335a) applied to auth: the
/// guest's config is the INPUT, and rotten-apple adapts to it.
///
/// Derived at RUNTIME, every boot, not once at lift. The operator added
/// FIDO on 2026-08-05, long after the last lift — a lift-time-only answer
/// would have been stale exactly when it mattered.
#[derive(Debug, PartialEq, Eq)]
pub enum LoginAuthShape {
    /// A hardware key is MANDATORY: pam_u2f with no password path behind
    /// it. If the key is missing at the greeter, nobody gets in.
    HardwareKeyRequired,
    /// pam_u2f sits alongside a password path — the key is a convenience,
    /// and its absence is survivable.
    HardwareKeyOptional,
    /// No pam_u2f at all. Nothing here depends on the bridge.
    NoHardwareKey,
}

/// Classify a `/etc/pam.d/<service>` auth stack. Pure over the file's
/// text so it is testable without a PAM stack.
///
/// Comments are stripped FIRST and that is load-bearing, not tidiness:
/// this machine's own hardened config carries prose explaining that
/// `@include common-auth` was removed, and a naive substring search would
/// read that explanation as the very thing it says is absent.
pub fn classify_login_auth(pam_text: &str) -> LoginAuthShape {
    let live: Vec<&str> = pam_text
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        .collect();
    let has_u2f = live.iter().any(|l| l.contains("pam_u2f"));
    // A password path is either the shared stack or pam_unix directly.
    let has_password = live.iter().any(|l| l.contains("common-auth") || l.contains("pam_unix"));
    match (has_u2f, has_password) {
        (true, false) => LoginAuthShape::HardwareKeyRequired,
        (true, true) => LoginAuthShape::HardwareKeyOptional,
        (false, _) => LoginAuthShape::NoHardwareKey,
    }
}

/// Read the guest's graphical-login PAM stack. Missing file → treat as
/// "no hardware key": a gate that blocks boot because it could not find a
/// config file would be the fail-closed behaviour this whole design
/// rejects.
fn login_auth_shape(pam_path: &Path) -> LoginAuthShape {
    match std::fs::read_to_string(pam_path) {
        Ok(t) => classify_login_auth(&t),
        Err(_) => LoginAuthShape::NoHardwareKey,
    }
}

/// Where the gate stopped, and why. Pure — `message()` is the whole
/// user-facing surface, so a successor changing the wording changes it in
/// one place and the tests catch a regression in the reasoning, not just
/// the prose.
#[derive(Debug, PartialEq, Eq)]
pub enum GateOutcome {
    /// No hypervisor under us: the key is on real USB or it is not, and
    /// either way no bridge can change that. Not a failure.
    NotUnderXen,
    /// Under Xen, but this guest's login does not depend on the key — so
    /// there is nothing to hold the greeter for.
    LoginDoesNotNeedKey(LoginAuthShape),
    /// The key is visible in this guest. The greeter may proceed.
    KeyPresent { waited_ms: u128 },
    /// Gave up waiting. The greeter proceeds ANYWAY (fail-open) — see the
    /// module comment above for why that is deliberate.
    TimedOut { waited_ms: u128 },
}

impl GateOutcome {
    pub fn message(&self) -> String {
        match self {
            Self::NotUnderXen => "key-bridge gate: not running under Xen — \
                 the YubiKey is on real USB (or absent); nothing to wait for".into(),
            Self::LoginDoesNotNeedKey(shape) => format!(
                "key-bridge gate: this guest's graphical login does not require a \
                 hardware key ({shape:?}) — releasing the login screen immediately"),
            Self::KeyPresent { waited_ms } =>
                format!("key-bridge gate: YubiKey visible after {waited_ms} ms — \
                         releasing the login screen"),
            Self::TimedOut { waited_ms } => format!(
                "key-bridge gate: NO YubiKey after {waited_ms} ms — releasing the \
                 login screen anyway (fail-open). The graphical login is \
                 hardware-key-only and WILL refuse you. Check dom0's \
                 usb-key-export.sh and `journalctl -u rotten-apple-key-bridge`; \
                 to get in now, reboot and choose the bare-metal Ubuntu entry, \
                 where the key is on real USB."),
        }
    }
}

/// systemd's own pointer at whichever display manager is actually in use.
/// A symlink, so resolving it names the real unit (`gdm.service`,
/// `sddm.service`, `lightdm.service`, ...).
const DISPLAY_MANAGER_LINK: &str = "/etc/systemd/system/display-manager.service";

/// PAM service names to try for a display manager unit, most specific
/// first. DERIVED from the unit name rather than matched against a table
/// of distros: the operator's rule is that rotten-apple adapts to the
/// machine it finds (ruling 66f27c9d), and a hardcoded distro matrix is
/// exactly what that rule forbids.
///
/// The shapes in the wild: GNOME splits auth into `gdm-password`, SDDM
/// uses a bare `sddm`, LightDM uses `lightdm` for auth and
/// `lightdm-greeter` for the greeter's own session. Ubuntu also names the
/// UNIT `gdm3` while the PAM files stay `gdm-*`, so a digit-stripped
/// variant is tried too — that mismatch is real and would otherwise make
/// this silently find nothing on the most common distro of all.
pub fn greeter_pam_candidates(dm_unit: &str) -> Vec<String> {
    let base = dm_unit.trim_end_matches(".service");
    let mut names = vec![base.to_string()];
    let undigited = base.trim_end_matches(|c: char| c.is_ascii_digit());
    if undigited != base && !undigited.is_empty() {
        names.push(undigited.to_string());
    }
    names.iter()
        .flat_map(|n| [format!("{n}-password"), n.clone(), format!("{n}-greeter")])
        .collect()
}

/// Find the PAM stack the graphical login actually authenticates against.
/// Parametrized on both paths so the resolution is testable without a
/// display manager.
pub fn resolve_greeter_pam(dm_link: &Path, pam_dir: &Path) -> Option<std::path::PathBuf> {
    let unit = std::fs::read_link(dm_link).ok()?;
    let unit = unit.file_name()?.to_string_lossy().to_string();
    greeter_pam_candidates(&unit)
        .into_iter()
        .map(|n| pam_dir.join(n))
        .find(|p| p.exists())
}

/// Is a hypervisor under us? Parametrized on the marker directory so the
/// decision is testable without a hypervisor — `/proc/xen` exists in a Xen
/// guest (PV, PVH and HVM-with-PV-drivers alike) and nowhere else.
pub fn under_xen(marker: &Path) -> bool {
    marker.exists()
}

/// Block until the bridged key is visible, or `timeout` elapses. Always
/// exits 0; see the module comment.
fn run_login_gate(user: &str, timeout: Duration) -> ExitCode {
    let pam = resolve_greeter_pam(Path::new(DISPLAY_MANAGER_LINK), Path::new("/etc/pam.d"));
    let shape = match &pam {
        Some(p) => login_auth_shape(p),
        // No display manager at all (a headless guest), or one we could not
        // resolve. Nothing graphical to hold, so do not hold anything.
        None => LoginAuthShape::NoHardwareKey,
    };
    let outcome = if !under_xen(Path::new("/proc/xen")) {
        GateOutcome::NotUnderXen
    } else if shape != LoginAuthShape::HardwareKeyRequired {
        // The guest's own config is the authority. If its login does not
        // hang on the key, holding the greeter for one would be rotten-apple
        // imposing a policy the guest never asked for.
        GateOutcome::LoginDoesNotNeedKey(shape)
    } else {
        // Same modprobe as the watcher: the gate may well win the race to
        // start, and a missing vhci-hcd would make every attach below fail.
        if let ModprobeOutcome::Failed(msg) = classify_modprobe(&run_modprobe_vhci_hcd()) {
            eprintln!("key-bridge gate: {msg}");
        }
        println!("key-bridge gate: {} requires a hardware key; waiting up to {}s for dom0 \
                  ({DOM0_USBIP_HOST}) to hand over the YubiKey",
                 pam.as_ref().map_or_else(|| "the login".into(), |p| p.display().to_string()),
                 timeout.as_secs());
        let started = Instant::now();
        loop {
            // Drive the SAME pass the watcher runs rather than merely
            // observing: at this point in boot the watcher may not have had
            // its first pass yet, and duplicating "attach" logic here is how
            // two implementations drift apart.
            run_watch_pass(user);
            if guest_sees_yubico() {
                break GateOutcome::KeyPresent { waited_ms: started.elapsed().as_millis() };
            }
            if started.elapsed() >= timeout {
                break GateOutcome::TimedOut { waited_ms: started.elapsed().as_millis() };
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    };
    match outcome {
        GateOutcome::TimedOut { .. } => eprintln!("{}", outcome.message()),
        _ => println!("{}", outcome.message()),
    }
    ExitCode::SUCCESS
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
mod gate_tests {
    use super::*;

    #[test]
    fn under_xen_is_a_reading_of_the_marker_not_an_assumption() {
        // /proc/xen exists in a Xen guest and nowhere else. Both arms
        // matter: the false arm is what keeps this gate free on the
        // operator's bare-metal boots, since one filesystem serves both.
        assert!(under_xen(Path::new("/proc")), "an existing dir reads as present");
        assert!(!under_xen(Path::new("/proc/definitely-not-xen-marker")),
                "a missing marker must read as bare metal, never as Xen");
    }

    #[test]
    fn bare_metal_says_there_is_nothing_to_wait_for() {
        let m = GateOutcome::NotUnderXen.message();
        assert!(m.contains("not running under Xen"), "{m}");
        assert!(m.contains("nothing to wait for"), "{m}");
    }

    #[test]
    fn success_reports_how_long_it_actually_waited() {
        // The duration is the diagnostic: a gate that "worked" after 30s
        // is telling you the bridge is nearly losing the race, which a
        // bare "ok" would hide.
        let m = GateOutcome::KeyPresent { waited_ms: 1234 }.message();
        assert!(m.contains("1234 ms"), "{m}");
        assert!(m.contains("releasing the login screen"), "{m}");
    }

    #[test]
    fn timeout_names_the_consequence_and_the_way_back_in() {
        // This message is read by someone who is about to be refused by
        // their own login screen. It must say so plainly and name the
        // door that still works, or it is just noise in a journal nobody
        // can reach.
        let m = GateOutcome::TimedOut { waited_ms: 45000 }.message();
        assert!(m.contains("NO YubiKey"), "{m}");
        assert!(m.contains("fail-open"), "must say the greeter proceeds anyway: {m}");
        assert!(m.contains("WILL refuse you"), "must not soften the consequence: {m}");
        assert!(m.contains("bare-metal Ubuntu entry"), "must name the rescue path: {m}");
        assert!(m.contains("journalctl -u rotten-apple-key-bridge"), "must name where to look: {m}");
    }

    #[test]
    fn the_operators_real_hardened_stack_reads_as_key_required() {
        // Verbatim from this machine's /etc/pam.d/gdm-password, 2026-08-16.
        let real = "\
auth    requisite       pam_nologin.so
auth\trequired\tpam_succeed_if.so user != root quiet_success
auth       sufficient   pam_u2f.so cue
auth       requisite    pam_deny.so
auth    optional        pam_gnome_keyring.so
@include common-account
";
        assert_eq!(classify_login_auth(real), LoginAuthShape::HardwareKeyRequired);
    }

    #[test]
    fn a_comment_mentioning_common_auth_does_not_fake_a_password_path() {
        // THE TRAP. This machine's own hardening carries prose explaining
        // that `@include common-auth` was REMOVED. A naive substring search
        // reads that explanation as the very thing it says is absent, and
        // the gate then decides the login is survivable without the key —
        // silently reintroducing the lockout it exists to prevent.
        let commented = "\
# /etc/pam.d/gdm-password has no `@include common-auth`, its auth stack is
# `pam_u2f.so cue` (sufficient) then `pam_deny.so`, so a typed password
# never reaches pam_unix.so at all.
auth       sufficient   pam_u2f.so cue
auth       requisite    pam_deny.so
";
        assert_eq!(classify_login_auth(commented), LoginAuthShape::HardwareKeyRequired,
                   "commented-out prose must never count as a live password path");
    }

    #[test]
    fn a_trailing_comment_on_a_live_line_is_stripped_too() {
        let inline = "auth sufficient pam_u2f.so cue   # not common-auth, just a note\n\
                      auth requisite  pam_deny.so\n";
        assert_eq!(classify_login_auth(inline), LoginAuthShape::HardwareKeyRequired);
    }

    #[test]
    fn a_stock_ubuntu_stack_needs_no_gate() {
        let stock = "auth requisite pam_nologin.so\n@include common-auth\n";
        assert_eq!(classify_login_auth(stock), LoginAuthShape::NoHardwareKey);
    }

    #[test]
    fn key_plus_password_is_optional_not_required() {
        let both = "auth sufficient pam_u2f.so cue\n@include common-auth\n";
        assert_eq!(classify_login_auth(both), LoginAuthShape::HardwareKeyOptional);
    }

    #[test]
    fn greeter_pam_is_derived_from_the_unit_not_a_distro_table() {
        // GNOME on Ubuntu: the UNIT is gdm3 but the PAM files are gdm-*.
        // If the digit-stripped variant is missing from the candidates,
        // this finds nothing on the single most common distro there is.
        let c = greeter_pam_candidates("gdm3.service");
        assert!(c.contains(&"gdm3-password".to_string()), "{c:?}");
        assert!(c.contains(&"gdm-password".to_string()),
                "gdm3 unit must still try the gdm-* PAM names: {c:?}");

        // SDDM authenticates against a bare `sddm`.
        assert!(greeter_pam_candidates("sddm.service").contains(&"sddm".to_string()));
        // LightDM has both; `lightdm` is the auth stack, `-greeter` the
        // greeter's own session, so the auth one must be tried first.
        let l = greeter_pam_candidates("lightdm.service");
        let auth = l.iter().position(|n| n == "lightdm").unwrap();
        let greeter = l.iter().position(|n| n == "lightdm-greeter").unwrap();
        assert!(auth < greeter, "the auth stack must be preferred over the greeter's: {l:?}");
    }

    #[test]
    fn resolution_picks_the_first_candidate_that_actually_exists() {
        let d = std::env::temp_dir().join(format!("ra-pam-test-{}", std::process::id()));
        let pam = d.join("pam.d");
        std::fs::create_dir_all(&pam).unwrap();
        // Only the bare `sddm` exists, as on a real KDE install.
        std::fs::write(pam.join("sddm"), "auth sufficient pam_u2f.so\nauth requisite pam_deny.so\n").unwrap();
        let link = d.join("display-manager.service");
        std::os::unix::fs::symlink("/usr/lib/systemd/system/sddm.service", &link).unwrap();

        let found = resolve_greeter_pam(&link, &pam).expect("must resolve sddm");
        assert_eq!(found, pam.join("sddm"));
        assert_eq!(login_auth_shape(&found), LoginAuthShape::HardwareKeyRequired,
                   "a KDE stranger with a key-only SDDM must get the gate too");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn a_headless_guest_with_no_display_manager_resolves_to_nothing() {
        let missing = Path::new("/etc/systemd/system/definitely-no-such-dm.service");
        assert!(resolve_greeter_pam(missing, Path::new("/etc/pam.d")).is_none());
    }

    #[test]
    fn this_machine_resolves_to_its_real_greeter_stack() {
        // Live check: whatever display manager is installed here, the
        // resolution must find a PAM file that exists. Skips cleanly on a
        // machine with no display manager rather than failing.
        let link = Path::new(DISPLAY_MANAGER_LINK);
        if !link.exists() { return; }
        let found = resolve_greeter_pam(link, Path::new("/etc/pam.d"));
        assert!(found.is_some(), "a display manager is installed but no PAM stack resolved");
        println!("\n  live greeter PAM: {:?} -> {:?}\n", found, found.as_deref().map(login_auth_shape));
    }

    #[test]
    fn a_missing_pam_file_never_blocks_the_greeter() {
        // Fail-open all the way down: if we cannot read the guest's config
        // we must not hold its login screen hostage to our own confusion.
        assert_eq!(login_auth_shape(Path::new("/etc/pam.d/definitely-not-a-service")),
                   LoginAuthShape::NoHardwareKey);
    }

    #[test]
    fn every_outcome_is_distinguishable() {
        let all = [
            GateOutcome::NotUnderXen,
            GateOutcome::LoginDoesNotNeedKey(LoginAuthShape::NoHardwareKey),
            GateOutcome::KeyPresent { waited_ms: 1 },
            GateOutcome::TimedOut { waited_ms: 1 },
        ];
        for (i, a) in all.iter().enumerate() {
            for (j, b) in all.iter().enumerate() {
                assert_eq!(i == j, a == b, "outcomes must not collide: {a:?} vs {b:?}");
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
