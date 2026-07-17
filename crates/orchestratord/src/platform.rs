//! Platform power authority — the placement-actuator half of the
//! phanspeed/rotten-apple split (#12, docs/ECORE-POWER.md).
//!
//! phanspeed is the power-state ORACLE; rotten-apple is the ACTUATOR. One
//! writer per knob: we READ phanspeed's status file and the kernel's
//! `/sys/class/power_supply`, and we never write either. This module gives
//! the control plane a single [`PowerView`] and the create-time GPU policy.
//!
//! ## The create gate
//! A passthrough GPU (VFIO) cannot be runtime-suspended from dom0, and
//! phanspeed measured the cost of one running on battery: +8.5 W with the
//! whole package pinned at PC2. So rotten-apple REFUSES to create a
//! passthrough-GPU instance while on battery (phanspeed's rule, adopted
//! verbatim). A create already running is honored — only the create is
//! gated; unplugging AC never kills a live lease.
//!
//! ## Source precedence
//! Prefer phanspeed's `/run/phanspeed/status.json` when it is present and
//! FRESH; fall back to a direct `/sys/class/power_supply` read otherwise, so
//! the gate enforces even before phanspeed's daemon lives in dom0. The
//! fallback fails OPEN (unknown ⇒ AC ⇒ create allowed): only a *confirmed*
//! battery blocks a create.

use std::path::Path;

use rotten_apple_detect::PowerState;
use serde::Deserialize;

/// phanspeed's world-readable status contract (`/run/phanspeed/status.json`),
/// rewritten every ~3s. We deserialize only the fields our policy consumes;
/// `#[serde(default)]` keeps us forward-compatible as phanspeed grows it.
pub const PHANSPEED_STATUS: &str = "/run/phanspeed/status.json";

#[derive(Debug, Clone, Deserialize, Default)]
pub struct PhanspeedStatus {
    #[serde(default)]
    pub on_battery: bool,
    #[serde(default)]
    pub mission: String,
    #[serde(default)]
    pub intensity: u8,
    /// Negotiated wall-power ceiling in watts (survives the Dell EC's
    /// shifted-PDO firmware bug). Informational for now; the placement
    /// policy will consume it when cpupool migration lands on metal.
    #[serde(default)]
    pub budget_w: Option<f64>,
    /// Monotonic staleness marker rotten-apple asked phanspeed to add (msg
    /// 594): lets us tell a live oracle from a hung one. Optional until the
    /// field ships on their side.
    #[serde(default)]
    pub seq: Option<u64>,
    #[serde(default)]
    pub written_at: Option<u64>,
}

/// Where the power reading came from — surfaced in the refusal message so a
/// blocked create says WHY and WHO said so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerSource {
    /// phanspeed's oracle file.
    Phanspeed,
    /// Direct `/sys/class/power_supply` (phanspeed absent/unreadable).
    Sysfs,
}

/// The unified power reading the control plane acts on.
#[derive(Debug, Clone)]
pub struct PowerView {
    pub on_battery: bool,
    pub source: PowerSource,
    /// Present only when the reading came from phanspeed.
    pub phanspeed: Option<PhanspeedStatus>,
}

impl PowerView {
    /// Read the real host: phanspeed's file if present, else sysfs.
    pub fn probe() -> Self {
        Self::probe_from(Path::new(PHANSPEED_STATUS), PowerState::probe)
    }

    /// Testable core: read `phanspeed_path`, falling back to `sysfs` (a
    /// closure so tests inject a fixture PowerState without a real tree).
    pub fn probe_from(phanspeed_path: &Path, sysfs: impl FnOnce() -> PowerState) -> Self {
        if let Some(status) = read_phanspeed(phanspeed_path) {
            return PowerView {
                on_battery: status.on_battery,
                source: PowerSource::Phanspeed,
                phanspeed: Some(status),
            };
        }
        PowerView {
            on_battery: sysfs().on_battery,
            source: PowerSource::Sysfs,
            phanspeed: None,
        }
    }
}

/// Parse phanspeed's status file. `None` on absence or malformed JSON — the
/// caller then falls back to sysfs. (Malformed ⇒ treat as absent, not as a
/// hard error: a half-written file must never crash a create.)
pub fn read_phanspeed(path: &Path) -> Option<PhanspeedStatus> {
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

/// The create-time GPU policy, pure and total. Returns `Some(reason)` when a
/// create must be REFUSED — a passthrough-GPU instance requested while on
/// battery — and `None` when it may proceed. `gpu_mode` is `profile.gpu.mode`.
pub fn gpu_create_refusal(gpu_mode: &str, view: &PowerView) -> Option<String> {
    if gpu_mode == "passthrough" && view.on_battery {
        let who = match view.source {
            PowerSource::Phanspeed => "phanspeed reports on battery",
            PowerSource::Sysfs => "on battery (no AC online in /sys/class/power_supply)",
        };
        return Some(format!(
            "refusing to create a passthrough-GPU instance on battery — {who}. \
             A passthrough GPU can't be runtime-suspended from dom0 (measured \
             +8.5W, package pinned at PC2). Reconnect AC, or use gpu.mode other \
             than \"passthrough\"."
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on_ac() -> PowerState {
        PowerState { on_battery: false, battery_percent: Some(100), ac_online: Some(true) }
    }
    fn on_bat() -> PowerState {
        PowerState { on_battery: true, battery_percent: Some(60), ac_online: Some(false) }
    }

    #[test]
    fn sysfs_fallback_when_phanspeed_absent() {
        let v = PowerView::probe_from(Path::new("/nonexistent/status.json"), on_bat);
        assert!(v.on_battery);
        assert_eq!(v.source, PowerSource::Sysfs);
        assert!(v.phanspeed.is_none());
    }

    #[test]
    fn phanspeed_preferred_when_present() {
        let td = tempfile::tempdir().unwrap();
        let p = td.path().join("status.json");
        std::fs::write(&p, r#"{"on_battery": true, "mission": "endure", "intensity": 3}"#).unwrap();
        // sysfs would say AC, but phanspeed wins.
        let v = PowerView::probe_from(&p, on_ac);
        assert!(v.on_battery);
        assert_eq!(v.source, PowerSource::Phanspeed);
        assert_eq!(v.phanspeed.as_ref().unwrap().mission, "endure");
    }

    #[test]
    fn malformed_phanspeed_falls_back_to_sysfs() {
        let td = tempfile::tempdir().unwrap();
        let p = td.path().join("status.json");
        std::fs::write(&p, "{ this is not json").unwrap();
        let v = PowerView::probe_from(&p, on_ac);
        assert_eq!(v.source, PowerSource::Sysfs);
        assert!(!v.on_battery);
    }

    #[test]
    fn passthrough_on_battery_is_refused() {
        let v = PowerView { on_battery: true, source: PowerSource::Sysfs, phanspeed: None };
        let r = gpu_create_refusal("passthrough", &v).expect("must refuse");
        assert!(r.contains("passthrough-GPU"));
        assert!(r.contains("battery"));
    }

    #[test]
    fn passthrough_on_ac_is_allowed() {
        let v = PowerView { on_battery: false, source: PowerSource::Sysfs, phanspeed: None };
        assert_eq!(gpu_create_refusal("passthrough", &v), None);
    }

    #[test]
    fn non_passthrough_modes_always_allowed() {
        let v = PowerView { on_battery: true, source: PowerSource::Sysfs, phanspeed: None };
        for mode in ["none", "paravirt", "pv-display"] {
            assert_eq!(gpu_create_refusal(mode, &v), None, "mode {mode} must not be gated");
        }
    }

    #[test]
    fn refusal_names_the_source() {
        let ps = PowerView {
            on_battery: true,
            source: PowerSource::Phanspeed,
            phanspeed: Some(PhanspeedStatus { on_battery: true, ..Default::default() }),
        };
        assert!(gpu_create_refusal("passthrough", &ps).unwrap().contains("phanspeed"));
        let sy = PowerView { on_battery: true, source: PowerSource::Sysfs, phanspeed: None };
        assert!(gpu_create_refusal("passthrough", &sy).unwrap().contains("power_supply"));
    }

    #[test]
    fn phanspeed_extra_fields_deserialize() {
        let s: PhanspeedStatus = serde_json::from_str(
            r#"{"on_battery": false, "mission": "perf", "intensity": 2,
                "budget_w": 45.0, "seq": 1234, "endure": {"ecore_set": "12-19"}}"#,
        )
        .unwrap();
        assert_eq!(s.mission, "perf");
        assert_eq!(s.budget_w, Some(45.0));
        assert_eq!(s.seq, Some(1234));
    }
}
