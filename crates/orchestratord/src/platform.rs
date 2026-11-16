//! Platform power authority — the create-time GPU gate (#12).
//!
//! dom0 reads the power state itself, from `/sys/class/power_supply`, and
//! never writes it. phanspeed is NOT a dom0 oracle: it runs in a guest as a
//! peer client and consumes `host.telemetry` (docs/XEN.md); nothing in dom0
//! reads a phanspeed file. This module gives the control plane a single
//! [`PowerView`] and the create-time GPU policy.
//!
//! ## The create gate
//! A passthrough GPU (VFIO) cannot be runtime-suspended from dom0, and
//! phanspeed measured the cost of one running on battery: +8.5 W with the
//! whole package pinned at PC2. So rotten-apple REFUSES to create a
//! passthrough-GPU instance while on battery (phanspeed's rule, adopted
//! verbatim). A create already running is honored — only the create is
//! gated; unplugging AC never kills a live lease.
//!
//! The read fails OPEN (unknown => AC => create allowed): only a *confirmed*
//! battery blocks a create.

use rotten_apple_detect::PowerState;

/// The power reading the control plane acts on.
#[derive(Debug, Clone)]
pub struct PowerView {
    pub on_battery: bool,
}

impl PowerView {
    /// Read the real host from `/sys/class/power_supply`.
    pub fn probe() -> Self {
        Self::from_sysfs(PowerState::probe)
    }

    /// Testable core: `sysfs` is a closure so tests inject a fixture
    /// PowerState without a real tree.
    pub fn from_sysfs(sysfs: impl FnOnce() -> PowerState) -> Self {
        PowerView { on_battery: sysfs().on_battery }
    }
}

/// The create-time GPU policy, pure and total. Returns `Some(reason)` when a
/// create must be REFUSED — a passthrough-GPU instance requested while on
/// battery — and `None` when it may proceed. `gpu_mode` is `profile.gpu.mode`.
pub fn gpu_create_refusal(gpu_mode: &str, view: &PowerView) -> Option<String> {
    if gpu_mode == "passthrough" && view.on_battery {
        let who = "rotten-apple reads on battery (no AC online in /sys/class/power_supply)";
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
    fn view_follows_sysfs() {
        assert!(PowerView::from_sysfs(on_bat).on_battery);
        assert!(!PowerView::from_sysfs(on_ac).on_battery);
    }

    #[test]
    fn passthrough_on_battery_is_refused() {
        let v = PowerView { on_battery: true };
        let r = gpu_create_refusal("passthrough", &v).expect("must refuse");
        assert!(r.contains("passthrough-GPU"));
        assert!(r.contains("battery"));
    }

    #[test]
    fn passthrough_on_ac_is_allowed() {
        let v = PowerView { on_battery: false };
        assert_eq!(gpu_create_refusal("passthrough", &v), None);
    }

    #[test]
    fn non_passthrough_modes_always_allowed() {
        let v = PowerView { on_battery: true };
        for mode in ["none", "paravirt", "pv-display"] {
            assert_eq!(gpu_create_refusal(mode, &v), None, "mode {mode} must not be gated");
        }
    }

    #[test]
    fn refusal_names_rotten_apple_as_source() {
        let r = gpu_create_refusal("passthrough", &PowerView { on_battery: true }).unwrap();
        assert!(r.contains("rotten-apple") && r.contains("power_supply"), "{r}");
        assert!(!r.contains("phanspeed reports"), "{r}");
    }
}
