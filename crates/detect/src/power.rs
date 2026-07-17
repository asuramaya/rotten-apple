//! AC/battery power state from `/sys/class/power_supply` (#12).
//!
//! This is rotten-apple's DIRECT read of the kernel's power state — the
//! fallback the create-time GPU gate uses so it enforces even before
//! phanspeed's oracle is running in dom0 (phanspeed remains the richer
//! source: mission, negotiated wall budget, per-slice E-core policy). One
//! writer per knob still holds: we READ `/sys/class/power_supply` and
//! phanspeed's status file, we never write either.
//!
//! Pure `fs::read_to_string` against a root prefix, so [`PowerState::probe_at`]
//! is testable against a fixture tree with no real hardware.

use std::path::Path;

/// Where the kernel exposes power supplies. Overridable in tests.
pub const SYSFS_POWER_SUPPLY: &str = "/sys/class/power_supply";

/// AC/battery snapshot. Deliberately small — the create gate needs only
/// "on battery?"; richer power policy comes from phanspeed's contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PowerState {
    /// True when the machine is running on battery (no AC mains present).
    /// The load-bearing field for the passthrough-GPU create gate.
    pub on_battery: bool,
    /// Battery charge percent, if a battery reported one.
    pub battery_percent: Option<u8>,
    /// Whether ANY mains/AC supply was found online. `None` when no AC-class
    /// supply exists at all (a desktop, or a probe that read nothing) — then
    /// `on_battery` falls back to the battery's own status.
    pub ac_online: Option<bool>,
}

impl PowerState {
    /// Probe the real host (`/sys/class/power_supply`).
    pub fn probe() -> Self {
        Self::probe_at(Path::new(SYSFS_POWER_SUPPLY))
    }

    /// Probe a power-supply tree rooted at `root` (each child is a supply dir
    /// with `type`, and `online`/`status`/`capacity` files). Missing or
    /// unreadable sysfs reads as AC-present / not-on-battery — the SAFE
    /// default: an unknown power state must never falsely block a create,
    /// only a *confirmed* battery does.
    pub fn probe_at(root: &Path) -> Self {
        let mut ac_online: Option<bool> = None;
        let mut battery_status: Option<String> = None;
        let mut battery_percent: Option<u8> = None;

        let entries = match std::fs::read_dir(root) {
            Ok(e) => e,
            Err(_) => {
                // No sysfs (a guest, a container, a non-Linux dev box):
                // assume AC present. The gate must fail OPEN on ignorance.
                return PowerState { on_battery: false, battery_percent: None, ac_online: None };
            }
        };

        for ent in entries.flatten() {
            let dir = ent.path();
            let kind = read_trimmed(&dir.join("type")).unwrap_or_default();
            match kind.as_str() {
                "Mains" | "USB" | "USB_PD" | "USB_PD_DRP" | "USB_C" => {
                    // A mains/charger supply. `online=1` means external power
                    // is feeding the machine. Any online mains ⇒ not on battery.
                    if let Some(v) = read_trimmed(&dir.join("online")) {
                        let online = v == "1";
                        ac_online = Some(ac_online.unwrap_or(false) || online);
                    }
                }
                "Battery" => {
                    if let Some(s) = read_trimmed(&dir.join("status")) {
                        battery_status = Some(s);
                    }
                    if let Some(c) = read_trimmed(&dir.join("capacity"))
                        .and_then(|c| c.parse::<u8>().ok())
                    {
                        battery_percent = Some(c.min(100));
                    }
                }
                _ => {}
            }
        }

        // Prefer the explicit AC reading; if there is no AC-class supply at
        // all, infer from the battery's own status ("Discharging" ⇒ battery).
        let on_battery = match ac_online {
            Some(online) => !online,
            None => battery_status.as_deref() == Some("Discharging"),
        };

        PowerState { on_battery, battery_percent, ac_online }
    }
}

fn read_trimmed(p: &Path) -> Option<String> {
    std::fs::read_to_string(p).ok().map(|s| s.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    /// Build a fake power-supply tree; returns its root.
    fn tree(supplies: &[(&str, &[(&str, &str)])]) -> (tempfile::TempDir, PathBuf) {
        let td = tempfile::tempdir().unwrap();
        let root = td.path().to_path_buf();
        for (name, files) in supplies {
            let d = root.join(name);
            fs::create_dir_all(&d).unwrap();
            for (f, v) in *files {
                fs::write(d.join(f), format!("{v}\n")).unwrap();
            }
        }
        (td, root)
    }

    #[test]
    fn ac_online_is_not_on_battery() {
        let (_g, root) = tree(&[
            ("AC", &[("type", "Mains"), ("online", "1")]),
            ("BAT0", &[("type", "Battery"), ("status", "Full"), ("capacity", "100")]),
        ]);
        let p = PowerState::probe_at(&root);
        assert!(!p.on_battery);
        assert_eq!(p.ac_online, Some(true));
        assert_eq!(p.battery_percent, Some(100));
    }

    #[test]
    fn ac_offline_is_on_battery() {
        let (_g, root) = tree(&[
            ("AC", &[("type", "Mains"), ("online", "0")]),
            ("BAT0", &[("type", "Battery"), ("status", "Discharging"), ("capacity", "73")]),
        ]);
        let p = PowerState::probe_at(&root);
        assert!(p.on_battery);
        assert_eq!(p.ac_online, Some(false));
        assert_eq!(p.battery_percent, Some(73));
    }

    #[test]
    fn no_ac_supply_infers_from_battery_status() {
        // A machine that exposes only a battery (some laptops under certain
        // firmware) — infer from Discharging vs Charging.
        let (_g, discharging) = tree(&[
            ("BAT0", &[("type", "Battery"), ("status", "Discharging"), ("capacity", "50")]),
        ]);
        assert!(PowerState::probe_at(&discharging).on_battery);
        let (_g2, charging) = tree(&[
            ("BAT0", &[("type", "Battery"), ("status", "Charging"), ("capacity", "50")]),
        ]);
        assert!(!PowerState::probe_at(&charging).on_battery);
    }

    #[test]
    fn missing_sysfs_fails_open_not_on_battery() {
        // The gate must never block a create on ignorance — only a confirmed
        // battery does.
        let p = PowerState::probe_at(Path::new("/nonexistent/power_supply"));
        assert!(!p.on_battery);
        assert_eq!(p.ac_online, None);
    }

    #[test]
    fn usb_c_charger_counts_as_mains() {
        // This Dell delivers power over USB-C PD; a USB-type supply reporting
        // online must count as AC, or the gate would false-positive on a
        // fully-powered laptop.
        let (_g, root) = tree(&[
            ("ucsi-source", &[("type", "USB_PD"), ("online", "1")]),
            ("BAT0", &[("type", "Battery"), ("status", "Full"), ("capacity", "100")]),
        ]);
        assert!(!PowerState::probe_at(&root).on_battery);
    }

    #[test]
    fn multiple_ac_any_online_wins() {
        let (_g, root) = tree(&[
            ("AC", &[("type", "Mains"), ("online", "0")]),
            ("USBC", &[("type", "USB_PD"), ("online", "1")]),
        ]);
        // One charger offline, one online → powered, not on battery.
        assert!(!PowerState::probe_at(&root).on_battery);
    }
}
