//! `rotten-apple power`: keeps a guest informed about the laptop's batteries
//! and charger, which only dom0 can ask.

use rotten_apple_devmodel::power::{Battery, Page, Power, MAX_BATTERIES};
use rotten_apple_presenter::metal::RealXenStore;
use rotten_apple_presenter::XenStore as _;
use std::path::Path;
use std::time::Duration;

const SUPPLIES: &str = "/sys/class/power_supply";

fn battery(dir: &Path) -> Battery {
    let text = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap_or_default().trim().to_string();
    // The kernel counts in millionths, ACPI in thousandths.
    let milli = |f: &str| text(f).parse::<i64>().ok().map(|v| (v.unsigned_abs() / 1000) as u32);
    let in_ma = milli("energy_full").is_none();
    let [design, full, now, rate] = if in_ma {
        ["charge_full_design", "charge_full", "charge_now", "current_now"]
    } else {
        ["energy_full_design", "energy_full", "energy_now", "power_now"]
    }.map(|f| milli(f).unwrap_or(0));
    let status = text("status");
    let mut b = Battery {
        in_ma, design, full, now, rate,
        design_mv: milli("voltage_min_design").unwrap_or(0), mv: milli("voltage_now").unwrap_or(0),
        cycles: text("cycle_count").parse().unwrap_or(0),
        charging: status == "Charging", discharging: status == "Discharging", model: text("model_name"),
    };
    // Some know only how full they are.
    if b.full == 0 {
        (b.design, b.full) = (10_000, 10_000);
        b.now = 100 * text("capacity").parse::<u32>().unwrap_or(0).min(100);
    }
    b
}

fn read(root: &Path) -> Power {
    let mut names: Vec<_> = std::fs::read_dir(root).into_iter().flatten().flatten().map(|e| e.path()).collect();
    names.sort();
    let mut p = Power::default();
    let (mut mains, mut other) = (None, false);
    for dir in names {
        let is = |f: &str, v: &str| std::fs::read_to_string(dir.join(f)).is_ok_and(|t| t.trim() == v);
        if is("type", "Battery") {
            // Not those of mice and keyboards.
            if !is("scope", "Device") && !is("present", "0") && p.batteries.len() < MAX_BATTERIES { p.batteries.push(battery(&dir)); }
        } else if is("type", "Mains") {
            mains = Some(mains.unwrap_or(false) || is("online", "1"));
        } else {
            other |= is("online", "1");
        }
    }
    p.ac = mains.unwrap_or(other || !p.batteries.iter().any(|b| b.discharging));
    p
}

pub fn run(domid: u32) -> Result<(), String> {
    let page = Page::attach(domid)?;
    let mut shown = read(Path::new(SUPPLIES));
    page.show(&shown);
    println!("power: domain {domid} sees {shown:?}");
    let node = format!("/local/domain/{domid}/{}", rotten_apple_cockpit::POWER_READY_NODE);
    RealXenStore::open().and_then(|mut xs| xs.write(&node, "1")).map_err(|e| e.0)?;
    while page.guest_runs() {
        std::thread::sleep(Duration::from_secs(2));
        let now = read(Path::new(SUPPLIES));
        if now != shown {
            page.show(&now);
            shown = now;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supplies_are_read_and_peripherals_ignored() {
        let root = std::env::temp_dir().join(format!("ra-power-{}", std::process::id()));
        let put = |name: &str, files: &[(&str, &str)]| {
            std::fs::create_dir_all(root.join(name)).unwrap();
            for (f, v) in files { std::fs::write(root.join(name).join(f), format!("{v}\n")).unwrap(); }
        };
        put("BAT0", &[("type", "Battery"), ("status", "Discharging"), ("charge_full_design", "8339000"), ("charge_full", "4520000"),
            ("charge_now", "4000000"), ("current_now", "-900000"), ("voltage_now", "12028000"), ("model_name", "DELL")]);
        put("hidpp_battery_0", &[("type", "Battery"), ("scope", "Device"), ("capacity", "55")]);
        put("ucsi", &[("type", "USB"), ("online", "1")]);
        let p = read(&root);
        assert_eq!((p.batteries.len(), p.ac), (1, true), "charging by USB");
        let b = &p.batteries[0];
        assert_eq!((b.in_ma, b.design, b.full, b.now, b.rate, b.mv, b.discharging), (true, 8339, 4520, 4000, 900, 12028, true));
        put("AC", &[("type", "Mains"), ("online", "0")]);
        put("BAT1", &[("type", "Battery"), ("status", "Charging"), ("capacity", "42")]);
        let p = read(&root);
        assert!(!p.ac);
        assert_eq!((p.batteries[1].full, p.batteries[1].now, p.batteries[1].charging), (10_000, 4_200, true));
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(read(&root), Power { ac: true, batteries: vec![] });
    }
}
