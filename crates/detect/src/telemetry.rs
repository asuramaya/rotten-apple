//! Live host telemetry for the census (tenant #6, thread 9240b731).
//!
//! Both tenants filed the same scar: a GPU can be clean, cold, and 8× slow
//! when the EC pins its clock (measured 210 MHz at 100% util). A guest can't
//! see that; the hypervisor census must, or a device lease guards a throttled
//! card. So `host_info` must carry the thermal/power/clock facts alongside the
//! static specs.
//!
//! Split for testability, matching `host_specs`: the sysfs reads are pure over
//! a root prefix ([`HostTelemetry::probe_at`]); the nvidia-smi parse is a pure
//! function over captured CSV. The real [`HostTelemetry::probe`] spawns
//! nvidia-smi (like `host_specs::probe_nvidia_specs`) and reads live sysfs.

use std::path::Path;
use std::process::Command;

/// A live reading of the host's thermal / power / GPU-clock state.
///
/// This is the READ half of the `host.telemetry` seam (ruling 9e17401d):
/// rotten-apple's OWN middleware reads the hardware the guest can't see, and
/// every pill (phanspeed, coldspot, RAMstein, ByeByte) is a peer CLIENT of
/// this document — none owns it, none lives in dom0. Every field is
/// absence-tolerant: a machine without fans/battery/wifi reports None/empty,
/// never a failed probe (the portability bar the census set, ruling 484f756).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct HostTelemetry {
    /// `/sys/firmware/acpi/platform_profile` — the ACPI performance profile
    /// (`performance` / `balanced` / `cool` / `quiet`). None if the firmware
    /// exposes none.
    pub platform_profile: Option<String>,
    /// The profiles the firmware will accept (from `*_choices`).
    pub platform_profile_choices: Vec<String>,
    /// CPU package temperature in °C, from the `x86_pkg_temp` thermal zone.
    pub package_temp_c: Option<f32>,
    /// Actual CPU package power draw in watts (intel-rapl:0, computed from
    /// two energy samples — phanspeed's HEADLINE number, the one that caught
    /// the platform_profile GPU-clamp incident). Live-probe only.
    pub cpu_power_w: Option<f32>,
    /// Raw RAPL energy counter (µJ, monotonic) — the stateless read behind
    /// `cpu_power_w`, exposed so a client can self-derive across polls.
    pub cpu_energy_uj: Option<u64>,
    /// RAPL PL1 long-term power cap in watts (constraint_0_power_limit_uw).
    pub cpu_power_limit_w: Option<f32>,
    /// Intel turbo enabled? (`intel_pstate/no_turbo` inverted.) A dom0 fact —
    /// guest vCPUs have no intel_pstate. READ-only telemetry; CONTROL is
    /// RA-local policy, never a guest actuation (XEN.md §4/§7 ruling).
    pub turbo_enabled: Option<bool>,
    /// Energy-Performance Preference (cpu0 `energy_performance_preference`).
    /// Same READ-exposed / RA-controlled posture as turbo.
    pub epp: Option<String>,
    /// Fan speeds from hwmon (`fanN_input`) — phanspeed's fan oracle needs
    /// these and a guest has no hwmon at all (Alfred's survey: empty
    /// /sys/class/hwmon in the guest).
    pub fans: Vec<Fan>,
    /// Battery state + instantaneous draw — phanspeed's "8.5W on battery"
    /// measurement, and the AC/battery fact that gates its refuse-on-battery
    /// policy.
    pub battery: Option<Battery>,
    /// Every WiFi radio the guest cannot see (dom0 owns the radios) —
    /// coldspot's signal relay AND its per-network policy (keyed on SSID) and
    /// its multi-radio steer/bond model.
    pub wifis: Vec<WifiLink>,
    /// Per-GPU live clocks/temperature/utilisation (nvidia-smi).
    pub gpus: Vec<GpuTelemetry>,
}

/// One fan's live speed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fan {
    /// `fanN_label` if present, else the hwmon chip `name` + index.
    pub label: String,
    /// Revolutions per minute (`fanN_input`).
    pub rpm: u32,
}

/// Battery / power-supply state.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Battery {
    /// Charge percent (`capacity`).
    pub capacity_pct: Option<u32>,
    /// `Charging` / `Discharging` / `Full` / `Not charging` (`status`).
    pub status: Option<String>,
    /// Instantaneous draw in watts (`power_now` µW → W). The number
    /// phanspeed's power contract is written against.
    pub power_w: Option<f32>,
    /// Whether AC is present (`online` of the mains supply) — the
    /// refuse-GPU-passthrough-on-battery gate.
    pub on_ac: Option<bool>,
    /// Remaining energy in Wh (`energy_now` µWh → Wh).
    pub energy_now_wh: Option<f32>,
    /// Full-charge energy in Wh (`energy_full` µWh → Wh).
    pub energy_full_wh: Option<f32>,
    /// Derived runway in minutes: `energy_now_wh / power_w * 60` while
    /// discharging with a nonzero draw. None otherwise (charging, full,
    /// or no draw to divide by).
    pub remaining_min: Option<u32>,
}

/// WiFi link quality for a dom0-owned radio.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct WifiLink {
    /// Interface name (`wlan0`, `wlp*`).
    pub iface: String,
    /// Signal level in dBm (`/proc/net/wireless` level column).
    pub signal_dbm: Option<i32>,
    /// Link quality (`/proc/net/wireless` link column).
    pub link_quality: Option<f32>,
    /// Associated SSID (live-only: `iw dev <iface> link`).
    pub ssid: Option<String>,
    /// Channel centre frequency in MHz (live-only).
    pub band_mhz: Option<u32>,
    /// Channel number derived from `band_mhz` (live-only).
    pub channel: Option<u32>,
    /// Whether `/proc/net/wireless` carried a data line for this iface —
    /// true means associated to some AP right now.
    pub active: bool,
}

/// Live per-GPU telemetry — the fields that reveal a throttle a static spec
/// can't.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct GpuTelemetry {
    /// PCI BDF, normalised `0000:01:00.0`.
    pub bdf: String,
    /// SM (shader) clock in MHz. THE throttle tell — 210 MHz at 100% util is
    /// the EC-pinned scar the tenants named.
    pub sm_clock_mhz: Option<u32>,
    /// Max SM clock the card will reach (clocks.max.sm) — so a consumer can
    /// see 210/1710 and know it's pinned, not idle.
    pub max_sm_clock_mhz: Option<u32>,
    /// GPU core temperature in °C.
    pub temp_c: Option<u32>,
    /// GPU utilisation percent.
    pub util_pct: Option<u32>,
    /// Instantaneous power draw in watts (nvidia-smi `power.draw`).
    pub power_w: Option<f32>,
    /// Runtime PM status (`/sys/bus/pci/devices/<bdf>/power/runtime_status`)
    /// — `active` / `suspended` / etc. Live-only.
    pub runtime_status: Option<String>,
}

impl GpuTelemetry {
    /// Heuristic: running hot on utilisation but pinned far below its own max
    /// clock — the "clean, cold, 8× slow" state. Needs both clocks and util.
    pub fn looks_throttled(&self) -> bool {
        match (self.sm_clock_mhz, self.max_sm_clock_mhz, self.util_pct) {
            (Some(sm), Some(max), Some(util)) if max > 0 => {
                util >= 50 && (sm as f32) < 0.5 * (max as f32)
            }
            _ => false,
        }
    }
}

impl HostTelemetry {
    /// Probe the live host. Adds the fields `probe_at` can't produce from a
    /// single sysfs pass: the dual-sample RAPL power draw, per-radio
    /// `iw`-derived SSID/channel, nvidia-smi GPU readings, and per-GPU
    /// runtime PM status.
    pub fn probe() -> Self {
        let root = Path::new("/");
        let mut t = Self::probe_at(root);
        t.cpu_power_w = read_cpu_power_w(root);
        for w in t.wifis.iter_mut() {
            if let Some((ssid, freq_mhz)) = probe_iw_link(&w.iface) {
                w.ssid = ssid;
                w.band_mhz = freq_mhz;
                w.channel = freq_mhz.and_then(channel_from_freq);
            }
        }
        t.gpus = probe_nvidia_telemetry();
        for g in t.gpus.iter_mut() {
            g.runtime_status = read_gpu_runtime_status(&g.bdf);
        }
        t
    }

    /// Read the sysfs-derived fields from a tree rooted at `root` (so tests
    /// point it at a fixture). Not filled here (live-only, need a shelled
    /// command or a timed second sample): `cpu_power_w`, wifi `ssid` /
    /// `band_mhz` / `channel`, and the GPU list — [`probe`] adds those.
    pub fn probe_at(root: &Path) -> Self {
        let acpi = root.join("sys/firmware/acpi");
        let platform_profile = read_trimmed(&acpi.join("platform_profile"));
        let platform_profile_choices = read_trimmed(&acpi.join("platform_profile_choices"))
            .map(|s| s.split_whitespace().map(str::to_string).collect())
            .unwrap_or_default();
        let package_temp_c = read_pkg_temp(&root.join("sys/class/thermal"));
        let cpu_energy_uj = read_cpu_energy_uj(root);
        let cpu_power_limit_w = read_cpu_power_limit_w(root);
        let turbo_enabled = read_turbo_enabled(root);
        let epp = read_epp(root);
        let fans = read_fans(&root.join("sys/class/hwmon"));
        let battery = read_battery(&root.join("sys/class/power_supply"));
        let wifis = read_wifi(&root.join("proc/net/wireless"));
        HostTelemetry {
            platform_profile,
            platform_profile_choices,
            package_temp_c,
            cpu_power_w: None,
            cpu_energy_uj,
            cpu_power_limit_w,
            turbo_enabled,
            epp,
            fans,
            battery,
            wifis,
            gpus: Vec::new(),
        }
    }
}

/// Every `fanN_input` across all hwmon chips, labelled. A chip with no fans
/// contributes nothing; the whole thing is empty on a fanless host.
fn read_fans(hwmon_dir: &Path) -> Vec<Fan> {
    let mut fans = Vec::new();
    let Ok(chips) = std::fs::read_dir(hwmon_dir) else {
        return fans;
    };
    let mut chips: Vec<_> = chips.flatten().map(|e| e.path()).collect();
    chips.sort();
    for chip in chips {
        let chip_name = read_trimmed(&chip.join("name")).unwrap_or_else(|| "hwmon".into());
        // fan1_input, fan2_input, … — probe until a gap, capped so a broken
        // chip can't spin us forever.
        for n in 1..=16 {
            let Some(rpm) = read_trimmed(&chip.join(format!("fan{n}_input")))
                .and_then(|s| s.parse::<u32>().ok())
            else {
                continue;
            };
            let label = read_trimmed(&chip.join(format!("fan{n}_label")))
                .unwrap_or_else(|| format!("{chip_name} fan{n}"));
            fans.push(Fan { label, rpm });
        }
    }
    fans
}

/// The first real battery under power_supply, plus whether any mains supply
/// is online. Desktops have no battery → None (but on_ac may still be set).
fn read_battery(ps_dir: &Path) -> Option<Battery> {
    let entries = std::fs::read_dir(ps_dir).ok()?;
    let mut battery: Option<Battery> = None;
    let mut on_ac: Option<bool> = None;
    let mut supplies: Vec<_> = entries.flatten().map(|e| e.path()).collect();
    supplies.sort();
    for sup in supplies {
        match read_trimmed(&sup.join("type")).as_deref() {
            Some("Battery") if battery.is_none() => {
                let capacity_pct = read_trimmed(&sup.join("capacity"))
                    .and_then(|s| s.parse::<u32>().ok());
                let status = read_trimmed(&sup.join("status"));
                // power_now is µW; some batteries expose only current_now +
                // voltage_now — power_now is the direct read, keep it simple.
                let power_w = read_trimmed(&sup.join("power_now"))
                    .and_then(|s| s.parse::<f64>().ok())
                    .map(|uw| (uw / 1_000_000.0) as f32);
                let energy_now_wh = read_trimmed(&sup.join("energy_now"))
                    .and_then(|s| s.parse::<f64>().ok())
                    .map(|uwh| (uwh / 1_000_000.0) as f32);
                let energy_full_wh = read_trimmed(&sup.join("energy_full"))
                    .and_then(|s| s.parse::<f64>().ok())
                    .map(|uwh| (uwh / 1_000_000.0) as f32);
                // Runway estimate: only meaningful while actually discharging
                // with a nonzero draw to divide by.
                let remaining_min = match (status.as_deref(), power_w, energy_now_wh) {
                    (Some("Discharging"), Some(p), Some(e)) if p > 0.0 => {
                        Some(((e / p) * 60.0) as u32)
                    }
                    _ => None,
                };
                battery = Some(Battery {
                    capacity_pct,
                    status,
                    power_w,
                    on_ac: None,
                    energy_now_wh,
                    energy_full_wh,
                    remaining_min,
                });
            }
            Some("Mains") => {
                if let Some(v) = read_trimmed(&sup.join("online")) {
                    on_ac = Some(v.trim() == "1");
                }
            }
            _ => {}
        }
    }
    // Fold the AC fact into the battery record (or synthesize one for a
    // desktop that has mains but no battery, so the on-battery gate can read).
    match (battery, on_ac) {
        (Some(mut b), ac) => {
            b.on_ac = ac;
            Some(b)
        }
        (None, Some(ac)) => Some(Battery { on_ac: Some(ac), ..Default::default() }),
        (None, None) => None,
    }
}

/// Parse `/proc/net/wireless` for EVERY radio (not just the first — a
/// multi-radio host needs coldspot's per-network steer/bond model to see all
/// of them). Format (after two header lines):
///   `wlan0: 0000   70.  -40.  -256        0 …`
/// columns: iface, status, link(quality), level(dBm), noise, …
/// A data line's mere presence means the radio is associated to *something*
/// (`active = true`); `ssid`/`band_mhz`/`channel` need `iw` and are filled by
/// the live-only merge in [`HostTelemetry::probe`].
fn read_wifi(proc_wireless: &Path) -> Vec<WifiLink> {
    let mut wifis = Vec::new();
    let Ok(text) = std::fs::read_to_string(proc_wireless) else {
        return wifis;
    };
    for line in text.lines().skip(2) {
        let Some((iface, rest)) = line.split_once(':') else {
            continue;
        };
        let iface = iface.trim().to_string();
        if iface.is_empty() {
            continue;
        }
        let cols: Vec<&str> = rest.split_whitespace().collect();
        // link quality is col 1, level (dBm) is col 2 — both carry a trailing
        // '.' in /proc/net/wireless, strip it before parsing.
        let link_quality = cols.get(1)
            .and_then(|s| s.trim_end_matches('.').parse::<f32>().ok());
        let signal_dbm = cols.get(2)
            .and_then(|s| s.trim_end_matches('.').parse::<i32>().ok());
        wifis.push(WifiLink {
            iface,
            signal_dbm,
            link_quality,
            ssid: None,
            band_mhz: None,
            channel: None,
            active: true,
        });
    }
    wifis
}

/// Live-only: shell `iw dev <iface> link` and parse it. None if `iw` isn't
/// present or the call fails — absence-tolerant like every other reader.
fn probe_iw_link(iface: &str) -> Option<(Option<String>, Option<u32>)> {
    let o = Command::new("iw").args(["dev", iface, "link"]).output().ok()?;
    if !o.status.success() {
        return None;
    }
    Some(parse_iw_link(&String::from_utf8_lossy(&o.stdout)))
}

/// Pure parse of `iw dev <iface> link` output: `(ssid, freq_mhz)`. Sample:
/// ```text
/// Connected to aa:bb:cc:dd:ee:ff (on wlan0)
///         SSID: SomeNet
///         freq: 5180
///         signal: -51 dBm
/// ```
/// "Not connected." (or any output missing the fields) yields `(None, None)`.
fn parse_iw_link(output: &str) -> (Option<String>, Option<u32>) {
    let mut ssid = None;
    let mut freq_mhz = None;
    for line in output.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("SSID:") {
            ssid = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("freq:") {
            freq_mhz = rest.trim().split_whitespace().next().and_then(|s| s.parse::<u32>().ok());
        }
    }
    (ssid, freq_mhz)
}

/// Derive an 802.11 channel number from a centre frequency in MHz. Covers
/// the 2.4GHz and 5GHz bands (the formulas the schema specifies); anything
/// outside that range (e.g. 6GHz, or garbage) is None rather than a guess.
fn channel_from_freq(mhz: u32) -> Option<u32> {
    let mhz = mhz as i64;
    if (2412..=2484).contains(&mhz) {
        Some(((mhz - 2407) / 5) as u32)
    } else if (5000..=5895).contains(&mhz) {
        Some(((mhz - 5000) / 5) as u32)
    } else {
        None
    }
}

/// Find the `x86_pkg_temp` thermal zone and read its milli-°C `temp`.
fn read_pkg_temp(thermal_dir: &Path) -> Option<f32> {
    let rd = std::fs::read_dir(thermal_dir).ok()?;
    for ent in rd.flatten() {
        let zone = ent.path();
        if read_trimmed(&zone.join("type")).as_deref() == Some("x86_pkg_temp") {
            let milli = read_trimmed(&zone.join("temp"))?.parse::<i64>().ok()?;
            return Some(milli as f32 / 1000.0);
        }
    }
    None
}

fn read_trimmed(p: &Path) -> Option<String> {
    std::fs::read_to_string(p).ok().map(|s| s.trim().to_string())
}

/// Raw RAPL package energy counter (µJ, monotonic — wraps at the hardware's
/// own period). intel-rapl:0 is the package domain; absent on non-Intel or
/// RAPL-less hosts.
fn read_cpu_energy_uj(root: &Path) -> Option<u64> {
    read_trimmed(&root.join("sys/class/powercap/intel-rapl:0/energy_uj"))
        .and_then(|s| s.parse::<u64>().ok())
}

/// RAPL PL1 long-term power cap in watts (`constraint_0_power_limit_uw`, µW).
fn read_cpu_power_limit_w(root: &Path) -> Option<f32> {
    read_trimmed(&root.join("sys/class/powercap/intel-rapl:0/constraint_0_power_limit_uw"))
        .and_then(|s| s.parse::<f64>().ok())
        .map(|uw| (uw / 1_000_000.0) as f32)
}

/// `intel_pstate/no_turbo` is a boost KILL switch ("1" = turbo disabled);
/// `turbo_enabled` is the inverse so callers read the fact they actually want.
fn read_turbo_enabled(root: &Path) -> Option<bool> {
    read_trimmed(&root.join("sys/devices/system/cpu/intel_pstate/no_turbo"))
        .map(|s| s.trim() == "0")
}

/// cpu0's Energy-Performance Preference — assumed uniform across cores
/// (the common case; a per-core survey isn't worth the sysfs fanout here).
fn read_epp(root: &Path) -> Option<String> {
    read_trimmed(&root.join("sys/devices/system/cpu/cpu0/cpufreq/energy_performance_preference"))
}

/// Live-only: RAPL is a running energy COUNTER, not an instantaneous power
/// reading, so this dual-samples it 100ms apart and divides the energy delta
/// by the elapsed time. None if the counter is absent, or if it wrapped
/// between samples (second read lower than the first) rather than report a
/// nonsense negative power.
fn read_cpu_power_w(root: &Path) -> Option<f32> {
    let p = root.join("sys/class/powercap/intel-rapl:0/energy_uj");
    let e1 = read_trimmed(&p)?.parse::<u64>().ok()?;
    std::thread::sleep(std::time::Duration::from_millis(100));
    let e2 = read_trimmed(&p)?.parse::<u64>().ok()?;
    if e2 < e1 {
        return None;
    }
    let delta_uj = (e2 - e1) as f64;
    Some(((delta_uj / 1_000_000.0) / 0.1) as f32)
}

/// Live-only: a GPU's runtime PM state — `active` / `suspended` / etc.
/// (`/sys/bus/pci/devices/<bdf>/power/runtime_status`).
fn read_gpu_runtime_status(bdf: &str) -> Option<String> {
    read_trimmed(&Path::new("/sys/bus/pci/devices").join(bdf).join("power/runtime_status"))
}

fn probe_nvidia_telemetry() -> Vec<GpuTelemetry> {
    let Ok(o) = Command::new("nvidia-smi")
        .args([
            "--query-gpu=pci.bus_id,clocks.sm,clocks.max.sm,temperature.gpu,utilization.gpu,power.draw",
            "--format=csv,noheader,nounits",
        ])
        .output()
    else {
        return Vec::new();
    };
    if !o.status.success() {
        return Vec::new();
    }
    parse_nvidia_telemetry_csv(&String::from_utf8_lossy(&o.stdout))
}

/// Parse `nvidia-smi --query-gpu=pci.bus_id,clocks.sm,clocks.max.sm,
/// temperature.gpu,utilization.gpu,power.draw --format=csv,noheader,nounits`.
/// Fields that read `[N/A]` (a GPU that doesn't report one) become None, not
/// a parse failure that drops the whole row. `runtime_status` isn't an
/// nvidia-smi field — it's filled separately from sysfs by [`HostTelemetry::probe`].
pub fn parse_nvidia_telemetry_csv(s: &str) -> Vec<GpuTelemetry> {
    s.lines()
        .filter_map(|l| {
            let mut parts = l.split(',').map(str::trim);
            let bdf = normalise_nvidia_bdf(parts.next()?)?;
            let sm = parts.next().and_then(parse_u32_field);
            let max_sm = parts.next().and_then(parse_u32_field);
            let temp = parts.next().and_then(parse_u32_field);
            let util = parts.next().and_then(parse_u32_field);
            let power_w = parts.next().and_then(parse_f32_field);
            Some(GpuTelemetry {
                bdf,
                sm_clock_mhz: sm,
                max_sm_clock_mhz: max_sm,
                temp_c: temp,
                util_pct: util,
                power_w,
                runtime_status: None,
            })
        })
        .collect()
}

/// A single nvidia-smi numeric field: an integer, or None for `[N/A]`/blank.
fn parse_u32_field(s: &str) -> Option<u32> {
    let s = s.trim();
    if s.is_empty() || s.starts_with('[') {
        return None;
    }
    s.parse::<u32>().ok()
}

/// A single nvidia-smi float field (e.g. `power.draw`): a number, or None
/// for `[N/A]`/blank.
fn parse_f32_field(s: &str) -> Option<f32> {
    let s = s.trim();
    if s.is_empty() || s.starts_with('[') {
        return None;
    }
    s.parse::<f32>().ok()
}

/// `00000000:01:00.0` → `0000:01:00.0` (matches sysfs / xl).
fn normalise_nvidia_bdf(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let (domain, rest) = raw.split_once(':')?;
    if domain.len() <= 4 {
        return Some(raw.to_string());
    }
    Some(format!("{}:{}", &domain[domain.len() - 4..], rest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn fixture_tree() -> (tempfile::TempDir, std::path::PathBuf) {
        let td = tempfile::tempdir().unwrap();
        let root = td.path().to_path_buf();
        let acpi = root.join("sys/firmware/acpi");
        fs::create_dir_all(&acpi).unwrap();
        fs::write(acpi.join("platform_profile"), "performance\n").unwrap();
        fs::write(acpi.join("platform_profile_choices"), "cool quiet balanced performance\n")
            .unwrap();
        // Two thermal zones; only x86_pkg_temp is the CPU package.
        let z0 = root.join("sys/class/thermal/thermal_zone0");
        fs::create_dir_all(&z0).unwrap();
        fs::write(z0.join("type"), "INT3400 Thermal\n").unwrap();
        fs::write(z0.join("temp"), "20000\n").unwrap();
        let z1 = root.join("sys/class/thermal/thermal_zone1");
        fs::create_dir_all(&z1).unwrap();
        fs::write(z1.join("type"), "x86_pkg_temp\n").unwrap();
        fs::write(z1.join("temp"), "68050\n").unwrap();

        // RAPL package domain: energy counter + PL1 cap.
        let rapl = root.join("sys/class/powercap/intel-rapl:0");
        fs::create_dir_all(&rapl).unwrap();
        fs::write(rapl.join("energy_uj"), "123456789\n").unwrap();
        fs::write(rapl.join("constraint_0_power_limit_uw"), "45000000\n").unwrap(); // 45.0 W

        // intel_pstate: turbo NOT disabled -> turbo_enabled = true.
        let pstate = root.join("sys/devices/system/cpu/intel_pstate");
        fs::create_dir_all(&pstate).unwrap();
        fs::write(pstate.join("no_turbo"), "0\n").unwrap();

        // cpu0 EPP.
        let cpu0 = root.join("sys/devices/system/cpu/cpu0/cpufreq");
        fs::create_dir_all(&cpu0).unwrap();
        fs::write(cpu0.join("energy_performance_preference"), "balance_performance\n").unwrap();

        // hwmon chip with two labelled fans (+ a non-fan sensor to ignore).
        let hw = root.join("sys/class/hwmon/hwmon2");
        fs::create_dir_all(&hw).unwrap();
        fs::write(hw.join("name"), "dell_smm\n").unwrap();
        fs::write(hw.join("fan1_input"), "2800\n").unwrap();
        fs::write(hw.join("fan1_label"), "Processor Fan\n").unwrap();
        fs::write(hw.join("fan2_input"), "2600\n").unwrap();
        // fan2 has no label -> synthesized from chip name.
        fs::write(hw.join("temp1_input"), "45000\n").unwrap(); // not a fan

        // Battery discharging at 8.5W, plus mains offline (on battery).
        let bat = root.join("sys/class/power_supply/BAT0");
        fs::create_dir_all(&bat).unwrap();
        fs::write(bat.join("type"), "Battery\n").unwrap();
        fs::write(bat.join("capacity"), "72\n").unwrap();
        fs::write(bat.join("status"), "Discharging\n").unwrap();
        fs::write(bat.join("power_now"), "8500000\n").unwrap(); // 8.5 W
        fs::write(bat.join("energy_now"), "42100000\n").unwrap(); // 42.1 Wh
        fs::write(bat.join("energy_full"), "84000000\n").unwrap(); // 84.0 Wh
        let ac = root.join("sys/class/power_supply/AC");
        fs::create_dir_all(&ac).unwrap();
        fs::write(ac.join("type"), "Mains\n").unwrap();
        fs::write(ac.join("online"), "0\n").unwrap();

        // /proc/net/wireless: wlan0 at -51 dBm, quality 61.
        let pnw = root.join("proc/net");
        fs::create_dir_all(&pnw).unwrap();
        fs::write(pnw.join("wireless"),
            "Inter-| sta-|   Quality        |   Discarded packets\n\
             face | tus | link level noise |  nwid  crypt   frag\n\
             wlan0: 0000   61.  -51.  -256        0      0      0\n").unwrap();
        (td, root)
    }

    #[test]
    fn sysfs_fields_probe_from_fixture() {
        let (_g, root) = fixture_tree();
        let t = HostTelemetry::probe_at(&root);
        assert_eq!(t.platform_profile.as_deref(), Some("performance"));
        assert_eq!(t.platform_profile_choices, ["cool", "quiet", "balanced", "performance"]);
        assert_eq!(t.package_temp_c, Some(68.05));
    }

    #[test]
    fn rapl_turbo_and_epp_probe_from_fixture() {
        let (_g, root) = fixture_tree();
        let t = HostTelemetry::probe_at(&root);
        // cpu_power_w needs a live dual-sample — probe_at never fills it.
        assert_eq!(t.cpu_power_w, None, "cpu_power_w is live-only, not from probe_at");
        assert_eq!(t.cpu_energy_uj, Some(123_456_789));
        assert_eq!(t.cpu_power_limit_w, Some(45.0), "constraint_0_power_limit_uw µW -> W");
        assert_eq!(t.turbo_enabled, Some(true), "no_turbo=0 -> turbo_enabled=true");
        assert_eq!(t.epp.as_deref(), Some("balance_performance"));
    }

    #[test]
    fn fans_battery_and_wifi_probe_from_fixture() {
        let (_g, root) = fixture_tree();
        let t = HostTelemetry::probe_at(&root);
        // Two fans, labelled where the label file exists, synthesized where not.
        assert_eq!(t.fans.len(), 2, "temp sensor must not be read as a fan");
        assert_eq!(t.fans[0], Fan { label: "Processor Fan".into(), rpm: 2800 });
        assert_eq!(t.fans[1], Fan { label: "dell_smm fan2".into(), rpm: 2600 });
        // Battery: phanspeed's 8.5W-on-battery shape.
        let b = t.battery.expect("battery present");
        assert_eq!(b.capacity_pct, Some(72));
        assert_eq!(b.status.as_deref(), Some("Discharging"));
        assert_eq!(b.power_w, Some(8.5), "power_now µW -> W");
        assert_eq!(b.on_ac, Some(false), "mains offline = on battery");
        assert_eq!(b.energy_now_wh, Some(42.1), "energy_now µWh -> Wh");
        assert_eq!(b.energy_full_wh, Some(84.0), "energy_full µWh -> Wh");
        // 42.1 Wh / 8.5 W * 60 = 297.17… min, truncated.
        assert_eq!(b.remaining_min, Some(297), "runway derived from energy_now_wh/power_w");
        // WiFi: coldspot's signal relay, now an array.
        assert_eq!(t.wifis.len(), 1);
        let w = &t.wifis[0];
        assert_eq!(w.iface, "wlan0");
        assert_eq!(w.signal_dbm, Some(-51));
        assert_eq!(w.link_quality, Some(61.0));
        assert!(w.active, "a data line means associated");
        // ssid/band/channel are live-only (need `iw`), not filled by probe_at.
        assert_eq!(w.ssid, None);
        assert_eq!(w.band_mhz, None);
        assert_eq!(w.channel, None);
    }

    #[test]
    fn missing_sysfs_is_all_none_not_a_panic() {
        let t = HostTelemetry::probe_at(Path::new("/nonexistent/root"));
        assert_eq!(t.platform_profile, None);
        assert!(t.platform_profile_choices.is_empty());
        assert_eq!(t.package_temp_c, None);
        assert_eq!(t.cpu_power_w, None);
        assert_eq!(t.cpu_energy_uj, None);
        assert_eq!(t.cpu_power_limit_w, None);
        assert_eq!(t.turbo_enabled, None);
        assert_eq!(t.epp, None);
        // The portability bar: a machine with none of this must probe clean.
        assert!(t.fans.is_empty());
        assert_eq!(t.battery, None);
        assert!(t.wifis.is_empty());
        assert!(t.gpus.is_empty());
    }

    #[test]
    fn nvidia_telemetry_parses_and_normalises_bdf() {
        // The real throttle scar shape: 210 MHz SM at 100% util.
        let csv = "00000000:01:00.0, 210, 1710, 52, 100, 8.00\n";
        let g = parse_nvidia_telemetry_csv(csv);
        assert_eq!(g.len(), 1);
        assert_eq!(g[0].bdf, "0000:01:00.0");
        assert_eq!(g[0].sm_clock_mhz, Some(210));
        assert_eq!(g[0].max_sm_clock_mhz, Some(1710));
        assert_eq!(g[0].temp_c, Some(52));
        assert_eq!(g[0].util_pct, Some(100));
        assert_eq!(g[0].power_w, Some(8.0));
        assert_eq!(g[0].runtime_status, None, "runtime_status comes from sysfs, not nvidia-smi");
        assert!(g[0].looks_throttled(), "210/1710 at 100% util is the throttle scar");
    }

    #[test]
    fn healthy_gpu_not_flagged_throttled() {
        let csv = "00000000:01:00.0, 1700, 1710, 70, 98, 45.5\n";
        let g = parse_nvidia_telemetry_csv(csv);
        assert!(!g[0].looks_throttled(), "near max clock is not a throttle");
        // Idle (low clock, low util) is also not a throttle.
        let idle = parse_nvidia_telemetry_csv("00000000:01:00.0, 210, 1710, 40, 0, 5.0\n");
        assert!(!idle[0].looks_throttled());
    }

    #[test]
    fn na_fields_become_none_not_dropped_rows() {
        let csv = "00000000:01:00.0, [N/A], [N/A], 45, [N/A], [N/A]\n";
        let g = parse_nvidia_telemetry_csv(csv);
        assert_eq!(g.len(), 1, "row kept even with N/A fields");
        assert_eq!(g[0].sm_clock_mhz, None);
        assert_eq!(g[0].temp_c, Some(45));
        assert_eq!(g[0].power_w, None);
        assert!(!g[0].looks_throttled(), "can't judge throttle without clocks+util");
    }

    #[test]
    fn parse_iw_link_reads_ssid_and_freq() {
        let sample = "\
Connected to aa:bb:cc:dd:ee:ff (on wlan0)
\tSSID: SomeNet
\tfreq: 5180
\tRX: 1234567 bytes (1234 packets)
\tTX: 123456 bytes (123 packets)
\tsignal: -51 dBm
\ttx bitrate: 866.7 MBit/s VHT-MCS 9 80MHz short GI VHT-NSS 2

\tbss flags:\tshort-slot-time
\tdtim period:\t2
\tbeacon int:\t100
";
        let (ssid, freq_mhz) = parse_iw_link(sample);
        assert_eq!(ssid.as_deref(), Some("SomeNet"));
        assert_eq!(freq_mhz, Some(5180));
    }

    #[test]
    fn parse_iw_link_not_connected_is_none() {
        let (ssid, freq_mhz) = parse_iw_link("Not connected.\n");
        assert_eq!(ssid, None);
        assert_eq!(freq_mhz, None);
    }

    #[test]
    fn channel_from_freq_maps_both_bands() {
        assert_eq!(channel_from_freq(5180), Some(36), "5GHz band");
        assert_eq!(channel_from_freq(2412), Some(1), "2.4GHz band");
        assert_eq!(channel_from_freq(6135), None, "6GHz (and anything else) is unmapped, not a guess");
    }
}
