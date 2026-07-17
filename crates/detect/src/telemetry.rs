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
    /// Per-GPU live clocks/temperature/utilisation (nvidia-smi).
    pub gpus: Vec<GpuTelemetry>,
}

/// Live per-GPU telemetry — the fields that reveal a throttle a static spec
/// can't.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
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
    /// Probe the live host.
    pub fn probe() -> Self {
        let mut t = Self::probe_at(Path::new("/"));
        t.gpus = probe_nvidia_telemetry();
        t
    }

    /// Read the sysfs-derived fields from a tree rooted at `root` (so tests
    /// point it at a fixture). The GPU list is NOT filled here — that needs
    /// nvidia-smi; [`probe`] adds it.
    pub fn probe_at(root: &Path) -> Self {
        let acpi = root.join("sys/firmware/acpi");
        let platform_profile = read_trimmed(&acpi.join("platform_profile"));
        let platform_profile_choices = read_trimmed(&acpi.join("platform_profile_choices"))
            .map(|s| s.split_whitespace().map(str::to_string).collect())
            .unwrap_or_default();
        let package_temp_c = read_pkg_temp(&root.join("sys/class/thermal"));
        HostTelemetry {
            platform_profile,
            platform_profile_choices,
            package_temp_c,
            gpus: Vec::new(),
        }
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

fn probe_nvidia_telemetry() -> Vec<GpuTelemetry> {
    let Ok(o) = Command::new("nvidia-smi")
        .args([
            "--query-gpu=pci.bus_id,clocks.sm,clocks.max.sm,temperature.gpu,utilization.gpu",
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
/// temperature.gpu,utilization.gpu --format=csv,noheader,nounits`. Fields
/// that read `[N/A]` (a GPU that doesn't report one) become None, not a parse
/// failure that drops the whole row.
pub fn parse_nvidia_telemetry_csv(s: &str) -> Vec<GpuTelemetry> {
    s.lines()
        .filter_map(|l| {
            let mut parts = l.split(',').map(str::trim);
            let bdf = normalise_nvidia_bdf(parts.next()?)?;
            let sm = parts.next().and_then(parse_u32_field);
            let max_sm = parts.next().and_then(parse_u32_field);
            let temp = parts.next().and_then(parse_u32_field);
            let util = parts.next().and_then(parse_u32_field);
            Some(GpuTelemetry {
                bdf,
                sm_clock_mhz: sm,
                max_sm_clock_mhz: max_sm,
                temp_c: temp,
                util_pct: util,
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
    fn missing_sysfs_is_all_none_not_a_panic() {
        let t = HostTelemetry::probe_at(Path::new("/nonexistent/root"));
        assert_eq!(t.platform_profile, None);
        assert!(t.platform_profile_choices.is_empty());
        assert_eq!(t.package_temp_c, None);
    }

    #[test]
    fn nvidia_telemetry_parses_and_normalises_bdf() {
        // The real throttle scar shape: 210 MHz SM at 100% util.
        let csv = "00000000:01:00.0, 210, 1710, 52, 100\n";
        let g = parse_nvidia_telemetry_csv(csv);
        assert_eq!(g.len(), 1);
        assert_eq!(g[0].bdf, "0000:01:00.0");
        assert_eq!(g[0].sm_clock_mhz, Some(210));
        assert_eq!(g[0].max_sm_clock_mhz, Some(1710));
        assert_eq!(g[0].temp_c, Some(52));
        assert_eq!(g[0].util_pct, Some(100));
        assert!(g[0].looks_throttled(), "210/1710 at 100% util is the throttle scar");
    }

    #[test]
    fn healthy_gpu_not_flagged_throttled() {
        let csv = "00000000:01:00.0, 1700, 1710, 70, 98\n";
        let g = parse_nvidia_telemetry_csv(csv);
        assert!(!g[0].looks_throttled(), "near max clock is not a throttle");
        // Idle (low clock, low util) is also not a throttle.
        let idle = parse_nvidia_telemetry_csv("00000000:01:00.0, 210, 1710, 40, 0\n");
        assert!(!idle[0].looks_throttled());
    }

    #[test]
    fn na_fields_become_none_not_dropped_rows() {
        let csv = "00000000:01:00.0, [N/A], [N/A], 45, [N/A]\n";
        let g = parse_nvidia_telemetry_csv(csv);
        assert_eq!(g.len(), 1, "row kept even with N/A fields");
        assert_eq!(g[0].sm_clock_mhz, None);
        assert_eq!(g[0].temp_c, Some(45));
        assert!(!g[0].looks_throttled(), "can't judge throttle without clocks+util");
    }
}
