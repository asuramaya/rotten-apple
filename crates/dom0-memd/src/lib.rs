//! dom0 memory governor — the dynamic-RAM policy for a ThinDom0's Domain-0.
//!
//! # Why this exists
//!
//! A ThinDom0 must boot with enough RAM to unpack the initramfs into a
//! tmpfs rootfs (the transient peak that historically bricked boots when set
//! too low — see `bootstrapper::thin_dom0::THINDOM0_DOM0_MEM_MB`). But that
//! boot-time size is *wasteful* at steady state: every MiB dom0 holds is a
//! MiB the user-desktop guest can't have. The doctrine
//! ([[feedback_dom0_sizing]]) is a 1 GiB steady-state dom0.
//!
//! So dom0 boots high and then this governor balloons it **down** to the
//! steady floor once the unpack memory is freed, and **up** again on demand
//! when guests or memory pressure need the headroom. The whole policy is the
//! pure [`decide_target`] function; everything else here is thin I/O around
//! `/proc/meminfo` and `xl`.
//!
//! # Policy (events + watermark floor)
//!
//! Each tick we compute a target from two independent inputs, and the more
//! demanding one wins:
//!
//!   * **Reservation floor (declarative "events"):** every running guest
//!     imposes dom0-side cost (blkback/netback grant tables, xenstore, and a
//!     qemu device model for HVM guests). We reserve `per_guest_mb` per guest
//!     on top of the steady floor. Declarative — recomputed from the live
//!     `xl list` each tick, so a missed create/destroy event can't leave the
//!     reservation stale.
//!   * **Watermark pressure:** if dom0's own `MemAvailable` drops below the
//!     low watermark we grow a step; if it rises comfortably above the high
//!     watermark we reclaim a step back toward the floor. A dead-band between
//!     the two, plus the minimum step, keeps it from thrashing.
//!
//! The target is always clamped to `[floor, max]` — the reservation floor and
//! the `max` ceiling both override the watermark, so a fresh guest forces an
//! immediate grow even with no pressure, and pressure can never push dom0
//! past the `dom0_mem=...,max:` ceiling the hypervisor was booted with.

use std::io;
use std::process::Command;
use std::thread::sleep;
use std::time::Duration;

/// Tunable governor policy. All memory values are MiB.
///
/// Defaults mirror the ThinDom0 doctrine: `steady_mb` is the 1 GiB resting
/// floor, `max_mb` matches the `dom0_mem=...,max:` ceiling baked into the Xen
/// cmdline by `bootstrapper::thin_dom0` (keep them in sync — the governor
/// clamps to `max_mb`, but if it exceeds the hypervisor's ceiling the balloon
/// grow simply fails and is logged).
#[derive(Debug, Clone, Copy)]
pub struct GovernorConfig {
    /// Resting target; dom0 is never ballooned below this (plus reservation).
    pub steady_mb: u64,
    /// Hard ceiling; dom0 is never ballooned above this.
    pub max_mb: u64,
    /// dom0-side RAM reserved per running guest domain.
    pub per_guest_mb: u64,
    /// Grow when `MemAvailable` falls below this many MiB. ABSOLUTE, not a
    /// percent: a percent watermark shrinks with its own denominator, so as
    /// the governor walked dom0 down, "12% of what's left" quietly became a
    /// margin thinner than one fork storm — dom0 OOM-deadlocked while the
    /// governor held in its dead-band reading 21% available (sim, 2026-07-14).
    pub grow_below_avail_mb: u64,
    /// Reclaim toward the floor only while `MemAvailable` exceeds this many
    /// MiB. Absolute, same reasoning as `grow_below_avail_mb`.
    pub shrink_above_avail_mb: u64,
    /// Floor margin above dom0's *used* memory (`MemTotal - MemAvailable`).
    /// ThinDom0's rootfs is unreclaimable tmpfs (~300-700 MiB, RAM is the
    /// root filesystem) — a fixed floor that undercuts `used` is a suicide
    /// order the balloon driver will happily execute. It also absorbs the
    /// balloon-target bias: `xl mem-set N` lands `MemTotal` ~200 MiB below N
    /// (the target is Xen-allocation space; MemTotal excludes kernel
    /// reservations), so the floor must carry that slack too.
    pub headroom_mb: u64,
    /// Grow/shrink increment applied per adjustment.
    pub step_mb: u64,
    /// Ignore target moves smaller than this — the anti-thrash dead-band.
    pub dead_band_mb: u64,
    /// Poll/adjust interval.
    pub tick: Duration,
}

impl Default for GovernorConfig {
    fn default() -> Self {
        Self {
            steady_mb: 1024,
            max_mb: 4096,
            per_guest_mb: 256,
            grow_below_avail_mb: 384,
            shrink_above_avail_mb: 768,
            headroom_mb: 512,
            step_mb: 256,
            dead_band_mb: 128,
            tick: Duration::from_secs(2),
        }
    }
}

/// One reading of dom0's own memory, in MiB. `total_mb` is dom0's *current*
/// allocation (Xen updates `MemTotal` as the balloon moves), so we treat it
/// as the current target — this makes the loop self-correcting even if
/// something outside the governor runs `xl mem-set`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemSample {
    pub available_mb: u64,
    pub total_mb: u64,
    /// `CmaTotal` — memory reserved for the Contiguous Memory Allocator.
    /// CMA pages are counted in MemFree/MemAvailable but UNMOVABLE kernel
    /// allocations (every fork, every page table) may not use them, and the
    /// Xen balloon driver won't return them to Xen. On Ubuntu 7.0 under Xen
    /// PV this is ~1.1 GiB: balloon dom0 below used+CmaTotal and the kernel
    /// OOM-kills the process table while meminfo swears a gigabyte is free
    /// (order-0 GFP_KERNEL OOMs, free_cma ≈ free — sim, 2026-07-14).
    pub cma_total_mb: u64,
    /// `CmaFree`. Sane kernels keep this ≤ CmaTotal. Under Xen PV on Ubuntu
    /// 7.0, ballooning dom0 down CORRUPTS this counter — free pages get
    /// tagged CMA-free with CmaTotal=0, the watermark check subtracts them
    /// from usable free, and the allocator starves ON PAPER while the buddy
    /// lists hold a gigabyte. `CmaFree > CmaTotal` is the tell.
    pub cma_free_mb: u64,
}

impl MemSample {
    /// The impossible pair: more CMA free than CMA exists. This is the
    /// signature of balloon-poisoned free-page accounting (sim, 2026-07-14)
    /// — after it appears, meminfo can no longer be trusted and NO further
    /// balloon command is safe.
    pub fn accounting_poisoned(&self) -> bool {
        self.cma_free_mb > self.cma_total_mb
    }
}

impl MemSample {
    /// `MemAvailable` as a percent of `MemTotal`. Empty total reads as 100%
    /// (fully slack) so a bogus sample never triggers a spurious grow.
    pub fn available_pct(&self) -> u64 {
        if self.total_mb == 0 {
            100
        } else {
            self.available_mb.saturating_mul(100) / self.total_mb
        }
    }
}

/// The entire policy, as a pure function so it can be exhaustively tested
/// without touching `/proc` or `xl`. Returns the next dom0 memory target in
/// MiB, or `None` to hold (the move would be within the dead-band).
pub fn decide_target(
    cfg: &GovernorConfig,
    sample: MemSample,
    guests: u64,
    current_mb: u64,
) -> Option<u64> {
    let reserve = guests.saturating_mul(cfg.per_guest_mb);
    // The floor is the configured resting size OR dom0's actual unreclaimable
    // footprint plus headroom — whichever is HIGHER — plus the per-guest
    // reservation, capped at the ceiling. The used-based term is what makes a
    // RAM-rooted dom0 (initramfs tmpfs is the root filesystem) safe to
    // govern: a floor that undercuts `used` is a suicide order, and the sim
    // proved the balloon driver executes it (OOM deadlock, 2026-07-14).
    let used = sample.total_mb.saturating_sub(sample.available_mb);
    // CMA is a phantom: free to meminfo, forbidden to unmovable kernel
    // allocations, and skipped by the balloon driver. dom0's real minimum
    // is what it uses + what CMA hoards + headroom — undercut that and
    // order-0 allocations OOM while MemAvailable reads a gigabyte.
    let floor = cfg.steady_mb
        .max(used
            .saturating_add(sample.cma_total_mb)
            .saturating_add(cfg.headroom_mb))
        .saturating_add(reserve)
        .min(cfg.max_mb);

    // Watermark nudge around the current size — absolute MiB thresholds,
    // never percentages (a percent of a shrinking denominator approves its
    // own starvation).
    let mut desired = current_mb;
    if sample.available_mb < cfg.grow_below_avail_mb {
        desired = current_mb.saturating_add(cfg.step_mb);
    } else if sample.available_mb > cfg.shrink_above_avail_mb {
        desired = current_mb.saturating_sub(cfg.step_mb);
    }

    // Floor + ceiling always win over the watermark: this is what forces an
    // immediate grow when a new guest lifts the reservation floor above the
    // current size, and what caps pressure-driven growth at the ceiling.
    let desired = desired.clamp(floor, cfg.max_mb);

    if desired.abs_diff(current_mb) < cfg.dead_band_mb {
        None
    } else {
        Some(desired)
    }
}

/// Parse `/proc/meminfo` text into a [`MemSample`] (kB fields → MiB). Returns
/// `None` if either `MemTotal` or `MemAvailable` is absent/unparseable.
pub fn parse_meminfo(s: &str) -> Option<MemSample> {
    let mut total = None;
    let mut avail = None;
    let mut cma = None;
    let mut cma_free = None;
    for line in s.lines() {
        if let Some(v) = line.strip_prefix("MemTotal:") {
            total = parse_kb_field(v);
        } else if let Some(v) = line.strip_prefix("MemAvailable:") {
            avail = parse_kb_field(v);
        } else if let Some(v) = line.strip_prefix("CmaTotal:") {
            cma = parse_kb_field(v);
        } else if let Some(v) = line.strip_prefix("CmaFree:") {
            cma_free = parse_kb_field(v);
        }
    }
    Some(MemSample {
        total_mb: total?,
        available_mb: avail?,
        // Absent on !CONFIG_CMA kernels — then there is nothing to protect.
        cma_total_mb: cma.unwrap_or(0),
        cma_free_mb: cma_free.unwrap_or(0),
    })
}

/// Parse a `/proc/meminfo` value field like `"  4096000 kB"` → MiB.
fn parse_kb_field(v: &str) -> Option<u64> {
    v.split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()
        .map(|kb| kb / 1024)
}

/// Count guest domains (everything except Domain-0) from `xl list` stdout.
/// Columns are `Name  ID  Mem  VCPUs  State  Time(s)`; Domain-0 is ID 0. A
/// line whose second column isn't a number (the header, blank lines) is
/// skipped, so a malformed/empty capture yields 0 guests — the safe default
/// (floor collapses to steady; the watermark still protects dom0).
pub fn parse_guest_count(xl_list_stdout: &str) -> u64 {
    xl_list_stdout
        .lines()
        .filter_map(|l| l.split_whitespace().nth(1))
        .filter_map(|id| id.parse::<u64>().ok())
        .filter(|&id| id != 0)
        .count() as u64
}

// --------------------------------------------------------------------------
// I/O wrappers — the only impure surface.

fn read_sample() -> io::Result<MemSample> {
    let text = std::fs::read_to_string("/proc/meminfo")?;
    parse_meminfo(&text)
        .ok_or_else(|| io::Error::other("meminfo missing MemTotal/MemAvailable"))
}

fn read_guest_count() -> u64 {
    match Command::new("xl").arg("list").output() {
        Ok(out) if out.status.success() => {
            parse_guest_count(&String::from_utf8_lossy(&out.stdout))
        }
        // `xl list` failing (control plane not up yet) → assume no guests.
        _ => 0,
    }
}

/// The exact argument `xl mem-set` receives. The `m` suffix is LOAD-BEARING:
/// xl's default unit is **kiB** (xl(1): "The default unit is kiB"), so an
/// unsuffixed `3840` means 3.75 MiB — a balloon target that annihilates
/// dom0's memory in about a second (OOM storm with nothing killable, then
/// "System is deadlocked on memory" panic, then Xen reboots the machine).
///
/// This bug shipped dormant for the governor's whole life: every `xl mem-set`
/// failed against the unseeded xenstore (no /local/domain/0 identity — the
/// same missing seeding that made every guest create die ERROR_INVAL), so the
/// broken value never reached the balloon driver. The 2026-07-14 xenstore fix
/// made mem-set WORK for the first time, and the first working write killed
/// the domain — caught in the QEMU sim (runs 2-4), which is the only reason
/// it never killed the metal box.
pub fn mem_set_arg(target_mb: u64) -> String {
    format!("{target_mb}m")
}

/// Set Domain-0's balloon target — the same target the libxl backend sets via
/// `libxl_set_memory_target`, just driven through the tool so this crate
/// carries no libxl linkage.
fn set_dom0_target(target_mb: u64) -> io::Result<()> {
    let status = Command::new("xl")
        .args(["mem-set", "0", &mem_set_arg(target_mb)])
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "xl mem-set 0 {target_mb}m exited {status}"
        )))
    }
}

/// Run the governor loop forever. Each tick: sample dom0 memory, census the
/// guests, decide, and apply. Never returns under normal operation; a fatal
/// I/O error reading `/proc/meminfo` propagates so the caller can log + exit
/// (init respawns nothing here — a dead governor just means dom0 holds its
/// last size, which is safe).
pub fn run(cfg: GovernorConfig) -> io::Result<()> {
    eprintln!(
        "[dom0-memd] governor up: steady={} max={} per_guest={} grow<{}M shrink>{}M headroom={} step={} tick={:?}",
        cfg.steady_mb, cfg.max_mb, cfg.per_guest_mb,
        cfg.grow_below_avail_mb, cfg.shrink_above_avail_mb, cfg.headroom_mb,
        cfg.step_mb, cfg.tick,
    );
    let mut prev_total: Option<u64> = None;
    loop {
        let sample = read_sample()?;
        let guests = read_guest_count();
        let current = sample.total_mb;
        // Never command a moving actuator. The balloon takes time to reach a
        // target and `xl mem-set N` lands MemTotal ~200 MiB below N (the
        // target counts kernel reservations, MemTotal doesn't) — stepping
        // from a still-moving reading compounds that bias into a descent
        // ~2x steeper than intended (sim, 2026-07-14). Wait for MemTotal to
        // hold still across a tick before deciding anything.
        // Balloon-poisoned accounting: CmaFree above CmaTotal means the
        // kernel's free-page bookkeeping has been corrupted by prior balloon
        // activity (Ubuntu 7.0 under Xen PV does this) — meminfo is no
        // longer a gauge, so PARK: no command will ever be safe again this
        // boot. dom0 holds its current size, which is always safe.
        if sample.accounting_poisoned() {
            eprintln!(
                "[dom0-memd] PARKED: CmaFree {}M > CmaTotal {}M — balloon has \
                 poisoned free-page accounting; refusing to balloon again \
                 this boot (dom0 holds {current} MiB)",
                sample.cma_free_mb, sample.cma_total_mb,
            );
            return Ok(());
        }
        let settled =
            prev_total.map_or(true, |p| p.abs_diff(current) <= cfg.dead_band_mb);
        prev_total = Some(current);
        if !settled {
            sleep(cfg.tick);
            continue;
        }
        if let Some(target) = decide_target(&cfg, sample, guests, current) {
            let dir = if target > current { "grow" } else { "shrink" };
            match set_dom0_target(target) {
                Ok(()) => eprintln!(
                    "[dom0-memd] {dir} {current}->{target} MiB (avail {}M, cma {}M, {guests} guest(s))",
                    sample.available_mb, sample.cma_total_mb,
                ),
                Err(e) => eprintln!("[dom0-memd] set target {target} failed: {e}"),
            }
        }
        sleep(cfg.tick);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> GovernorConfig {
        GovernorConfig::default()
    }

    fn sample(available_mb: u64, total_mb: u64) -> MemSample {
        MemSample { available_mb, total_mb, cma_total_mb: 0, cma_free_mb: 0 }
    }

    #[test]
    fn poisoned_accounting_signature_detected() {
        // CmaFree above CmaTotal is impossible under sane bookkeeping — it
        // is the signature of balloon-corrupted free-page accounting
        // (CmaTotal:0 / CmaFree:1GB observed in the sim after ballooning
        // 4096→1479 under Xen PV). The governor parks on it.
        let poisoned = MemSample {
            available_mb: 1072, total_mb: 1479, cma_total_mb: 0, cma_free_mb: 1071,
        };
        assert!(poisoned.accounting_poisoned());
        assert!(!sample(1000, 2000).accounting_poisoned());
        let sane_cma = MemSample {
            available_mb: 1000, total_mb: 2000, cma_total_mb: 512, cma_free_mb: 500,
        };
        assert!(!sane_cma.accounting_poisoned());
    }

    #[test]
    fn cma_reservation_raises_the_floor() {
        let c = cfg();
        // The Ubuntu-7.0-under-Xen shape: ~1.1 GiB CmaTotal, ~470 MiB used,
        // slack availability. Without the CMA term the governor walks dom0
        // to ~1.5 GiB and the kernel OOMs order-0 allocations while meminfo
        // reads a gigabyte free (free_cma ≈ free). Floor must be
        // used(470) + cma(1100) + headroom(512) = 2082.
        let s = MemSample { available_mb: 2000, total_mb: 2470, cma_total_mb: 1100, cma_free_mb: 900 };
        // Slack (2000 > 768) wants a shrink to 2214, but the floor wins:
        assert_eq!(decide_target(&c, s, 0, 2470), Some(2214));
        // ...and once at the floor, no further shrink is issued.
        let s2 = MemSample { available_mb: 1700, total_mb: 2170, cma_total_mb: 1100, cma_free_mb: 900 };
        assert_eq!(decide_target(&c, s2, 0, 2170), None);
    }

    #[test]
    fn mem_set_arg_carries_explicit_mib_suffix() {
        // xl mem-set's default unit is kiB (xl(1)). An unsuffixed MiB count
        // is a target ~1000x too small — the balloon driver obeys it within
        // a second and dom0 dies "System is deadlocked on memory". The sim
        // caught this the very first time mem-set stopped failing (2026-07-14);
        // this test keeps the suffix from ever being "simplified" away.
        assert_eq!(mem_set_arg(3840), "3840m");
        assert_eq!(mem_set_arg(1024), "1024m");
        assert!(mem_set_arg(u64::MAX).ends_with('m'));
    }

    #[test]
    fn boot_high_reclaims_toward_steady_when_slack() {
        // dom0 booted at 1536 with tons free (>30% avail) → shrink a step.
        let c = cfg();
        let s = sample(1400, 1536); // ~91% available
        assert_eq!(decide_target(&c, s, 0, 1536), Some(1536 - c.step_mb));
    }

    #[test]
    fn reclaim_stops_at_steady_floor() {
        let c = cfg();
        // At 1152 with slack, one step down would be 896 but the floor is 1024.
        let s = sample(1000, 1152);
        assert_eq!(decide_target(&c, s, 0, 1152), Some(1024));
        // Already at the floor with slack → nothing to do.
        let s2 = sample(950, 1024);
        assert_eq!(decide_target(&c, s2, 0, 1024), None);
    }

    #[test]
    fn pressure_grows_a_step() {
        let c = cfg();
        // 51 MiB available (< 384 grow watermark) → grow. The used-based
        // floor outbids the single step: used = 1024-51 = 973, floor =
        // 973+512 = 1485 — pressure relief jumps straight to safe headroom
        // instead of trickling 256 MiB per tick while the OOM killer works.
        let s = sample(51, 1024);
        assert_eq!(decide_target(&c, s, 0, 1024), Some(1485));
    }

    #[test]
    fn pressure_growth_capped_at_max() {
        let c = cfg();
        let s = sample(100, 4096); // low avail at the ceiling
        assert_eq!(decide_target(&c, s, 0, 4096), None); // already max, can't grow
        let s2 = sample(100, 3968);
        assert_eq!(decide_target(&c, s2, 0, 3968), Some(4096)); // grow clamps to max
    }

    #[test]
    fn new_guest_forces_grow_to_reservation_floor_without_pressure() {
        let c = cfg();
        // Two guests lift the reservation, and the used-based floor stacks
        // with it: used = 1536-600 = 936, used+headroom = 1448 (beats the
        // 1024 steady), floor = 1448 + 2*256 = 1960 → forced grow with no
        // watermark pressure at all (600 sits mid-band).
        let s = sample(600, 1536);
        assert_eq!(decide_target(&c, s, 2, 1536), Some(1960));
    }

    #[test]
    fn guest_reservation_never_exceeds_ceiling() {
        let c = cfg();
        // 20 guests would want 1024 + 20*256, but the ceiling is 4096.
        let s = sample(100, 1024);
        assert_eq!(decide_target(&c, s, 20, 1024), Some(4096));
    }

    #[test]
    fn dead_band_holds_small_moves() {
        let mut c = cfg();
        c.step_mb = 64; // smaller than the 128 dead-band
        let s = sample(1000, 1152); // slack → would shrink 64, below dead-band
        assert_eq!(decide_target(&c, s, 0, 1152), None);
    }

    #[test]
    fn mid_band_holds_when_above_floor() {
        let c = cfg();
        // Comfortable size, mid-band availability (384 < 500 < 768), no
        // guests → hold, don't reclaim memory that's in use. The used-based
        // floor (1036+512 = 1548) sits within the dead-band of current, so
        // no move is issued.
        let s = sample(500, 1536);
        assert_eq!(decide_target(&c, s, 0, 1536), None);
    }

    #[test]
    fn floor_never_undercuts_used_memory() {
        let c = cfg();
        // THE spiral guard (sim, 2026-07-14): dom0's rootfs is unreclaimable
        // tmpfs, and the balloon lands ~200 MiB below every command. Slack
        // availability must never shrink dom0 into its own working set.
        // Heavy working set, slack watermark: used = 2048-800 = 1248 →
        // floor = 1760; the 256-step shrink to 1792 stays above it.
        let heavy = sample(800, 2048);
        assert_eq!(decide_target(&c, heavy, 0, 2048), Some(1792));
        // At 1792 the same working set leaves 544 available (mid-band → no
        // nudge) and the floor (1760) sits within the dead-band of current →
        // HOLD. The old percent policy read this exact shape as "21% free,
        // keep waiting" while forks starved.
        let heavy2 = sample(544, 1792);
        assert_eq!(decide_target(&c, heavy2, 0, 1792), None);
    }

    #[test]
    fn meminfo_parses_kb_to_mib() {
        let text = "MemTotal:        1048576 kB\nMemFree:  10 kB\nMemAvailable:  524288 kB\n";
        assert_eq!(parse_meminfo(text), Some(sample(512, 1024)));
    }

    #[test]
    fn meminfo_missing_field_is_none() {
        assert_eq!(parse_meminfo("MemTotal: 1048576 kB\n"), None);
    }

    #[test]
    fn guest_count_skips_dom0_and_header() {
        let xl = "\
Name                                        ID   Mem VCPUs      State   Time(s)
Domain-0                                     0  1024     1     r-----      12.3
ubuntu-desktop                               3  4096     4     -b----       4.5
scratch                                      7   512     1     -b----       0.1
";
        assert_eq!(parse_guest_count(xl), 2);
    }

    #[test]
    fn guest_count_empty_is_zero() {
        assert_eq!(parse_guest_count(""), 0);
        assert_eq!(parse_guest_count("Name ID Mem VCPUs State Time(s)\n"), 0);
    }

    #[test]
    fn available_pct_zero_total_is_slack() {
        assert_eq!(sample(0, 0).available_pct(), 100);
    }
}
