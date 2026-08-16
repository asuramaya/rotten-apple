//! Core CLASS as a first-class primitive (operator ruling `e7cbfa36`).
//!
//! `topology.rs` answers "which logical CPUs are P and which are E". This
//! answers the question the mesh actually asks: **what kind of capacity
//! does this node have, and which kind does this workload want?**
//!
//! WHY A CLASS AND NOT TWO VECTORS. The operator's ruling is that dom0's
//! pin to an E-core is DELIBERATE POLICY, not a misconfiguration: P-cores
//! are reserved for gaming and heavy work, and for phanspeed's battery and
//! thermal headroom. So core class is a POWER primitive as much as a
//! placement one — it is the knob where our placement authority and
//! phanspeed's thermal authority meet. A pair of `Vec<u32>` cannot carry
//! that meaning; a named class can, and every consumer downstream reads
//! the same word.
//!
//! WHY TYPED CAPACITY. A mesh scheduler handed `"20 cpus"` will place a
//! latency-sensitive guest on an E-core and a housekeeping daemon on a
//! P-core, and be exactly wrong twice. It must be told
//! `"12 P-threads, 8 E-threads, 1 socket, no NUMA, 64 GB"`. Build the
//! classes in from the start; a homogeneous server is then the DEGENERATE
//! CASE where one class holds everything, not a separate code path.
//!
//! THREADS VERSUS CORES, because the distinction bites on this hardware:
//! on Alder Lake the P-cores are SMT and appear as pairs of logical CPUs
//! sharing a `core_id`, while E-cores are single logical CPUs with
//! consecutive unique ids. So 6 physical P-cores present as 12 P-threads.
//! Report both — a scheduler sizing a cache-sensitive workload wants
//! cores, one sizing raw parallelism wants threads.

use crate::topology::CpuTopology;

/// What kind of execution resource this is. `Uniform` is not a fallback or
/// an error — it is the honest answer for every non-hybrid machine, which
/// is most servers, and the code path is the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CoreClass {
    /// Fast, power-hungry. Reserved by policy on this laptop.
    Performance,
    /// Slower, efficient. Where background work belongs, and where dom0
    /// deliberately lives.
    Efficiency,
    /// Non-hybrid machine: one undifferentiated pool.
    Uniform,
}

impl CoreClass {
    /// Short label for capacity reports and logs. Stable — the mesh may
    /// key on these strings, so a successor must not prettify them.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Performance => "P",
            Self::Efficiency => "E",
            Self::Uniform => "U",
        }
    }
}

/// One class's share of a node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassCapacity {
    pub class: CoreClass,
    /// Logical CPUs (what you pin to).
    pub threads: u32,
    /// Physical cores. Equals `threads` where there is no SMT.
    pub cores: u32,
    /// The actual logical CPU ids, so a caller can pin without re-probing.
    pub cpus: Vec<u32>,
}

/// A node's capacity, TYPED. This is what goes on the wire to the mesh.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedCapacity {
    pub classes: Vec<ClassCapacity>,
    pub sockets: u32,
    pub numa_nodes: u32,
    pub memory_mb: u64,
}

impl TypedCapacity {
    pub fn threads_of(&self, c: CoreClass) -> u32 {
        self.classes.iter().find(|k| k.class == c).map_or(0, |k| k.threads)
    }
    pub fn cpus_of(&self, c: CoreClass) -> &[u32] {
        self.classes.iter().find(|k| k.class == c).map_or(&[], |k| &k.cpus)
    }
    pub fn total_threads(&self) -> u32 {
        self.classes.iter().map(|k| k.threads).sum()
    }
    pub fn is_hybrid(&self) -> bool {
        self.classes.iter().filter(|k| k.threads > 0).count() > 1
    }

    /// The operator's own phrasing, and the ONLY form this should ever be
    /// reported in: "12 P-threads (6 cores), 8 E-threads (8 cores), 1
    /// socket, no NUMA, 64 GB". Never "20 cpus" — that number is a lie
    /// about what the hardware can do.
    pub fn report(&self) -> String {
        let mut parts: Vec<String> = self.classes.iter()
            .filter(|k| k.threads > 0)
            .map(|k| format!("{} {}-threads ({} cores)", k.threads, k.class.label(), k.cores))
            .collect();
        parts.push(format!("{} socket{}", self.sockets, plural(self.sockets)));
        parts.push(if self.numa_nodes <= 1 {
            "no NUMA".to_string()
        } else {
            format!("{} NUMA nodes", self.numa_nodes)
        });
        parts.push(format!("{} MB", self.memory_mb));
        parts.join(", ")
    }
}

fn plural(n: u32) -> &'static str { if n == 1 { "" } else { "s" } }

/// What a workload wants. Deliberately about INTENT, not about hardware —
/// the caller says what the work is like and placement resolves it, so a
/// manifest written for this laptop still means something on a
/// homogeneous server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    /// Latency- or throughput-sensitive: gaming, a desktop guest's
    /// foreground work, a build.
    Performance,
    /// Housekeeping that must not steal a P-core: dom0, governors,
    /// watchers, log shippers.
    Background,
    /// Genuinely indifferent.
    Any,
}

/// Resolve intent against real hardware. Returns the logical CPUs to pin
/// to, and the class actually chosen — which may not be the one asked for,
/// and callers should log the difference rather than assume they got it.
pub fn resolve(cap: &TypedCapacity, want: Placement) -> (CoreClass, Vec<u32>) {
    let pick = |c: CoreClass| (c, cap.cpus_of(c).to_vec());
    let has = |c: CoreClass| cap.threads_of(c) > 0;

    match want {
        // A background workload on a hybrid box belongs on E — that is the
        // operator's dom0 policy generalized. On a uniform box there is
        // nowhere else to be, and that is fine, not a downgrade.
        Placement::Background if has(CoreClass::Efficiency) => pick(CoreClass::Efficiency),
        Placement::Performance if has(CoreClass::Performance) => pick(CoreClass::Performance),
        // Indifferent work on a hybrid box goes to E, not to "everything":
        // leaving the P-cores unclaimed is the entire point of reserving
        // them, and "Any" must not quietly erode that reservation.
        Placement::Any if has(CoreClass::Efficiency) => pick(CoreClass::Efficiency),
        _ if has(CoreClass::Uniform) => pick(CoreClass::Uniform),
        // Hybrid box, but the class we wanted is empty: fall back to
        // whatever exists rather than returning nothing to pin to.
        _ => cap.classes.iter().find(|k| k.threads > 0)
                .map_or((CoreClass::Uniform, Vec::new()), |k| (k.class, k.cpus.clone())),
    }
}

/// Build a typed capacity from a probed topology plus the facts topology
/// does not carry. `cores_for` maps a logical CPU to its physical core id
/// (`/sys/devices/system/cpu/cpuN/topology/core_id`); parametrized so this
/// is testable without sysfs.
pub fn typed_capacity(
    topo: &CpuTopology,
    sockets: u32,
    numa_nodes: u32,
    memory_mb: u64,
    core_id_of: impl Fn(u32) -> Option<u32>,
) -> TypedCapacity {
    let count_cores = |cpus: &[u32]| -> u32 {
        let mut ids: Vec<u32> = cpus.iter().filter_map(|c| core_id_of(*c)).collect();
        ids.sort_unstable();
        ids.dedup();
        // No core_id available (a VM, or sysfs absent): fall back to
        // "one core per thread" rather than reporting zero cores, which
        // would read as "no CPU" to anything downstream.
        if ids.is_empty() { cpus.len() as u32 } else { ids.len() as u32 }
    };

    let classes = if topo.is_hybrid {
        vec![
            ClassCapacity {
                class: CoreClass::Performance,
                threads: topo.p_cores.len() as u32,
                cores: count_cores(&topo.p_cores),
                cpus: topo.p_cores.clone(),
            },
            ClassCapacity {
                class: CoreClass::Efficiency,
                threads: topo.e_cores.len() as u32,
                cores: count_cores(&topo.e_cores),
                cpus: topo.e_cores.clone(),
            },
        ]
    } else {
        vec![ClassCapacity {
            class: CoreClass::Uniform,
            threads: topo.all_cpus.len() as u32,
            cores: count_cores(&topo.all_cpus),
            cpus: topo.all_cpus.clone(),
        }]
    };
    TypedCapacity { classes, sockets, numa_nodes, memory_mb }
}

/// Read a logical CPU's physical core id from sysfs.
pub fn sysfs_core_id(cpu: u32) -> Option<u32> {
    std::fs::read_to_string(format!("/sys/devices/system/cpu/cpu{cpu}/topology/core_id"))
        .ok()?.trim().parse().ok()
}

/// Count distinct physical packages (sockets) from sysfs; 1 when unknown.
pub fn sysfs_sockets() -> u32 {
    let mut ids: Vec<String> = Vec::new();
    let Ok(rd) = std::fs::read_dir("/sys/devices/system/cpu") else { return 1 };
    for e in rd.flatten() {
        let p = e.path().join("topology/physical_package_id");
        if let Ok(v) = std::fs::read_to_string(&p) {
            let v = v.trim().to_string();
            if !ids.contains(&v) { ids.push(v); }
        }
    }
    if ids.is_empty() { 1 } else { ids.len() as u32 }
}

/// Count NUMA nodes from sysfs; 1 when unknown (the common laptop case).
pub fn sysfs_numa_nodes() -> u32 {
    let Ok(rd) = std::fs::read_dir("/sys/devices/system/node") else { return 1 };
    let n = rd.flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("node"))
        .count() as u32;
    n.max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The operator's actual laptop: 6 P-cores SMT (12 threads, core ids
    /// paired) + 8 E-cores (8 threads, unique ids).
    fn alder_lake() -> CpuTopology {
        CpuTopology {
            logical_cpus: 20,
            p_cores: (0..12).collect(),
            e_cores: (12..20).collect(),
            all_cpus: (0..20).collect(),
            is_hybrid: true,
        }
    }
    /// P-cores pair up on core_id, E-cores do not.
    fn alder_core_id(cpu: u32) -> Option<u32> {
        Some(if cpu < 12 { cpu / 2 } else { cpu })
    }

    fn uniform(n: u32) -> CpuTopology {
        CpuTopology {
            logical_cpus: n, p_cores: vec![], e_cores: vec![],
            all_cpus: (0..n).collect(), is_hybrid: false,
        }
    }

    #[test]
    fn the_report_is_typed_and_never_says_just_cpus() {
        let cap = typed_capacity(&alder_lake(), 1, 1, 65536, alder_core_id);
        let r = cap.report();
        assert!(r.contains("12 P-threads (6 cores)"), "{r}");
        assert!(r.contains("8 E-threads (8 cores)"), "{r}");
        assert!(r.contains("1 socket"), "{r}");
        assert!(r.contains("no NUMA"), "{r}");
        assert!(!r.contains("20 cpus"), "the flat count is the lie this exists to prevent: {r}");
        assert_eq!(cap.total_threads(), 20, "the flat number still EXISTS, it just isn't the report");
    }

    #[test]
    fn smt_pairs_collapse_to_physical_cores() {
        let cap = typed_capacity(&alder_lake(), 1, 1, 65536, alder_core_id);
        let p = cap.classes.iter().find(|k| k.class == CoreClass::Performance).unwrap();
        assert_eq!((p.threads, p.cores), (12, 6), "6 SMT P-cores present as 12 threads");
        let e = cap.classes.iter().find(|k| k.class == CoreClass::Efficiency).unwrap();
        assert_eq!((e.threads, e.cores), (8, 8), "E-cores have no SMT");
    }

    #[test]
    fn a_homogeneous_server_is_the_degenerate_case_not_a_special_path() {
        let cap = typed_capacity(&uniform(64), 2, 2, 512 * 1024, |c| Some(c / 2));
        assert!(!cap.is_hybrid());
        assert_eq!(cap.threads_of(CoreClass::Uniform), 64);
        assert_eq!(cap.threads_of(CoreClass::Performance), 0);
        let r = cap.report();
        assert!(r.contains("64 U-threads (32 cores)"), "{r}");
        assert!(r.contains("2 sockets") && r.contains("2 NUMA nodes"), "{r}");
    }

    #[test]
    fn background_work_lands_on_e_cores_which_is_dom0s_policy_generalized() {
        let cap = typed_capacity(&alder_lake(), 1, 1, 65536, alder_core_id);
        let (class, cpus) = resolve(&cap, Placement::Background);
        assert_eq!(class, CoreClass::Efficiency);
        assert_eq!(cpus, (12..20).collect::<Vec<u32>>());
    }

    #[test]
    fn performance_work_gets_the_p_cores() {
        let cap = typed_capacity(&alder_lake(), 1, 1, 65536, alder_core_id);
        let (class, cpus) = resolve(&cap, Placement::Performance);
        assert_eq!(class, CoreClass::Performance);
        assert_eq!(cpus.len(), 12);
    }

    #[test]
    fn indifferent_work_must_not_quietly_erode_the_p_core_reservation() {
        // "Any" is the dangerous one: the obvious implementation hands back
        // every CPU, and then a stream of indifferent workloads consumes
        // exactly the headroom the reservation exists to protect.
        let cap = typed_capacity(&alder_lake(), 1, 1, 65536, alder_core_id);
        let (class, _) = resolve(&cap, Placement::Any);
        assert_eq!(class, CoreClass::Efficiency,
                   "Any must prefer E on hybrid hardware, never the whole machine");
    }

    #[test]
    fn intent_still_resolves_on_hardware_that_has_no_classes() {
        // A manifest written for this laptop must still mean something on
        // a homogeneous server -- that is why Placement is about intent.
        let cap = typed_capacity(&uniform(8), 1, 1, 16384, |c| Some(c));
        for want in [Placement::Performance, Placement::Background, Placement::Any] {
            let (class, cpus) = resolve(&cap, want);
            assert_eq!(class, CoreClass::Uniform, "{want:?}");
            assert_eq!(cpus.len(), 8, "{want:?}");
        }
    }

    #[test]
    fn missing_core_ids_report_one_core_per_thread_not_zero() {
        // In a VM sysfs may not expose core_id at all. Reporting 0 cores
        // would read downstream as "this node has no CPU".
        let cap = typed_capacity(&uniform(4), 1, 1, 4096, |_| None);
        assert_eq!(cap.classes[0].cores, 4);
    }

    /// Probes the REAL machine. Asserts only invariants that hold on any
    /// hardware, so it is not a fixture in disguise — its job is to prove
    /// the sysfs readers actually work, which no fixture can. Run with
    /// `--nocapture` to read the live report.
    #[test]
    fn the_sysfs_readers_work_on_whatever_machine_this_is() {
        let topo = CpuTopology::probe();
        let cap = typed_capacity(&topo, sysfs_sockets(), sysfs_numa_nodes(),
                                 0, sysfs_core_id);
        println!("\n  live capacity: {}\n", cap.report());
        assert!(cap.total_threads() > 0, "a machine with no threads is not running this test");
        assert!(cap.sockets >= 1);
        assert!(cap.numa_nodes >= 1);
        for k in &cap.classes {
            assert!(k.cores <= k.threads,
                    "{:?}: {} cores cannot exceed {} threads", k.class, k.cores, k.threads);
            assert_eq!(k.threads as usize, k.cpus.len(), "{:?}: thread count must match cpu list", k.class);
        }
        // Whatever this machine is, intent must resolve to something pinnable.
        let (_, cpus) = resolve(&cap, Placement::Background);
        assert!(!cpus.is_empty(), "background work must always have somewhere to go");
    }

    #[test]
    fn class_labels_are_stable_because_the_mesh_may_key_on_them() {
        assert_eq!(CoreClass::Performance.label(), "P");
        assert_eq!(CoreClass::Efficiency.label(), "E");
        assert_eq!(CoreClass::Uniform.label(), "U");
    }
}
