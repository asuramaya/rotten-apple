//! rotten-apple profile manifest schema.
//!
//! Mirrors the TOML schema in `manifests/*.example.toml` and the contract
//! in `design/architecture.md`. Hypervisor-agnostic: one [`Profile`] value
//! is consumed by every backend.
//!
//! # Example
//!
//! ```no_run
//! use rotten_apple_manifest::{Profile, BackendCapabilities};
//!
//! let p = Profile::load("manifests/ubuntu-desktop.example.toml").unwrap();
//! let caps = BackendCapabilities::xen_reference();
//! let issues = p.validate_against(&caps);
//! assert!(issues.is_empty(), "ubuntu-desktop should be valid on xen");
//! ```

use serde::{Deserialize, Deserializer, Serialize};
use std::fs;
use std::path::Path;

pub const SCHEMA_VERSION: &str = "1";

// ---------------------------------------------------------------------------
// Errors

#[derive(Debug)]
pub enum LoadError {
    Io(std::io::Error),
    Toml(toml::de::Error),
    Parse(ParseError),
}

#[derive(Debug, Clone)]
pub enum ParseError {
    BadSize(String),
    BadDuration(String),
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ParseError::BadSize(s)     => write!(f, "unparseable size: {s:?}"),
            ParseError::BadDuration(s) => write!(f, "unparseable duration: {s:?}"),
        }
    }
}
impl std::error::Error for ParseError {}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoadError::Io(e)    => write!(f, "io: {e}"),
            LoadError::Toml(e)  => write!(f, "toml: {e}"),
            LoadError::Parse(e) => write!(f, "parse: {e:?}"),
        }
    }
}
impl std::error::Error for LoadError {}

impl From<std::io::Error>     for LoadError { fn from(e: std::io::Error)     -> Self { LoadError::Io(e) } }
impl From<toml::de::Error>    for LoadError { fn from(e: toml::de::Error)    -> Self { LoadError::Toml(e) } }
impl From<ParseError>         for LoadError { fn from(e: ParseError)         -> Self { LoadError::Parse(e) } }

// ---------------------------------------------------------------------------
// Primitive parsers

/// Parse `"56G"` / `"256M"` / `"1.5G"` → bytes (binary multipliers, kB=1024).
/// Bare numbers (no suffix) are bytes.
pub fn parse_size_bytes(spec: &str) -> Result<u64, ParseError> {
    let s = spec.trim();
    let split_at = s.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(s.len());
    let (digits, unit) = s.split_at(split_at);
    let value: f64 = digits.parse().map_err(|_| ParseError::BadSize(spec.into()))?;
    let mult: u64 = match unit.trim().to_ascii_uppercase().as_str() {
        "" | "B"                 => 1,
        "K" | "KB" | "KIB"       => 1 << 10,
        "M" | "MB" | "MIB"       => 1 << 20,
        "G" | "GB" | "GIB"       => 1 << 30,
        "T" | "TB" | "TIB"       => 1 << 40,
        _                        => return Err(ParseError::BadSize(spec.into())),
    };
    Ok((value * mult as f64) as u64)
}

/// Parse `"30s"` / `"5m"` / `"1h"` / `"never"` → seconds (None = never).
pub fn parse_duration_seconds(spec: &str) -> Result<Option<u64>, ParseError> {
    let s = spec.trim();
    if s.is_empty() || s == "never" { return Ok(None); }
    let split_at = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (digits, unit) = s.split_at(split_at);
    let value: u64 = digits.parse().map_err(|_| ParseError::BadDuration(spec.into()))?;
    let mult: u64 = match unit.trim().to_ascii_lowercase().as_str() {
        "s" | ""  => 1,
        "m"       => 60,
        "h"       => 3600,
        "d"       => 86400,
        _         => return Err(ParseError::BadDuration(spec.into())),
    };
    Ok(Some(value * mult))
}

// serde adapters

fn deser_size<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    let s = String::deserialize(d)?;
    parse_size_bytes(&s).map_err(serde::de::Error::custom)
}

fn deser_opt_size<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    let s: Option<String> = Option::deserialize(d)?;
    match s {
        None => Ok(None),
        Some(s) => parse_size_bytes(&s).map(Some).map_err(serde::de::Error::custom),
    }
}

fn deser_opt_duration<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    let s: Option<String> = Option::deserialize(d)?;
    match s {
        None    => Ok(None),
        Some(s) => parse_duration_seconds(&s).map_err(serde::de::Error::custom),
    }
}

fn default_true() -> bool { true }
fn default_personal() -> String { "personal".into() }
fn default_schema_version() -> String { SCHEMA_VERSION.into() }
fn default_rw_exclusive() -> String { "rw-exclusive".into() }
fn default_bridge() -> String { "bridge".into() }
fn default_none() -> String { "none".into() }
fn default_swtpm_mode() -> TpmMode { TpmMode::Swtpm }
fn default_follow_focus() -> String { "follow_focus".into() }
fn default_policy() -> String { "policy".into() }
fn default_background() -> String { "background".into() }

// ---------------------------------------------------------------------------
// Enums (only where the small fixed set helps dispatch)

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ProfileKind { Desktop, Appliance, Service }

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum TpmMode {
    Swtpm,
    HardwarePassthrough,
    None,
}

// ---------------------------------------------------------------------------
// Sections — these mirror the TOML structure 1:1

#[derive(Debug, Clone, Deserialize)]
pub struct ProfileHeader {
    pub name: String,
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    #[serde(default)]
    pub description: String,
    #[serde(rename = "type")]
    pub kind: ProfileKind,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Meta {
    #[serde(default = "default_personal")]
    pub license: String,
    #[serde(default)]
    pub attestation_required: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Resources {
    #[serde(rename = "memory_active",  deserialize_with = "deser_size")]
    pub memory_active_bytes: u64,
    #[serde(rename = "memory_idle",    deserialize_with = "deser_size")]
    pub memory_idle_bytes: u64,
    #[serde(rename = "memory_minimum", deserialize_with = "deser_size")]
    pub memory_minimum_bytes: u64,
    /// Balloon-up CEILING (libxl max_memkb): the growth headroom above
    /// `memory_active` registered with Xen at create — after that it is a
    /// domain-recreate. Absent = the plan DERIVES it from the host at
    /// create time (see DomainConfigPlan::open_host_headroom); this field
    /// exists for the operator to demand more (or pin less). Costs guest
    /// RAM even while ballooned down: the kernel's memmap is ~1.5% of the
    /// SPAN, which is why the derived default is bounded, not host-total.
    #[serde(rename = "memory_max", deserialize_with = "deser_opt_size", default)]
    pub memory_max_bytes: Option<u64>,
    pub vcpus_active: u32,
    pub vcpus_idle: u32,
    pub vcpus_minimum: u32,
    /// vCPU ceiling (libxl max_vcpus). Absent = every host logical CPU
    /// (idle vCPUs cost ~nothing under credit2, and the guest can always
    /// offline its own from /sys). Explicit to pin a guest smaller.
    #[serde(default)]
    pub vcpus_max: Option<u32>,
    #[serde(default = "default_true")]
    pub prefer_p_cores: bool,
    #[serde(default = "default_true")]
    pub idle_on_e_cores: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StorageSpec {
    pub kind: String,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default = "default_rw_exclusive")]
    pub mode: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Storage {
    pub root: StorageSpec,
    #[serde(default)]
    pub extra_disks: Vec<StorageSpec>,
}

/// `[boot]` — how the guest finds its kernel. `mode = "bootloader"`
/// (default) runs pygrub in dom0 to read the guest's own /boot;
/// `mode = "direct"` hands libxl an explicit kernel/initrd/cmdline
/// from dom0's filesystem. ThinDom0 uses direct boot because its
/// busybox rootfs ships no python, so pygrub cannot run there.
#[derive(Debug, Clone, Deserialize)]
pub struct Boot {
    #[serde(default = "default_boot_mode")]
    pub mode: String, // "bootloader" | "direct"
    #[serde(default)]
    pub kernel: Option<String>,
    #[serde(default)]
    pub initrd: Option<String>,
    #[serde(default)]
    pub cmdline: Option<String>,
    /// `"uefi"` (default) or `"bios"` — which firmware an HVM guest is
    /// given. Ignored for PV/PVH, which have no firmware at all.
    ///
    /// This exists because nothing was setting libxl's `bios` field, so
    /// every HVM guest silently got libxl's default of SeaBIOS. A UEFI
    /// install cannot boot legacy BIOS: the disk's ESP is never consulted
    /// and the guest stops at "no bootable device", naming nothing about
    /// firmware. The operator's Windows install is UEFI, like essentially
    /// every install since 2020, so UEFI is the default and `"bios"` is
    /// the declared exception rather than the accident.
    #[serde(default = "default_firmware")]
    pub firmware: String,
}
impl Default for Boot {
    fn default() -> Self {
        Boot { mode: default_boot_mode(), kernel: None, initrd: None,
               cmdline: None, firmware: default_firmware() }
    }
}
fn default_firmware() -> String { "uefi".into() }
fn default_boot_mode() -> String { "bootloader".into() }

/// `egress` may be either `"any"` or `["host1", "host2", ...]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Egress {
    Single(String),
    Many(Vec<String>),
}
impl Default for Egress { fn default() -> Self { Egress::Single("any".into()) } }

#[derive(Debug, Clone, Deserialize)]
pub struct NetworkInterface {
    #[serde(default = "primary_name")]
    pub name: String,
    #[serde(default = "auto_mac")]
    pub mac: String,
    #[serde(default)]
    pub egress: Egress,
}
fn primary_name() -> String { "primary".into() }
fn auto_mac() -> String { "auto".into() }

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Network {
    #[serde(default = "default_bridge")]
    pub mode: String,
    #[serde(default)]
    pub interfaces: Vec<NetworkInterface>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Gpu {
    /// "passthrough" | "paravirt" | "pv-display" | "none".
    ///
    /// - "passthrough": real GPU handed to the guest via PCI passthrough.
    /// - "paravirt": qemu-backed VNC debug surface (vfb + qemu-VNC vkbd).
    ///   Requires a qemu-capable backend; ThinDom0 ships none.
    /// - "pv-display": qemu-free Xen paravirtual display — a native
    ///   vdispl frontend/backend protocol plus PV input (vkb, Linux
    ///   backend, not qemu). Backend is a dom0 daemon, not qemu.
    /// - "none": headless / console-only.
    #[serde(default = "default_none")]
    pub mode: String,
    #[serde(default)]
    pub device: Option<String>, // PCI BDF, e.g. "0000:00:02.0"
    #[serde(default)]
    pub fallback: Option<String>,
}

/// `[[pci_passthrough]]` — physical PCI functions handed to the guest
/// whole, beyond whatever `[gpu]` already claims.
///
/// `[gpu]` was the only producer of PCI passthrough until now, which made
/// any non-display device inexpressible: a storage controller, a NIC, a
/// USB host controller. The Windows guest is the case that forced it —
/// its disk is not a dom0 block device at all, it arrives with the NVMe
/// CONTROLLER, so there is nothing for `[storage]` to name (see
/// `storage.root.kind = "passthrough"` and ruling 7ad12b80).
///
/// A device listed here must be isolated in its own IOMMU group and bound
/// away from dom0's driver (`xen-pciback`) before the guest starts. The
/// bootstrapper checks the group; the backend refuses a malformed BDF
/// rather than silently dropping it.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct PciPassthrough {
    /// PCI BDF. Both `0000:03:00.0` and `03:00.0` are accepted; the short
    /// form is widened to segment 0000 for comparison, so the same device
    /// written two ways is still recognised as one device.
    pub device: String,
    /// Free text for the operator, e.g. "Toshiba XG5 — Windows boot disk".
    /// Never parsed; it exists so a BDF in a manifest is legible a year
    /// later, when the machine may well have been re-enumerated.
    #[serde(default)]
    pub description: Option<String>,
}

/// Widen a PCI BDF to canonical `SSSS:BB:DD.F` form for COMPARISON only.
///
/// Returns `None` for anything that isn't a BDF — deliberately, so a caller
/// cannot confuse "this is not a BDF" with "this is a BDF that happens to
/// differ", which is the shape of defect 60bc15db. The authoritative parse
/// still belongs to the backend's `PciAddr`; this is the manifest's own
/// eyes, used to catch a device claimed twice before libxl ever sees it.
pub fn normalize_bdf(raw: &str) -> Option<String> {
    let t = raw.trim();
    let (seg, rest) = match t.matches(':').count() {
        2 => {
            let (a, b) = t.split_once(':')?;
            (a, b)
        }
        1 => ("0000", t),
        _ => return None,
    };
    if seg.len() != 4 || !seg.chars().all(|c| c.is_ascii_hexdigit()) { return None }
    let (bus, devfn) = rest.split_once(':')?;
    let (dev, func) = devfn.split_once('.')?;
    if bus.len() != 2 || !bus.chars().all(|c| c.is_ascii_hexdigit()) { return None }
    if dev.len() != 2 || !dev.chars().all(|c| c.is_ascii_hexdigit()) { return None }
    if func.len() != 1 || !func.chars().all(|c| c.is_ascii_hexdigit()) { return None }
    Some(format!("{}:{}:{}.{}",
                 seg.to_ascii_lowercase(), bus.to_ascii_lowercase(),
                 dev.to_ascii_lowercase(), func.to_ascii_lowercase()))
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Audio {
    #[serde(default = "default_none")]
    pub mode: String,
    #[serde(default)]
    pub default_sink: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Input {
    #[serde(default = "default_follow_focus")]
    pub keyboard: String,
    #[serde(default = "default_follow_focus")]
    pub mouse: String,
}
impl Default for Input {
    fn default() -> Self {
        Input { keyboard: "follow_focus".into(), mouse: "follow_focus".into() }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct UsbRoute {
    pub vendor: String,
    pub product: String,
    pub route: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Usb {
    #[serde(default = "default_policy")]
    pub mode: String,
    #[serde(default = "default_follow_focus")]
    pub default_route: String,
    #[serde(default)]
    pub explicit_routes: Vec<UsbRoute>,
}
impl Default for Usb {
    fn default() -> Self {
        Usb { mode: "policy".into(), default_route: "follow_focus".into(),
              explicit_routes: vec![] }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Tpm {
    #[serde(default = "default_swtpm_mode")]
    pub mode: TpmMode,
}
impl Default for Tpm {
    fn default() -> Self { Tpm { mode: TpmMode::Swtpm } }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Autostart {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, deserialize_with = "deser_opt_duration")]
    pub delay_after_boot: Option<u64>,         // seconds
    #[serde(default, deserialize_with = "deser_opt_duration")]
    pub suspend_after_idle: Option<u64>,       // seconds; None = never
    /// Whether this guest's desktop should ALSO take dom0's panel as soon
    /// as it's up — "this machine boots to ITS desktop", not just "this
    /// guest boots". Deliberately separate from `enabled`: a headless or
    /// fleet guest can autostart (`enabled = true`) without ever grabbing
    /// the screen dom0's operator is looking at
    /// (`present_on_panel = false`, the default). The desktop-role
    /// manifest is the one that turns this on. Opt-in so every manifest
    /// written before this field existed keeps its old behavior.
    #[serde(default)]
    pub present_on_panel: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Trigger {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub manifest_name: Option<String>,
    #[serde(default)]
    pub browsers: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct IntegrationSocket {
    pub kind: String,
    pub port: u16,
    pub role: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Integration {
    #[serde(default)]
    pub sockets: Vec<IntegrationSocket>,
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default)]
    pub clipboard: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Orchestration {
    #[serde(default = "default_background")]
    pub priority: String,
    #[serde(default)]
    pub exclusive_resources: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Trust {
    #[serde(default)]
    pub documented_capabilities: Vec<String>,
    #[serde(default)]
    pub documented_limitations: Vec<String>,
}

/// Memory-side control-loop policy for the engine. All fields optional —
/// when every field is `None` the engine treats this domain as manual-only
/// and emits no Apply events.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyMemory {
    /// Floor; engine won't shrink below this many MB.
    #[serde(default)]
    pub min_mb: Option<u64>,
    /// Ceiling; engine won't grow above this many MB.
    #[serde(default)]
    pub max_mb: Option<u64>,
    /// Try to keep this much free in the guest. (Reserved for v1; the v0
    /// engine ignores it and only honours min/max.)
    #[serde(default)]
    pub target_headroom_pct: Option<u32>,
    /// Minimum seconds between same-direction balloon moves.
    #[serde(default)]
    pub cooldown_s: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Policy {
    #[serde(default)]
    pub memory: PolicyMemory,
}

// ---------------------------------------------------------------------------
// Mesh-aware sections (Phase 0 of the rotten-apple Xen mesh).
//
// All three default to "no constraint" so existing single-host manifests
// parse unchanged. The Phase 0 scheduler honors them locally; Phase 2+
// gives them mesh-wide meaning. Schema is intentionally minimal — the
// load-bearing decisions are: anchor (where can this run?), capabilities
// required (which nodes are eligible?), lease policy (which controller
// is allowed to do what?). Everything else is over-engineering.

/// Where this manifest is allowed to run, and whether the controller may
/// move it. The classic stateful-vs-ephemeral split.
#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
pub struct Anchor {
    /// Node ID this manifest is pinned to. `None` = no pin (scheduler
    /// may run on any capable node). The literal string `"this-host"`
    /// is a magic value that the scheduler resolves to the node where
    /// the manifest was first authored — useful for "stays where I
    /// made it" without hardcoding a node id.
    #[serde(default)]
    pub node: Option<String>,
    /// Whether the controller is allowed to move this manifest to a
    /// different node. `false` (default, safe) = the controller may
    /// NOT migrate without explicit operator action; `true` = the
    /// scheduler may move freely if `node` is also `None`.
    /// Stateful workloads (your encrypted Ubuntu desktop) leave this
    /// false; stateless compute (CI runners, scratch dev VMs) opt in.
    #[serde(default)]
    pub migratable: bool,
}

/// What the host must provide for this manifest to run there. Phase 0
/// uses these for local validation only; Phase 1+ uses them as the
/// scheduler's eligibility filter when picking a node.
#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
pub struct CapabilitiesRequired {
    /// Host must have IOMMU enabled (intel_iommu or amd_iommu present
    /// in the running kernel cmdline). Required for any GPU/PCI
    /// passthrough; harmless to set on hosts that already have it.
    #[serde(default)]
    pub need_iommu: bool,
    /// Host must expose a GPU of this class. `"iGPU"` | `"dGPU"` |
    /// `"any"`. `None` = no GPU requirement.
    #[serde(default)]
    pub need_gpu_class: Option<String>,
    /// Host must have at least this many physical cpus available.
    /// `None` = no minimum (manifest's own `resources.vcpus_active`
    /// is enforced separately).
    #[serde(default)]
    pub need_pcpu_min: Option<u32>,
    /// Host must have at least this many MB of RAM free for new
    /// guests. Typically equals or slightly exceeds
    /// `resources.memory_active`; use it to demand headroom for
    /// bursty workloads.
    #[serde(default)]
    pub need_memory_mb_min: Option<u64>,
}

/// Who may control this manifest, and what they're allowed to do.
/// The agent's refusal layer — defense-in-depth so a compromised
/// controller can't immediately destroy the fleet.
#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
pub struct LeasePolicy {
    /// Node IDs of controllers permitted to issue events for this
    /// manifest. Empty = any node holding a valid lease may control
    /// (the permissive default — fine on a single-user laptop, tighten
    /// when you add untrusted peers).
    #[serde(default)]
    pub controllers_allowed: Vec<String>,
    /// Wire-protocol operation names the agent will accept from a
    /// controller for this manifest. Empty = default safe set
    /// (`assign`, `unassign`, `balloon`, `start`, `shutdown`).
    /// Sensitive operations (`destroy`, `attach_disk`, `migrate_to`)
    /// MUST be listed explicitly.
    #[serde(default)]
    pub operations_allowed: Vec<String>,
}

// ---------------------------------------------------------------------------
// The top-level Profile

#[derive(Debug, Clone, Deserialize)]
pub struct Profile {
    pub profile: ProfileHeader,
    #[serde(default)]
    pub meta: Meta,
    pub resources: Resources,
    pub storage: Storage,
    #[serde(default)]
    pub boot: Boot,
    #[serde(default)]
    pub network: Network,
    #[serde(default)]
    pub gpu: Gpu,
    /// `[[pci_passthrough]]` entries beyond `[gpu]`. Empty by default —
    /// every guest built before the Windows one needed none.
    #[serde(default)]
    pub pci_passthrough: Vec<PciPassthrough>,
    #[serde(default)]
    pub audio: Audio,
    #[serde(default)]
    pub input: Input,
    #[serde(default)]
    pub usb: Usb,
    #[serde(default)]
    pub tpm: Tpm,
    #[serde(default)]
    pub autostart: Autostart,
    #[serde(default)]
    pub trigger: Option<Trigger>,
    #[serde(default)]
    pub integration: Integration,
    #[serde(default)]
    pub orchestration: Orchestration,
    #[serde(default)]
    pub trust: Trust,
    #[serde(default)]
    pub policy: Policy,
    /// Where this manifest may run; whether the controller may move it.
    /// Defaults to "no pin, not migratable" — stateful behavior, safe.
    #[serde(default)]
    pub anchor: Anchor,
    /// Host requirements (IOMMU, GPU class, capacity floors). Empty by
    /// default; the scheduler treats absent fields as "no constraint."
    #[serde(default, rename = "capabilities_required")]
    pub capabilities_required: CapabilitiesRequired,
    /// Refusal layer: which controllers are allowed and which operations
    /// they may issue. Empty = permissive defaults (single-user laptop).
    #[serde(default, rename = "lease_policy")]
    pub lease_policy: LeasePolicy,
    /// `[run]` — WHAT the guest runs once it boots (tenant requirement #1,
    /// thread 9240b731). Absent = a plain domain, no command injected; the
    /// pre-existing behaviour. Present = a cloud-init NoCloud seed is built
    /// and attached at create so `instance_create` goes from "domain exists"
    /// to "experiment running" with no manual step inside the guest.
    #[serde(default)]
    pub run: Option<Run>,
}

/// `[run]` — a command the guest executes on first boot, delivered via a
/// cloud-init NoCloud seed disk (see `rotten-apple-cloudinit`). The guest
/// must ship cloud-init (every Ubuntu cloud image does); a guest without it
/// simply ignores the seed — the create still succeeds.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Run {
    /// The command line, as an argv list (`["python", "train.py", "--fp16"]`).
    /// A list, not a shell string, so arguments with spaces are unambiguous
    /// and nothing is re-parsed by a shell unless the command itself is one.
    pub command: Vec<String>,
    /// Working directory for the command. Defaults to the run user's `$HOME`
    /// when absent.
    #[serde(default)]
    pub cwd: Option<String>,
    /// Environment variables set for the command. Deterministic order on the
    /// wire (BTreeMap) so an identical `[run]` renders an identical seed —
    /// which matters for Anubis's byte-identical co-witness re-runs.
    #[serde(default)]
    pub env: std::collections::BTreeMap<String, String>,
    /// User to run the command as. Defaults to the cloud image's default
    /// login (`ubuntu`) when absent.
    #[serde(default)]
    pub user: Option<String>,
    /// Whether a non-zero exit should be surfaced. Reserved for the exit-event
    /// wiring (tenant #5); recorded now so the manifest is forward-stable.
    #[serde(default = "default_true")]
    pub report_exit: bool,
}

impl Profile {
    /// Read and parse a manifest from disk.
    pub fn load(path: impl AsRef<Path>) -> Result<Profile, LoadError> {
        let text = fs::read_to_string(path.as_ref())?;
        Self::from_str(&text)
    }

    /// Parse a manifest from a TOML string.
    // Inherent `from_str` keeps callers from needing `use std::str::FromStr`;
    // the public API has shipped under this name.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(text: &str) -> Result<Profile, LoadError> {
        Ok(toml::from_str(text)?)
    }

    /// Convenience accessors that flatten the nested structure for callers.
    pub fn name(&self) -> &str            { &self.profile.name }
    pub fn kind(&self) -> &ProfileKind    { &self.profile.kind }
    pub fn description(&self) -> &str     { &self.profile.description }
    pub fn schema_version(&self) -> &str  { &self.profile.schema_version }
    pub fn license_tier(&self) -> &str    { &self.meta.license }
    pub fn attestation_required(&self) -> bool { self.meta.attestation_required }

    /// Memory-side engine policy. Returns `None` when no fields are set,
    /// signalling "manual only" — the engine takes no action on this domain.
    /// True when the root disk is NOT a dom0-visible block device — it
    /// arrives inside a PCI function this guest is given whole
    /// (`kind = "pci-passthrough"`).
    ///
    /// Every guest before Windows had a root dom0 could see and name, so
    /// the schema simply assumed one. It is not a safe assumption: a guest
    /// handed its own NVMe controller has no dom0 block device by
    /// construction, and forcing the manifest to name one would reproduce
    /// exactly the contradiction that left the operator's libvirt domain
    /// unstartable — a config naming a device node its own host guarantees
    /// cannot appear (ruling 28378493).
    pub fn root_is_passthrough(&self) -> bool {
        // NOT the bare "passthrough" — that name is already taken and means
        // something else: a dom0-VISIBLE block device handed to the guest
        // raw via the phy: backend (see ubuntu-desktop.example.toml, whose
        // root is /dev/nvme0n1p2). The two are near-opposites — one is a
        // disk dom0 can see and chooses to pass whole, the other is a disk
        // dom0 cannot see at all — so they must not share a spelling.
        matches!(self.storage.root.kind.as_str(),
                 "pci-passthrough" | "controller-passthrough")
    }

    /// Every PCI function this profile claims, canonicalised and deduped,
    /// from `[gpu]` and `[[pci_passthrough]]` together.
    ///
    /// Returns `Err` naming the offending string rather than skipping it:
    /// a BDF that fails to parse must not become a guest that silently
    /// lacks the device it was promised.
    pub fn claimed_pci_functions(&self) -> Result<Vec<String>, String> {
        let mut out: Vec<String> = Vec::new();
        let mut push = |raw: &str, whence: &str| -> Result<(), String> {
            let norm = normalize_bdf(raw).ok_or_else(|| format!(
                "{whence}: {raw:?} is not a PCI address \
                 (expected `0000:03:00.0` or `03:00.0`)"))?;
            if out.contains(&norm) {
                return Err(format!(
                    "{whence}: {raw:?} claims {norm}, which this profile already \
                     claims elsewhere — one physical function cannot be handed to \
                     the guest twice"));
            }
            out.push(norm);
            Ok(())
        };
        if self.gpu.mode == "passthrough" {
            let d = self.gpu.device.as_deref().ok_or_else(||
                "[gpu] mode = \"passthrough\" requires `device = \"<BDF>\"`".to_string())?;
            push(d, "[gpu] device")?;
        }
        for (i, e) in self.pci_passthrough.iter().enumerate() {
            push(&e.device, &format!("[[pci_passthrough]][{i}] device"))?;
        }
        Ok(out)
    }

    pub fn policy_memory(&self) -> Option<&PolicyMemory> {
        let m = &self.policy.memory;
        if m.min_mb.is_none()
            && m.max_mb.is_none()
            && m.target_headroom_pct.is_none()
            && m.cooldown_s.is_none()
        {
            None
        } else {
            Some(m)
        }
    }

    /// Return human-readable strings describing mismatches between this
    /// profile's declared needs and what `caps` advertises. Empty list =
    /// the profile is satisfiable on this backend.
    pub fn validate_against(&self, caps: &BackendCapabilities) -> Vec<String> {
        let mut issues = Vec::new();
        let r = &self.resources;

        // ---- internal consistency (independent of backend) ----
        if r.memory_minimum_bytes > r.memory_idle_bytes {
            issues.push(format!(
                "resources: memory_minimum ({}) exceeds memory_idle ({})",
                r.memory_minimum_bytes, r.memory_idle_bytes,
            ));
        }
        if r.memory_idle_bytes > r.memory_active_bytes {
            issues.push(format!(
                "resources: memory_idle ({}) exceeds memory_active ({})",
                r.memory_idle_bytes, r.memory_active_bytes,
            ));
        }
        if r.vcpus_minimum > r.vcpus_idle {
            issues.push("resources: vcpus_minimum exceeds vcpus_idle".into());
        }
        if r.vcpus_idle > r.vcpus_active {
            issues.push("resources: vcpus_idle exceeds vcpus_active".into());
        }
        // The maxima are CEILINGS above active — a max below active would
        // register a Xen limit the boot allocation itself violates.
        if let Some(max) = r.memory_max_bytes
            && max < r.memory_active_bytes
        {
            issues.push(format!(
                "resources: memory_max ({max}) is below memory_active ({}) — \
                 the ceiling must be at or above the boot allocation",
                r.memory_active_bytes,
            ));
        }
        if let Some(max) = r.vcpus_max
            && max < r.vcpus_active
        {
            issues.push("resources: vcpus_max is below vcpus_active".into());
        }

        // ---- backend capability checks ----
        if matches!(self.tpm.mode, TpmMode::HardwarePassthrough)
            && !caps.supports_hardware_tpm_passthrough
        {
            issues.push(format!(
                "tpm.mode=hardware-passthrough requires hardware-TPM passthrough; \
                 {} does not provide it.", caps.backend_name,
            ));
        }
        if self.gpu.mode == "passthrough" && !caps.supports_pci_passthrough_at_boot {
            issues.push(format!(
                "gpu.mode=passthrough requires PCI passthrough; {} does not.",
                caps.backend_name,
            ));
        }
        if self.attestation_required() && !caps.supports_hyperv_compatible_attestation {
            issues.push(format!(
                "attestation_required=true: {} does not provide hyperv-compatible \
                 attestation chain.", caps.backend_name,
            ));
        }
        if self.autostart.suspend_after_idle.is_some() && !caps.supports_suspend_resume {
            issues.push(format!(
                "autostart.suspend_after_idle requires suspend/resume; {} does not.",
                caps.backend_name,
            ));
        }
        if self.usb.mode == "policy" && !self.usb.explicit_routes.is_empty()
            && !caps.supports_usb_passthrough
        {
            issues.push(format!(
                "usb.explicit_routes require USB passthrough; {} does not.",
                caps.backend_name,
            ));
        }
        if matches!(self.tpm.mode, TpmMode::Swtpm) && !caps.supports_swtpm {
            issues.push(format!(
                "tpm.mode=swtpm requires swtpm support; {} does not.",
                caps.backend_name,
            ));
        }

        if !matches!(self.boot.firmware.as_str(), "uefi" | "bios") {
            issues.push(format!(
                "boot.firmware = {:?} is not recognised; expected \"uefi\" or \"bios\". \
                 Guessing here would pick a firmware that cannot boot the guest's disk \
                 and report it as \"no bootable device\".", self.boot.firmware));
        }

        // ---- pci passthrough ----
        match self.claimed_pci_functions() {
            Err(e) => issues.push(e),
            Ok(claimed) => {
                if !claimed.is_empty() && !caps.supports_pci_passthrough_at_boot {
                    issues.push(format!(
                        "this profile claims {} PCI function(s) at boot; {} does not \
                         support PCI passthrough.", claimed.len(), caps.backend_name,
                    ));
                }
                // THE REFUSAL THAT MAKES A PASSTHROUGH ROOT SAFE.
                //
                // A passthrough root emits no disk at all. If no PCI
                // function is claimed either, the guest is created with
                // NO boot source, and the failure surfaces inside guest
                // firmware as "no bootable device" — a symptom that names
                // nothing about the manifest and offers no path back to
                // the cause. Refuse here, where the operator is looking at
                // the file that is wrong.
                if self.root_is_passthrough() && claimed.is_empty() {
                    issues.push(
                        "storage.root.kind = \"pci-passthrough\" says the root disk arrives \
                         inside a PCI function, but no [[pci_passthrough]] entry (and no \
                         [gpu] passthrough) claims one — this guest would boot with no \
                         disk at all.".into());
                }
            }
        }
        // A passthrough root that ALSO names a dom0 path is the libvirt
        // contradiction in manifest form: a config pointing at a device
        // node the host's own configuration guarantees cannot appear.
        if self.root_is_passthrough()
            && (self.storage.root.source.is_some() || self.storage.root.path.is_some())
        {
            issues.push(format!(
                "storage.root.kind = \"pci-passthrough\" means dom0 cannot see this disk, \
                 but storage.root also names {:?} — dom0 will have no such device once \
                 the controller is bound away. Drop the source/path.",
                self.storage.root.source.as_deref()
                    .or(self.storage.root.path.as_deref()).unwrap_or(""),
            ));
        }
        issues
    }
}

// ---------------------------------------------------------------------------
// BackendCapabilities — mirror of design/backend-trait.md

#[derive(Debug, Clone, Default)]
pub struct BackendCapabilities {
    pub backend_name: String,
    pub supports_balloon: bool,
    pub supports_hot_pci_passthrough: bool,
    pub supports_pci_passthrough_at_boot: bool,
    pub supports_usb_passthrough: bool,
    pub supports_swtpm: bool,
    pub supports_hardware_tpm_passthrough: bool,
    pub supports_hyperv_compatible_attestation: bool,
    pub supports_live_migration: bool,
    pub supports_suspend_resume: bool,
    pub max_guests: Option<u32>,
}

impl BackendCapabilities {
    /// Reference Xen capabilities for validation in tests / dry-run.
    pub fn xen_reference() -> Self {
        Self {
            backend_name: "xen".into(),
            supports_balloon: true,
            supports_hot_pci_passthrough: true,
            supports_pci_passthrough_at_boot: true,
            supports_usb_passthrough: true,
            supports_swtpm: true,
            supports_hardware_tpm_passthrough: false,
            supports_hyperv_compatible_attestation: false,
            supports_live_migration: false,
            supports_suspend_resume: true,
            max_guests: None,
        }
    }

    /// Reference Hyper-V capabilities for validation in tests / dry-run.
    pub fn hyperv_reference() -> Self {
        Self {
            backend_name: "hyperv".into(),
            supports_balloon: true,
            supports_hot_pci_passthrough: false,        // DDA needs guest stop
            supports_pci_passthrough_at_boot: true,
            supports_usb_passthrough: true,
            supports_swtpm: true,
            supports_hardware_tpm_passthrough: false,   // vTPM only
            supports_hyperv_compatible_attestation: true,  // the headline diff
            supports_live_migration: true,
            supports_suspend_resume: true,
            max_guests: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Tests

#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------
    // [[pci_passthrough]] and the passthrough root (ruling 7ad12b80).
    //
    // These exist because the Windows guest is the first whose root disk
    // dom0 cannot see. Everything below is about the manifest being able
    // to SAY that, and refusing the near-misses that would otherwise
    // surface as an unbootable guest with a symptom that names nothing.

    fn win_toml(storage: &str, pci: &str) -> String {
        format!(r#"
            [profile]
            name = "windows"
            type = "appliance"
            [meta]
            [resources]
            memory_active = "16G"
            memory_idle = "8G"
            memory_minimum = "4G"
            vcpus_active = 8
            vcpus_idle = 4
            vcpus_minimum = 2
            [storage]
            {storage}
            {pci}
        "#)
    }

    #[test]
    fn normalize_bdf_widens_short_form_and_rejects_non_addresses() {
        assert_eq!(normalize_bdf("03:00.0").as_deref(),      Some("0000:03:00.0"));
        assert_eq!(normalize_bdf("0000:03:00.0").as_deref(), Some("0000:03:00.0"));
        assert_eq!(normalize_bdf(" 00:02.0 ").as_deref(),    Some("0000:00:02.0"));
        assert_eq!(normalize_bdf("0000:1F:0A.7").as_deref(), Some("0000:1f:0a.7"));
        // Not addresses. `None` means "not a BDF", never "a different BDF".
        assert_eq!(normalize_bdf("/dev/nvme1n1"), None);
        assert_eq!(normalize_bdf("3:0.0"),        None);   // unpadded
        assert_eq!(normalize_bdf("0000:03:00"),   None);   // no function
        assert_eq!(normalize_bdf(""),             None);
    }

    #[test]
    fn one_function_written_two_ways_is_still_one_function() {
        // The trap this closes: [gpu] says 0000:00:02.0 and someone adds
        // [[pci_passthrough]] device = "00:02.0" meaning a different card.
        // String comparison would pass both to libxl, which fails at
        // create with a message about neither line.
        let p = Profile::from_str(&win_toml(
            r#"root = { kind = "block", source = "/dev/nvme0n1" }
               "#,
            r#"[gpu]
               mode = "passthrough"
               device = "0000:00:02.0"
               [[pci_passthrough]]
               device = "00:02.0"
               "#)).unwrap();
        let err = p.claimed_pci_functions().unwrap_err();
        assert!(err.contains("already"), "want a twice-claimed refusal, got: {err}");
        assert!(err.contains("0000:00:02.0"), "must name the function: {err}");
    }

    #[test]
    fn gpu_and_pci_entries_fold_into_one_canonical_list() {
        let p = Profile::from_str(&win_toml(
            r#"root = { kind = "block", source = "/dev/nvme0n1" }"#,
            r#"[gpu]
               mode = "passthrough"
               device = "00:02.0"
               [[pci_passthrough]]
               device = "0000:03:00.0"
               description = "Toshiba XG5"
               "#)).unwrap();
        assert_eq!(p.claimed_pci_functions().unwrap(),
                   vec!["0000:00:02.0".to_string(), "0000:03:00.0".to_string()]);
    }

    #[test]
    fn malformed_bdf_is_named_not_skipped() {
        // Skipping would produce a guest silently missing the device it
        // was promised — the failure would land at first boot, far from
        // the typo.
        let p = Profile::from_str(&win_toml(
            r#"root = { kind = "block", source = "/dev/nvme0n1" }"#,
            r#"[[pci_passthrough]]
               device = "/dev/nvme1n1"
               "#)).unwrap();
        let err = p.claimed_pci_functions().unwrap_err();
        assert!(err.contains("/dev/nvme1n1"), "must quote the offender: {err}");
        assert!(err.contains("pci_passthrough"), "must name where: {err}");
    }

    #[test]
    fn passthrough_root_with_no_pci_entry_is_refused() {
        // THE CORE REFUSAL. Without it this manifest creates a domain with
        // no disk whatsoever and the operator sees a firmware "no bootable
        // device" screen that says nothing about the file that is wrong.
        let p = Profile::from_str(&win_toml(
            r#"root = { kind = "pci-passthrough" }"#, "")).unwrap();
        assert!(p.root_is_passthrough());
        let issues = p.validate_against(&BackendCapabilities::xen_reference());
        assert!(issues.iter().any(|i| i.contains("no disk at all")),
                "expected the empty-guest refusal, got: {issues:?}");
    }

    #[test]
    fn passthrough_root_with_a_pci_entry_validates_clean() {
        let p = Profile::from_str(&win_toml(
            r#"root = { kind = "pci-passthrough" }"#,
            r#"[[pci_passthrough]]
               device = "0000:03:00.0"
               description = "Toshiba XG5 - Windows boot disk"
               "#)).unwrap();
        let issues = p.validate_against(&BackendCapabilities::xen_reference());
        assert!(issues.is_empty(), "expected a clean profile, got: {issues:?}");
    }

    #[test]
    fn passthrough_root_that_also_names_a_dom0_path_is_refused() {
        // This is the operator's libvirt contradiction in manifest form: a
        // config naming a device node the host's own configuration
        // guarantees cannot appear (ruling 28378493). Caught at validate
        // time rather than at domain start.
        let p = Profile::from_str(&win_toml(
            r#"root = { kind = "pci-passthrough", source = "/dev/nvme1n1" }"#,
            r#"[[pci_passthrough]]
               device = "0000:03:00.0"
               "#)).unwrap();
        let issues = p.validate_against(&BackendCapabilities::xen_reference());
        assert!(issues.iter().any(|i| i.contains("/dev/nvme1n1")),
                "the refusal must quote the impossible node: {issues:?}");
    }

    #[test]
    fn a_backend_without_pci_passthrough_refuses_the_claim() {
        let p = Profile::from_str(&win_toml(
            r#"root = { kind = "pci-passthrough" }"#,
            r#"[[pci_passthrough]]
               device = "0000:03:00.0"
               "#)).unwrap();
        let mut caps = BackendCapabilities::xen_reference();
        caps.supports_pci_passthrough_at_boot = false;
        let issues = p.validate_against(&caps);
        assert!(issues.iter().any(|i| i.contains("PCI passthrough")),
                "expected a capability refusal: {issues:?}");
    }

    #[test]
    fn absent_pci_passthrough_section_stays_empty_and_silent() {
        // Every manifest written before this feature must keep validating
        // exactly as it did. The Ubuntu lift is the one that matters.
        let p = Profile::from_str(&win_toml(
            r#"root = { kind = "block", source = "/dev/nvme0n1" }"#, "")).unwrap();
        assert!(p.pci_passthrough.is_empty());
        assert!(!p.root_is_passthrough());
        assert_eq!(p.claimed_pci_functions().unwrap(), Vec::<String>::new());
        assert!(p.validate_against(&BackendCapabilities::xen_reference()).is_empty());
    }

    #[test]
    fn parse_size_handles_units() {
        assert_eq!(parse_size_bytes("56G").unwrap(),    56u64 << 30);
        assert_eq!(parse_size_bytes("256M").unwrap(),   256u64 << 20);
        assert_eq!(parse_size_bytes("1.5G").unwrap(),   (1.5 * (1u64 << 30) as f64) as u64);
        assert_eq!(parse_size_bytes("128").unwrap(),    128);
        assert_eq!(parse_size_bytes("1KB").unwrap(),    1024);
        assert!(parse_size_bytes("garbage").is_err());
    }

    #[test]
    fn parse_duration_handles_units_and_never() {
        assert_eq!(parse_duration_seconds("30s").unwrap(), Some(30));
        assert_eq!(parse_duration_seconds("5m").unwrap(),  Some(300));
        assert_eq!(parse_duration_seconds("1h").unwrap(),  Some(3600));
        assert_eq!(parse_duration_seconds("never").unwrap(), None);
        assert_eq!(parse_duration_seconds("").unwrap(),    None);
        assert!(parse_duration_seconds("garbage").is_err());
    }

    #[test]
    fn policy_memory_absent_returns_none() {
        let toml = r#"
            [profile]
            name = "x"
            type = "appliance"
            [resources]
            memory_active = "1G"
            memory_idle = "256M"
            memory_minimum = "128M"
            vcpus_active = 1
            vcpus_idle = 1
            vcpus_minimum = 1
            [storage]
            root = { kind = "qcow2", path = "/tmp/x.qcow2" }
        "#;
        let p = Profile::from_str(toml).unwrap();
        assert!(p.policy_memory().is_none());
    }

    #[test]
    fn policy_memory_round_trips() {
        let toml = r#"
            [profile]
            name = "x"
            type = "appliance"
            [resources]
            memory_active = "1G"
            memory_idle = "256M"
            memory_minimum = "128M"
            vcpus_active = 1
            vcpus_idle = 1
            vcpus_minimum = 1
            [storage]
            root = { kind = "qcow2", path = "/tmp/x.qcow2" }
            [policy.memory]
            min_mb = 256
            max_mb = 4096
            cooldown_s = 30
        "#;
        let p = Profile::from_str(toml).unwrap();
        let pm = p.policy_memory().expect("policy memory");
        assert_eq!(pm.min_mb, Some(256));
        assert_eq!(pm.max_mb, Some(4096));
        assert_eq!(pm.cooldown_s, Some(30));
        assert!(pm.target_headroom_pct.is_none());
    }

    #[test]
    fn cap_consistency_with_python_validator() {
        // The same constructed-bad profile that the Python suite uses: an
        // unmodifiable hardware-TPM passthrough should produce 1 issue on
        // Hyper-V (no hardware-TPM passthrough) and 2 on Xen (also no
        // hyperv-compat attestation).
        let toml = r#"
            [profile]
            name = "tester"
            type = "appliance"
            [meta]
            attestation_required = true
            [resources]
            memory_active = "1G"
            memory_idle = "256M"
            memory_minimum = "128M"
            vcpus_active = 2
            vcpus_idle = 1
            vcpus_minimum = 1
            [storage]
            root = { kind = "qcow2", path = "/tmp/x.qcow2" }
            [tpm]
            mode = "hardware-passthrough"
        "#;
        let p = Profile::from_str(toml).unwrap();
        let xen = p.validate_against(&BackendCapabilities::xen_reference());
        let hv  = p.validate_against(&BackendCapabilities::hyperv_reference());
        assert_eq!(xen.len(), 2, "xen issues: {xen:?}");
        assert_eq!(hv.len(), 1,  "hyperv issues: {hv:?}");
    }

    #[test]
    fn gpu_mode_pv_display_parses_and_validates_clean() {
        // "pv-display" is the qemu-free paravirtual-display path (vdispl +
        // vkb/Linux). It isn't "passthrough", so it must not trip the
        // PCI-passthrough capability check, and there's no enum-style
        // gpu.mode validation today that would reject an unrecognized
        // string — pin that it round-trips and validates with zero issues.
        let toml = r#"
            [profile]
            name = "displif-guest"
            type = "desktop"
            [meta]
            [resources]
            memory_active = "2G"
            memory_idle = "1G"
            memory_minimum = "512M"
            vcpus_active = 2
            vcpus_idle = 1
            vcpus_minimum = 1
            [storage]
            root = { kind = "block", source = "/dev/nvme0n1" }
            [gpu]
            mode = "pv-display"
            [tpm]
            mode = "none"
        "#;
        let p = Profile::from_str(toml).unwrap();
        assert_eq!(p.gpu.mode, "pv-display");
        let issues = p.validate_against(&BackendCapabilities::xen_reference());
        assert!(issues.is_empty(), "unexpected issues: {issues:?}");
    }

    // -----------------------------------------------------------------------
    // Mesh-aware sections (Phase 0): anchor, capabilities_required,
    // lease_policy. Pin defaults + parsing + that absence stays absent.

    fn minimal_profile_toml() -> &'static str {
        r#"
            [profile]
            name = "x"
            type = "appliance"
            [resources]
            memory_active = "1G"
            memory_idle = "256M"
            memory_minimum = "128M"
            vcpus_active = 1
            vcpus_idle = 1
            vcpus_minimum = 1
            [storage]
            root = { kind = "qcow2", path = "/tmp/x.qcow2" }
        "#
    }

    #[test]
    fn anchor_defaults_to_no_pin_not_migratable() {
        // Single-host manifests written before the mesh existed must
        // parse unchanged. Default anchor = no node pin, not migratable
        // (the safe stateful default — controller can't move it).
        let p = Profile::from_str(minimal_profile_toml()).unwrap();
        assert_eq!(p.anchor.node, None,
                   "default anchor must not pin to any node");
        assert!(!p.anchor.migratable,
                "default anchor must not be migratable (safe for stateful)");
    }

    #[test]
    fn anchor_round_trips_this_host_magic_value() {
        // "this-host" is the documented magic value the scheduler
        // resolves to the authoring node — exercise the literal so a
        // future refactor doesn't quietly break it.
        let toml = format!(
            "{}\n[anchor]\nnode = \"this-host\"\nmigratable = false\n",
            minimal_profile_toml(),
        );
        let p = Profile::from_str(&toml).unwrap();
        assert_eq!(p.anchor.node.as_deref(), Some("this-host"));
        assert!(!p.anchor.migratable);
    }

    #[test]
    fn anchor_round_trips_explicit_node_id() {
        // Real cross-node manifests will name a peer's node id. Pin the
        // shape that mesh.toml-style configs will produce.
        let toml = format!(
            "{}\n[anchor]\nnode = \"desk-box-7f3a\"\nmigratable = true\n",
            minimal_profile_toml(),
        );
        let p = Profile::from_str(&toml).unwrap();
        assert_eq!(p.anchor.node.as_deref(), Some("desk-box-7f3a"));
        assert!(p.anchor.migratable,
                "explicit migratable=true must round-trip — opt-in for ephemeral compute");
    }

    #[test]
    fn capabilities_required_defaults_are_no_constraint() {
        // Absent section => every field is None/false/empty so the
        // scheduler treats it as "any host is eligible." Existing
        // manifests must parse without growing implicit constraints.
        let p = Profile::from_str(minimal_profile_toml()).unwrap();
        let caps = &p.capabilities_required;
        assert!(!caps.need_iommu);
        assert_eq!(caps.need_gpu_class, None);
        assert_eq!(caps.need_pcpu_min, None);
        assert_eq!(caps.need_memory_mb_min, None);
    }

    #[test]
    fn capabilities_required_full_round_trip() {
        // GPU-passthrough workloads will write all four fields. Pin the
        // exact TOML keys so a future schema rename surfaces here.
        let toml = format!(
            "{}\n[capabilities_required]\n\
             need_iommu = true\n\
             need_gpu_class = \"dGPU\"\n\
             need_pcpu_min = 4\n\
             need_memory_mb_min = 16384\n",
            minimal_profile_toml(),
        );
        let p = Profile::from_str(&toml).unwrap();
        let caps = &p.capabilities_required;
        assert!(caps.need_iommu);
        assert_eq!(caps.need_gpu_class.as_deref(), Some("dGPU"));
        assert_eq!(caps.need_pcpu_min, Some(4));
        assert_eq!(caps.need_memory_mb_min, Some(16384));
    }

    #[test]
    fn lease_policy_defaults_are_permissive_empty() {
        // Empty controllers_allowed = any controller with a valid lease
        // may control. Empty operations_allowed = the agent applies its
        // default safe set (assign/unassign/balloon/start/shutdown).
        // The agent — not the manifest — owns the default safe set, so
        // here we just pin that the manifest fields default to empty.
        let p = Profile::from_str(minimal_profile_toml()).unwrap();
        assert!(p.lease_policy.controllers_allowed.is_empty());
        assert!(p.lease_policy.operations_allowed.is_empty());
    }

    #[test]
    fn lease_policy_round_trips_explicit_controllers_and_ops() {
        // Defense-in-depth use case: this manifest may only be touched
        // by named controllers, and only for the listed ops. Anything
        // else (e.g. `destroy`) is rejected by the agent's refusal layer.
        let toml = format!(
            "{}\n[lease_policy]\n\
             controllers_allowed = [\"laptop-id\", \"desk-box-id\"]\n\
             operations_allowed = [\"assign\", \"balloon\"]\n",
            minimal_profile_toml(),
        );
        let p = Profile::from_str(&toml).unwrap();
        assert_eq!(p.lease_policy.controllers_allowed,
                   vec!["laptop-id".to_string(), "desk-box-id".to_string()]);
        assert_eq!(p.lease_policy.operations_allowed,
                   vec!["assign".to_string(), "balloon".to_string()]);
    }

    #[test]
    fn mesh_sections_compose_with_existing_fields() {
        // Realistic shape: a stateful workload pinned to its anchor
        // node, requiring iGPU passthrough, restricted to a controller
        // allowlist. Pin that all three sections coexist with the
        // existing schema (storage, gpu, autostart, etc).
        let toml = format!(
            "{}\n\
             [gpu]\nmode = \"passthrough\"\ndevice = \"0000:00:02.0\"\n\
             [autostart]\nenabled = true\n\
             [anchor]\nnode = \"this-host\"\n\
             [capabilities_required]\nneed_iommu = true\nneed_gpu_class = \"iGPU\"\n\
             [lease_policy]\ncontrollers_allowed = [\"laptop-id\"]\n",
            minimal_profile_toml(),
        );
        let p = Profile::from_str(&toml).unwrap();
        assert_eq!(p.gpu.mode, "passthrough");
        assert!(p.autostart.enabled);
        assert_eq!(p.anchor.node.as_deref(), Some("this-host"));
        assert!(p.capabilities_required.need_iommu);
        assert_eq!(p.lease_policy.controllers_allowed,
                   vec!["laptop-id".to_string()]);
    }

    #[test]
    fn present_on_panel_defaults_off_for_old_manifests() {
        // Written before the field existed — must parse unchanged and
        // never grab the panel by surprise.
        let toml = format!("{}\n[autostart]\nenabled = true\n", minimal_profile_toml());
        let p = Profile::from_str(&toml).unwrap();
        assert!(p.autostart.enabled);
        assert!(!p.autostart.present_on_panel,
                "opt-in field must default to false for manifests that never set it");
    }

    #[test]
    fn present_on_panel_is_independent_of_enabled() {
        // A desktop-role manifest opts into both; the flag must round-trip.
        let toml = format!(
            "{}\n[autostart]\nenabled = true\npresent_on_panel = true\n",
            minimal_profile_toml());
        let p = Profile::from_str(&toml).unwrap();
        assert!(p.autostart.enabled);
        assert!(p.autostart.present_on_panel);
    }
}

// ---------------------------------------------------------------------------
// The producer/consumer seam for disk `source` paths
//
// THIS EXISTS BECAUSE THE TWO SIDES DRIFTED AND NEITHER TEST SUITE COULD SEE
// IT (Ptah VIII, ruling `b36ed9b6`). The lift PRODUCES a disk source into the
// manifest; `backend-xen` CONSUMES it inside a udev-less dom0 where
// `/dev/disk/by-id/*` never exists and must be resolved through sysfs.
//
// The producer accepted `nvme-`, `wwn-` and `scsi-`. The consumer resolves
// ONLY `nvme-` and refuses everything else. Both halves were correct in
// isolation and both were tested — the producer's tests even fed it real
// `scsi-SATA_INTEL_...` and `wwn-0x500a...` names — because each suite
// exercised its own function against its own fixtures. The defect lived
// between them, where neither looked.
//
// AND THE WIDENING WAS THE BUG, WHICH IS THE OPPOSITE OF WHAT AN AUDIT
// USUALLY FINDS. When nothing matches, the producer falls back to the
// CANONICAL path (`/dev/sda3`), which is KERNEL-CREATED rather than a udev
// symlink — so it exists inside dom0, and the consumer's first line accepts
// any path that exists. A SATA host would therefore have WORKED had the
// producer never accepted `scsi-`/`wwn-`. Accepting them handed dom0 a path
// it structurally refuses. A widening that reads as generalisation introduced
// the failure it appears to prevent, so NARROWING is the fix, not a
// regression.

/// Can a `/dev/disk/by-id/` name be resolved inside a udev-less dom0?
///
/// **ONE definition, both sides.** The lift must not emit a by-id path the
/// backend cannot resolve, and the backend's refusal must name the same rule.
/// Teaching the backend a new prefix therefore widens the producer in the
/// same edit — the seam cannot reopen by one side moving alone.
///
/// Only `nvme-` qualifies today, because the backend resolves it by matching
/// the trailing serial against `/sys/class/nvme/*/serial`. `nvme-eui.` is
/// excluded: it is a namespace-identifier alias carrying no serial to match.
///
/// For anything else the correct answer is to emit the CANONICAL path
/// instead. That costs the enumeration-stability by-id names buy — real for
/// multi-controller NVMe, which is precisely the case still covered — and it
/// is the difference between a machine that boots and one that refuses.
pub fn by_id_name_resolvable_without_udev(name: &str) -> bool {
    name.starts_with("nvme-") && !name.starts_with("nvme-eui.")
}

/// Is this a whole disk-source path the backend can resolve without udev?
///
/// Broader than [`by_id_name_resolvable_without_udev`], which judges a bare
/// by-id NAME. This judges a full source string, and it is what the seam
/// invariant should be checked against once more than one stable scheme
/// exists.
///
/// `/dev/disk/by-partuuid/<uuid>` qualifies because the KERNEL publishes
/// `PARTUUID=` in `/sys/class/block/<dev>/uevent` — no udev involved, and
/// transport-independent, so it serves `sd*` and `vd*` where the by-id serial
/// route serves only NVMe. Anything else must be a path that simply EXISTS in
/// dom0 (a canonical node like `/dev/sda3` or `/dev/loop7`), which the
/// backend accepts on its first line.
pub fn disk_source_resolvable_without_udev(source: &str) -> bool {
    if let Some(rest) = source.strip_prefix("/dev/disk/by-partuuid/") {
        return !rest.trim().is_empty();
    }
    if let Some(rest) = source.strip_prefix("/dev/disk/by-id/") {
        return by_id_name_resolvable_without_udev(rest);
    }
    // Not a udev-symlink namespace at all — a canonical node. Whether it
    // exists is dom0's to check; it is not a naming question.
    !source.starts_with("/dev/disk/")
}

#[cfg(test)]
mod by_id_seam_tests {
    use super::by_id_name_resolvable_without_udev as ok;

    /// The names the backend actually resolves.
    #[test]
    fn nvme_by_id_names_are_resolvable() {
        assert!(ok("nvme-Samsung_SSD_990_PRO_4TB_S7U6NU0Y743256F"));
        assert!(ok("nvme-Samsung_SSD_990_PRO_4TB_S7U6NU0Y743256F-part3"));
    }

    /// THE SEAM. These are the names the producer used to emit and the
    /// consumer structurally refuses. A SATA/SAS host got one of these
    /// written into its manifest and died at first guest create — AFTER the
    /// machine had been converted.
    #[test]
    fn scsi_and_wwn_names_are_not_resolvable_and_must_not_be_emitted() {
        assert!(!ok("scsi-SATA_INTEL_SSDSC2BW12_BTHV1234"));
        assert!(!ok("scsi-SATA_INTEL_SSDSC2BW12_BTHV1234-part3"));
        assert!(!ok("wwn-0x500a07511a234567"));
        assert!(!ok("wwn-0x500a07511a234567-part3"));
    }

    /// `nvme-eui.` carries no serial for the sysfs match, so it is excluded
    /// even though it starts with `nvme-`.
    #[test]
    fn nvme_eui_aliases_are_excluded() {
        assert!(!ok("nvme-eui.0025385a01b2c3d4"));
    }

    #[test]
    fn unrelated_names_are_not_resolvable() {
        assert!(!ok("usb-Generic_Flash_Disk_12345678"));
        assert!(!ok("ata-Samsung_SSD_860_EVO_1TB_S3Z8NB0K123456"));
        assert!(!ok(""));
    }

    use super::disk_source_resolvable_without_udev as src_ok;

    /// THE SEAM INVARIANT, now stated over full source strings because more
    /// than one stable scheme exists. Every path the producer may emit must
    /// satisfy this, and the backend must resolve exactly these.
    #[test]
    fn every_scheme_the_producer_may_emit_is_resolvable() {
        // by-id, NVMe only -- resolved via /sys/class/nvme/*/serial
        assert!(src_ok("/dev/disk/by-id/nvme-Samsung_SSD_990_PRO_S7U6-part3"));
        // by-partuuid, any transport -- resolved via /sys/class/block/*/uevent
        assert!(src_ok("/dev/disk/by-partuuid/70c211d6-4c5a-4684-aad9-215148c4b978"));
        // canonical nodes -- exist in dom0, kernel-created
        assert!(src_ok("/dev/sda3"));
        assert!(src_ok("/dev/nvme0n1p3"));
        assert!(src_ok("/dev/loop7"));
    }

    /// The udev-only namespaces that do NOT survive into dom0. These are the
    /// paths that killed a guest create after conversion.
    #[test]
    fn udev_only_namespaces_are_refused() {
        assert!(!src_ok("/dev/disk/by-id/scsi-SATA_INTEL_SSDSC2BW12_BTHV1234-part3"));
        assert!(!src_ok("/dev/disk/by-id/wwn-0x500a07511a234567-part3"));
        assert!(!src_ok("/dev/disk/by-id/nvme-eui.0025385a01b2c3d4"));
        // by-uuid/by-label are filesystem namespaces, also udev's work
        assert!(!src_ok("/dev/disk/by-uuid/1234-5678"));
        assert!(!src_ok("/dev/disk/by-label/rootfs"));
        // an empty partuuid names nothing
        assert!(!src_ok("/dev/disk/by-partuuid/"));
    }
}
