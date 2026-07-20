//! Hardware census — the lift's per-machine inventory routine.
//!
//! The lift runs on the machine it is installing, and that is the ONLY
//! moment the full truth about the hardware is cheaply readable: the
//! native drivers own every device (i915 exposes the panel's mode list;
//! under Xen, dom0's simpledrm exposes nothing), and /sys is fully
//! populated. So the census is part of the lift, per machine, a routine
//! and never a hand harvest (operator ruling, 2026-07-19) — the
//! portability test is a random HP or Lenovo with a different-but-similar
//! architecture, which must census CLEANLY (empty sections, never a
//! failed lift).
//!
//! Baked into the dom0 image:
//!   /etc/rotten-apple/census.json           machine-readable inventory
//!   /etc/rotten-apple/edid/<connector>.bin  raw EDID blobs (when exposed;
//!                                           this Dell's eDP exposes 0
//!                                           bytes — modes-first, EDID
//!                                           as a bonus, never required)
//!
//! Consumers, present and planned: the presenter (panel-derived mode
//! selection), venus-as-a-boy (real mode lists for virtio-gpu), the
//! cockpit hardware panel, the mesh capacity ledger, and the qemu USB
//! redirection rung (which devices exist to offer a guest).
//!
//! Everything reads under a caller-supplied root so tests fixture a fake
//! tree; every absence is tolerated.

use std::path::Path;

use serde_json::{json, Value};

/// One machine's gathered inventory, ready to bake.
#[derive(Debug, Clone)]
pub struct Census {
    /// Pretty-printed census.json content.
    pub json: String,
    /// Raw EDID blobs by connector name, only those with actual bytes.
    pub edid_blobs: Vec<(String, Vec<u8>)>,
    /// Human lines for the lift's plan/execute log.
    pub summary: Vec<String>,
}

impl Census {
    /// A census with nothing in it — for tests and non-lift callers that
    /// need a `RootfsSpec` without walking a machine.
    pub fn empty() -> Self {
        Census { json: "{}".into(), edid_blobs: Vec::new(), summary: Vec::new() }
    }
}

/// Sanity cap: a real EDID is 128 bytes to a few KB of extensions.
const EDID_MAX: u64 = 4096;

fn read_trim(p: &Path) -> Option<String> {
    let s = std::fs::read_to_string(p).ok()?;
    let t = s.trim().to_string();
    if t.is_empty() { None } else { Some(t) }
}

/// Basename of a symlink target, e.g. driver -> .../iwlwifi, iommu_group
/// -> .../kernel/iommu_groups/8.
fn link_base(p: &Path) -> Option<String> {
    let t = std::fs::read_link(p).ok()?;
    Some(t.file_name()?.to_string_lossy().into_owned())
}

fn sorted_dir(p: &Path) -> Vec<std::path::PathBuf> {
    let mut v: Vec<_> = std::fs::read_dir(p)
        .map(|rd| rd.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    v.sort();
    v
}

fn machine(root: &Path) -> Value {
    let dmi = root.join("sys/class/dmi/id");
    json!({
        "vendor": read_trim(&dmi.join("sys_vendor")),
        "product": read_trim(&dmi.join("product_name")),
        "sku": read_trim(&dmi.join("product_sku")),
        "board": read_trim(&dmi.join("board_name")),
        "kernel": read_trim(&root.join("proc/sys/kernel/osrelease")),
    })
}

/// DRM connectors: status + mode list, plus raw EDID bytes when the
/// connector actually exposes them.
fn drm(root: &Path) -> (Vec<Value>, Vec<(String, Vec<u8>)>) {
    let mut conns = Vec::new();
    let mut blobs = Vec::new();
    for dir in sorted_dir(&root.join("sys/class/drm")) {
        let name = dir.file_name().unwrap_or_default().to_string_lossy().into_owned();
        // Connectors are card<N>-<TYPE>-<n>; skip bare cards and renderD*.
        if !name.contains('-') {
            continue;
        }
        let status = read_trim(&dir.join("status"));
        let modes: Vec<String> = std::fs::read_to_string(dir.join("modes"))
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect();
        let mut edid_len = 0usize;
        if let Ok(meta) = std::fs::metadata(dir.join("edid"))
            && meta.len() > 0
            && meta.len() <= EDID_MAX
            && let Ok(bytes) = std::fs::read(dir.join("edid"))
            && !bytes.is_empty()
        {
            edid_len = bytes.len();
            blobs.push((name.clone(), bytes));
        }
        conns.push(json!({
            "connector": name,
            "status": status,
            "modes": modes,
            "edid_bytes": edid_len,
        }));
    }
    (conns, blobs)
}

fn pci(root: &Path) -> Vec<Value> {
    sorted_dir(&root.join("sys/bus/pci/devices"))
        .into_iter()
        .map(|d| {
            json!({
                "bdf": d.file_name().unwrap_or_default().to_string_lossy(),
                "vendor": read_trim(&d.join("vendor")),
                "device": read_trim(&d.join("device")),
                "class": read_trim(&d.join("class")),
                "driver": link_base(&d.join("driver")),
                "iommu_group": link_base(&d.join("iommu_group")),
            })
        })
        .collect()
}

fn usb(root: &Path) -> Vec<Value> {
    sorted_dir(&root.join("sys/bus/usb/devices"))
        .into_iter()
        // Devices have idVendor; interface dirs (1-3:1.0) do not.
        .filter(|d| d.join("idVendor").exists())
        .map(|d| {
            json!({
                "port": d.file_name().unwrap_or_default().to_string_lossy(),
                "id": format!(
                    "{}:{}",
                    read_trim(&d.join("idVendor")).unwrap_or_default(),
                    read_trim(&d.join("idProduct")).unwrap_or_default()
                ),
                "product": read_trim(&d.join("product")),
                "speed": read_trim(&d.join("speed")),
            })
        })
        .collect()
}

/// Parse /proc/bus/input/devices blocks: bus, name, handlers, EV mask.
fn input(root: &Path) -> Vec<Value> {
    let text = std::fs::read_to_string(root.join("proc/bus/input/devices"))
        .unwrap_or_default();
    text.split("\n\n")
        .filter(|b| !b.trim().is_empty())
        .map(|block| {
            let field = |pfx: &str| {
                block
                    .lines()
                    .find_map(|l| l.strip_prefix(pfx))
                    .map(|s| s.trim().trim_matches('"').to_string())
            };
            let bus = block
                .lines()
                .find_map(|l| l.strip_prefix("I: Bus="))
                .and_then(|l| l.split_whitespace().next())
                .map(str::to_string);
            json!({
                "name": field("N: Name="),
                "handlers": field("H: Handlers="),
                "ev": field("B: EV="),
                "bus": bus,
            })
        })
        .collect()
}

fn sound(root: &Path) -> Vec<String> {
    std::fs::read_to_string(root.join("proc/asound/cards"))
        .unwrap_or_default()
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

fn v4l2(root: &Path) -> Vec<Value> {
    sorted_dir(&root.join("sys/class/video4linux"))
        .into_iter()
        .map(|d| {
            json!({
                "node": d.file_name().unwrap_or_default().to_string_lossy(),
                "name": read_trim(&d.join("name")),
            })
        })
        .collect()
}

fn thunderbolt(root: &Path) -> Vec<Value> {
    sorted_dir(&root.join("sys/bus/thunderbolt/devices"))
        .into_iter()
        .map(|d| {
            json!({
                "id": d.file_name().unwrap_or_default().to_string_lossy(),
                "security": read_trim(&d.join("security")),
                "device_name": read_trim(&d.join("device_name")),
                "vendor_name": read_trim(&d.join("vendor_name")),
            })
        })
        .collect()
}

fn power(root: &Path) -> Vec<Value> {
    sorted_dir(&root.join("sys/class/power_supply"))
        .into_iter()
        .map(|d| {
            json!({
                "name": d.file_name().unwrap_or_default().to_string_lossy(),
                "type": read_trim(&d.join("type")),
            })
        })
        .collect()
}

fn thermal(root: &Path) -> Vec<Value> {
    sorted_dir(&root.join("sys/class/thermal"))
        .into_iter()
        .filter(|d| {
            d.file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .starts_with("thermal_zone")
        })
        .map(|d| {
            json!({
                "zone": d.file_name().unwrap_or_default().to_string_lossy(),
                "type": read_trim(&d.join("type")),
            })
        })
        .collect()
}

/// Walk the machine under `root` ("/" in a real lift; a fixture in tests).
/// Never fails: a section whose tree is absent is simply empty.
pub fn gather(root: &Path) -> Census {
    let (drm_conns, edid_blobs) = drm(root);
    let pci_devs = pci(root);
    let usb_devs = usb(root);
    let inputs = input(root);
    let sound_cards = sound(root);
    let cams = v4l2(root);
    let tb = thunderbolt(root);
    let psu = power(root);
    let zones = thermal(root);

    let gathered_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let doc = json!({
        "census_version": 1,
        "gathered_unix": gathered_unix,
        "machine": machine(root),
        "drm": drm_conns,
        "pci": pci_devs,
        "usb": usb_devs,
        "input": inputs,
        "sound": sound_cards,
        "v4l2": cams,
        "thunderbolt": tb,
        "power": psu,
        "thermal": zones,
    });

    let connected: Vec<&str> = doc["drm"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter(|c| c["status"] == "connected")
                .filter_map(|c| c["connector"].as_str())
                .collect()
        })
        .unwrap_or_default();

    let summary = vec![
        format!(
            "machine: {} {}",
            doc["machine"]["vendor"].as_str().unwrap_or("?"),
            doc["machine"]["product"].as_str().unwrap_or("?")
        ),
        format!(
            "drm: {} connector(s), connected: {} ({} EDID blob(s) captured)",
            drm_conns_len(&doc),
            if connected.is_empty() { "none".into() } else { connected.join(", ") },
            edid_blobs.len()
        ),
        format!(
            "pci: {}  usb: {}  input: {}  sound: {}  v4l2: {}  tb: {}  \
             power: {}  thermal: {}",
            doc["pci"].as_array().map_or(0, Vec::len),
            doc["usb"].as_array().map_or(0, Vec::len),
            doc["input"].as_array().map_or(0, Vec::len),
            doc["sound"].as_array().map_or(0, Vec::len),
            doc["v4l2"].as_array().map_or(0, Vec::len),
            doc["thunderbolt"].as_array().map_or(0, Vec::len),
            doc["power"].as_array().map_or(0, Vec::len),
            doc["thermal"].as_array().map_or(0, Vec::len),
        ),
    ];

    Census {
        json: serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".into()),
        edid_blobs,
        summary,
    }
}

fn drm_conns_len(doc: &Value) -> usize {
    doc["drm"].as_array().map_or(0, Vec::len)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> tempfile::TempDir {
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        // DMI + kernel
        std::fs::create_dir_all(r.join("sys/class/dmi/id")).unwrap();
        std::fs::write(r.join("sys/class/dmi/id/sys_vendor"), "Dell Inc.\n").unwrap();
        std::fs::write(r.join("sys/class/dmi/id/product_name"), "Precision 5770\n").unwrap();
        std::fs::create_dir_all(r.join("proc/sys/kernel")).unwrap();
        std::fs::write(r.join("proc/sys/kernel/osrelease"), "7.0.0-27-generic\n").unwrap();
        // DRM: a connected panel with modes but an EMPTY edid (this very
        // Dell's behavior), plus a disconnected port with a real EDID.
        let edp = r.join("sys/class/drm/card1-eDP-1");
        std::fs::create_dir_all(&edp).unwrap();
        std::fs::write(edp.join("status"), "connected\n").unwrap();
        std::fs::write(edp.join("modes"), "3840x2400\n3840x2400\n").unwrap();
        std::fs::write(edp.join("edid"), b"").unwrap();
        let dp = r.join("sys/class/drm/card1-DP-1");
        std::fs::create_dir_all(&dp).unwrap();
        std::fs::write(dp.join("status"), "disconnected\n").unwrap();
        std::fs::write(dp.join("modes"), "").unwrap();
        std::fs::write(dp.join("edid"), [0u8, 255, 255, 255, 255, 255, 255, 0]).unwrap();
        // PCI: one device with driver + iommu group links.
        let pcidev = r.join("sys/bus/pci/devices/0000:00:02.0");
        std::fs::create_dir_all(&pcidev).unwrap();
        std::fs::write(pcidev.join("vendor"), "0x8086\n").unwrap();
        std::fs::write(pcidev.join("device"), "0x46a6\n").unwrap();
        std::fs::write(pcidev.join("class"), "0x030000\n").unwrap();
        std::fs::create_dir_all(r.join("sys/kernel/iommu_groups/0")).unwrap();
        std::os::unix::fs::symlink(
            r.join("sys/kernel/iommu_groups/0"),
            pcidev.join("iommu_group"),
        )
        .unwrap();
        // Input: two blocks, one keyboard, one i2c touchscreen.
        std::fs::create_dir_all(r.join("proc/bus/input")).unwrap();
        std::fs::write(
            r.join("proc/bus/input/devices"),
            "I: Bus=0011 Vendor=0001 Product=0001 Version=ab41\n\
             N: Name=\"AT Translated Set 2 keyboard\"\n\
             H: Handlers=sysrq kbd event3 leds\n\
             B: EV=120013\n\
             \n\
             I: Bus=0018 Vendor=04f3 Product=2a15 Version=0100\n\
             N: Name=\"ELAN2097:00 04F3:2A15\"\n\
             H: Handlers=mouse0 event4\n\
             B: EV=1b\n",
        )
        .unwrap();
        t
    }

    #[test]
    fn census_captures_modes_even_when_edid_is_empty() {
        let t = fixture();
        let c = gather(t.path());
        let doc: Value = serde_json::from_str(&c.json).unwrap();
        let edp = doc["drm"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["connector"] == "card1-eDP-1")
            .unwrap();
        assert_eq!(edp["status"], "connected");
        assert_eq!(edp["modes"].as_array().unwrap().len(), 2);
        assert_eq!(edp["edid_bytes"], 0, "empty edid must not fake a blob");
        // The disconnected DP DID expose bytes — captured as a blob.
        assert_eq!(c.edid_blobs.len(), 1);
        assert_eq!(c.edid_blobs[0].0, "card1-DP-1");
        assert_eq!(c.edid_blobs[0].1.len(), 8);
    }

    #[test]
    fn census_reads_machine_pci_and_input() {
        let t = fixture();
        let c = gather(t.path());
        let doc: Value = serde_json::from_str(&c.json).unwrap();
        assert_eq!(doc["machine"]["vendor"], "Dell Inc.");
        assert_eq!(doc["machine"]["kernel"], "7.0.0-27-generic");
        assert_eq!(doc["pci"][0]["bdf"], "0000:00:02.0");
        assert_eq!(doc["pci"][0]["iommu_group"], "0");
        let names: Vec<&str> = doc["input"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|i| i["name"].as_str())
            .collect();
        assert!(names.contains(&"AT Translated Set 2 keyboard"));
        assert!(names.contains(&"ELAN2097:00 04F3:2A15"));
    }

    #[test]
    fn census_of_a_bare_tree_is_clean_never_fatal() {
        // The HP/Lenovo guarantee: a machine with nothing where we expect
        // it produces an EMPTY census, not a failed lift.
        let t = tempfile::tempdir().unwrap();
        let c = gather(t.path());
        let doc: Value = serde_json::from_str(&c.json).unwrap();
        assert_eq!(doc["census_version"], 1);
        assert_eq!(doc["drm"].as_array().unwrap().len(), 0);
        assert_eq!(doc["pci"].as_array().unwrap().len(), 0);
        assert!(c.edid_blobs.is_empty());
        assert_eq!(c.summary.len(), 3);
    }
}
