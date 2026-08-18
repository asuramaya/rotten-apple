//! Round-trip the example manifests through the schema. These are the
//! canonical "does the parser still match the published schema" checks.
//!
//! Both example manifests must:
//!   1. Load without error against the v0.0.1 schema
//!   2. Validate against both the Xen reference capabilities and the
//!      Hyper-V reference capabilities (zero issues on either)
//!
//! If either of these fails, either the schema or the example drifted —
//! both must be updated together.

use rotten_apple_manifest::{BackendCapabilities, Profile, ProfileKind, TpmMode};

const UBUNTU_DESKTOP_TOML: &str = "../../manifests/ubuntu-desktop.example.toml";
const ICLOUD_KEYCHAIN_TOML: &str = "../../manifests/icloud-keychain.example.toml";

#[test]
fn ubuntu_desktop_loads_and_validates_on_both_backends() {
    let p = Profile::load(UBUNTU_DESKTOP_TOML).expect("load ubuntu-desktop");
    assert_eq!(p.name(), "ubuntu-desktop");
    assert_eq!(*p.kind(), ProfileKind::Desktop);
    assert!(matches!(p.tpm.mode, TpmMode::Swtpm));
    assert_eq!(p.gpu.mode, "passthrough");

    let xen = p.validate_against(&BackendCapabilities::xen_reference());
    let hv  = p.validate_against(&BackendCapabilities::hyperv_reference());
    assert!(xen.is_empty(), "ubuntu-desktop on xen had issues: {xen:?}");
    assert!(hv.is_empty(),  "ubuntu-desktop on hyperv had issues: {hv:?}");
}

#[test]
fn icloud_keychain_loads_and_validates_on_both_backends() {
    let p = Profile::load(ICLOUD_KEYCHAIN_TOML).expect("load icloud-keychain");
    assert_eq!(p.name(), "icloud-keychain");
    assert_eq!(*p.kind(), ProfileKind::Appliance);
    assert_eq!(p.gpu.mode, "none");
    assert!(p.trigger.is_some(), "icloud-keychain must declare a trigger");
    assert_eq!(
        p.trigger.as_ref().unwrap().kind,
        "browser-native-messaging",
    );

    let xen = p.validate_against(&BackendCapabilities::xen_reference());
    let hv  = p.validate_against(&BackendCapabilities::hyperv_reference());
    assert!(xen.is_empty(), "icloud-keychain on xen had issues: {xen:?}");
    assert!(hv.is_empty(),  "icloud-keychain on hyperv had issues: {hv:?}");
}

#[test]
fn ubuntu_desktop_resource_sizes_decoded_to_bytes() {
    let p = Profile::load(UBUNTU_DESKTOP_TOML).unwrap();
    // memory_active = "56G"
    assert_eq!(p.resources.memory_active_bytes, 56u64 << 30);
    // memory_idle = "8G"
    assert_eq!(p.resources.memory_idle_bytes, 8u64 << 30);
    // memory_minimum = "2G"
    assert_eq!(p.resources.memory_minimum_bytes, 2u64 << 30);
}

#[test]
fn icloud_keychain_appliance_sizing_is_small() {
    let p = Profile::load(ICLOUD_KEYCHAIN_TOML).unwrap();
    assert_eq!(p.resources.memory_active_bytes,  1u64 << 30);          // 1G
    assert_eq!(p.resources.memory_idle_bytes,    256u64 << 20);        // 256M
    assert_eq!(p.resources.memory_minimum_bytes, 128u64 << 20);        // 128M
    assert_eq!(p.autostart.suspend_after_idle, Some(30));              // 30s
}

// ---------------------------------------------------------------------------
// The Windows guest — the first manifest whose root disk dom0 cannot see.

const WINDOWS_DOMU_TOML: &str = "../../manifests/this-machine-windows-domu.toml";

#[test]
fn windows_domu_loads_and_validates_on_xen() {
    let p = Profile::load(WINDOWS_DOMU_TOML).expect("load this-machine-windows-domu");
    assert_eq!(p.name(), "windows-domu");
    assert_eq!(*p.kind(), ProfileKind::Appliance);

    // The whole point: no dom0-visible root, and a PCI function that
    // carries it. Either half alone is a guest that cannot boot.
    assert!(p.root_is_passthrough(), "root must be pci-passthrough");
    assert!(p.storage.root.source.is_none() && p.storage.root.path.is_none(),
            "dom0 has no such device; naming one is the libvirt contradiction");
    assert_eq!(p.claimed_pci_functions().unwrap(), vec!["0000:03:00.0".to_string()]);

    let xen = p.validate_against(&BackendCapabilities::xen_reference());
    assert!(xen.is_empty(), "windows-domu on xen had issues: {xen:?}");
}

#[test]
fn windows_domu_is_not_claimed_by_the_igpu() {
    // 0000:00:02.0 belongs to the Ubuntu desktop guest. One physical
    // function cannot be granted to two guests, and nothing in the schema
    // would catch that across two files — so it is asserted here, where
    // both manifests are in view.
    let win = Profile::load(WINDOWS_DOMU_TOML).unwrap();
    let ubu = Profile::load("../../manifests/this-machine-ubuntu-domu.toml").unwrap();
    let win_fns = win.claimed_pci_functions().unwrap();
    let ubu_fns = ubu.claimed_pci_functions().unwrap();
    for f in &win_fns {
        assert!(!ubu_fns.contains(f),
                "{f} is claimed by BOTH this-machine guests: win={win_fns:?} ubu={ubu_fns:?}");
    }
}
