//! The cockpit inside a guest: it shows and manages dom0's machine, never the
//! guest's own idea of one.

use crate::daemon_client::{DaemonClient, DaemonError};
use rotten_apple_fabric::KeyPair;
use rotten_apple_orchestratord::manage::{ADDR, KEY_NODE};
use rotten_apple_presenter::metal::RealXenStore;
use rotten_apple_presenter::XenStore as _;

fn is_guest(hypervisor: &str, capabilities: &str) -> bool { hypervisor.trim() == "xen" && !capabilities.contains("control_d") }

pub fn here() -> bool {
    // Without xenfs mounted dom0 cannot be told from a guest; bit 1 of the
    // features says it as well.
    let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
    let features = u32::from_str_radix(read("/sys/hypervisor/properties/features").trim(), 16).unwrap_or(0);
    const DOM0: u32 = 1 << 11;
    is_guest(&read("/sys/hypervisor/type"), &read("/proc/xen/capabilities")) && features & DOM0 == 0
}

/// Connect to dom0, once somebody at the panel has allowed it.
pub fn connect(waiting: impl FnOnce()) -> Result<DaemonClient, DaemonError> {
    let failed = |message: String| DaemonError::Rpc { code: -32003, message };
    let key = KeyPair::load_or_generate().map_err(|e| failed(format!("this guest's key (are you root?): {e}")))?;
    let mut xs = RealXenStore::open().map_err(|e| failed(e.to_string()))?;
    xs.write(KEY_NODE, &hex::encode(key.public().to_bytes())).map_err(|e| failed(e.to_string()))?;
    let name = xs.read("name").filter(|n| !n.is_empty()).ok_or_else(|| failed("this guest has no name".into()))?;
    DaemonClient::connect_dom0(ADDR, &name, key, waiting)
}

#[cfg(test)]
mod tests {
    #[test]
    fn dom0_and_bare_metal_are_no_guests() {
        assert!(super::is_guest("xen\n", ""));
        assert!(!super::is_guest("xen\n", "control_d\n"));
        assert!(!super::is_guest("", ""));
    }
}
