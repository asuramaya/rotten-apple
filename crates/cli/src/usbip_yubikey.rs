//! Shared, pure-where-possible USBIP/YubiKey helpers — used by both
//! `seal` (crates/cli/src/submit.rs, a presence-check only as of ruling
//! 3f874cdb) and the guest-side key-bridge watcher (key_bridge.rs, the
//! thing that actually attaches). Neither owns this logic; both consume
//! it, so it lives here rather than in either.

use std::path::{Path, PathBuf};

/// dom0's usbipd, reachable on the guest bridge.
pub const DOM0_USBIP_HOST: &str = "10.42.0.1";

/// Busids of Yubico devices in `usbip list -r` output. The line shape:
/// `        1-3: Yubico.com : unknown product (1050:0402)`
pub fn parse_exported_yubico_busids(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        if !line.contains("(1050:") {
            continue;
        }
        if let Some((busid, _)) = line.trim_start().split_once(':') {
            let b = busid.trim();
            if !b.is_empty()
                && b.chars().all(|c| c.is_ascii_digit() || c == '-' || c == '.')
            {
                out.push(b.to_string());
            }
        }
    }
    out
}

/// Does `dir` (a `/sys/bus/usb/devices`-shaped directory) contain any
/// device reporting `idVendor == vendor`? Parametrized on the directory
/// so it's testable against a fixture tree, not just the real `/sys`.
fn devices_contain_vendor(dir: &Path, vendor: &str) -> bool {
    std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten().any(|e| {
                std::fs::read_to_string(e.path().join("idVendor"))
                    .is_ok_and(|v| v.trim() == vendor)
            })
        })
        .unwrap_or(false)
}

/// Is a Yubico device (vendor 1050) currently visible to THIS machine —
/// attached via usbip or plugged in directly, doesn't matter which. The
/// one fact the watcher's "is there anything to do this pass?" actually
/// needs. NOT what `seal` should ask (see `yubico_hidraw_openable` below)
/// — presence says nothing about whether the invoking user can open it.
///
/// Boundary, not a bug (Ra XXXI, 2026-07-22): "any 1050:* present" means
/// a SECOND YubiKey plugged in alongside an already-attached one won't be
/// separately noticed — correct for the single-signing-key use case this
/// was built for, not built out further speculatively.
pub fn guest_sees_yubico() -> bool {
    devices_contain_vendor(Path::new("/sys/bus/usb/devices"), "1050")
}

/// Hidraw device paths under `dir` (a `/sys/class/hidraw`-shaped
/// directory) belonging to a Yubico (vendor 1050) HID device, read from
/// each node's own `device/uevent` (`HID_ID=<bus>:<vendor>:<product>`,
/// hex) — simpler and more direct than tracing the USB device tree's
/// parent/child relationship to find which hidraw belongs to which busid.
/// Parametrized on the directory so it's testable against a fixture tree.
fn yubico_hidraw_paths(dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else { return Vec::new() };
    rd.flatten()
        .filter(|e| {
            std::fs::read_to_string(e.path().join("device/uevent"))
                .is_ok_and(|s| {
                    s.lines().any(|l| {
                        l.strip_prefix("HID_ID=")
                            .and_then(|rest| rest.split(':').nth(1))
                            .and_then(|v| u32::from_str_radix(v, 16).ok())
                            == Some(0x1050)
                    })
                })
        })
        .map(|e| Path::new("/dev").join(e.file_name()))
        .collect()
}

/// Can THIS process — unprivileged, the same as `seal` runs — actually
/// OPEN a hidraw node belonging to a Yubico device? The property `seal`
/// depends on, not just "is one present" (Ra XXXI, 2026-07-22: presence
/// survives a silently-failed hidraw ACL grant; libfido2's "device not
/// found" really means "no device I can OPEN", and a presence-only check
/// sails right past that failure — exactly what happened, undiagnosed,
/// the night this watcher was built).
pub fn yubico_hidraw_openable() -> bool {
    yubico_hidraw_paths(Path::new("/sys/class/hidraw")).iter().any(|p| {
        std::fs::OpenOptions::new().read(true).write(true).open(p).is_ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yubico_busids_parse_from_usbip_list_and_nothing_else_does() {
        // Shape captured live 2026-07-20 (dom0 has no usb.ids, so the
        // vendor renders as "unknown"). The parser must key on the VID in
        // parentheses, never the vendor STRING, and must skip the path/
        // interface continuation lines and non-Yubico exports.
        let text = "Exportable USB devices\n\
                    ======================\n\
                     - 10.42.0.1\n\
                    \x20       1-3: unknown vendor : unknown product (1050:0402)\n\
                    \x20          : /sys/devices/pci0000:00/0000:00:14.0/usb1/1-3\n\
                    \x20          : (Defined at Interface level) (00/00/00)\n\
                    \x20       7-2.3.2.4.3: unknown vendor : unknown product (1050:0402)\n\
                    \x20          : /sys/devices/pci0000:00/usb7/7-2.3.2.4.3\n\
                    \x20       2-1: Corsair : ST100 (1b1c:0a34)\n";
        assert_eq!(
            parse_exported_yubico_busids(text),
            vec!["1-3".to_string(), "7-2.3.2.4.3".to_string()],
            "both direct-port and hub-deep busids, never the Corsair"
        );
        assert!(parse_exported_yubico_busids("usbip: error: failed to open\n").is_empty());
    }

    #[test]
    fn yubico_busids_survive_a_moved_key() {
        // The operator moving the key to a different port/hub mid-session
        // (2026-07-20) is why nothing here may hardcode a busid — a second,
        // DIFFERENT busid for the same device class must parse the same way.
        let text = "        4-2.1: Yubico.com : YubiKey OTP+FIDO+CCID (1050:0407)\n";
        assert_eq!(parse_exported_yubico_busids(text), vec!["4-2.1".to_string()]);
    }

    #[test]
    fn yubico_busids_handle_a_multi_key_list() {
        let text = "        1-3: Yubico.com : Security Key (1050:0120)\n\
                     - continuation line, not a device\n\
                    \x20       2-4.1: Yubico.com : YubiKey 4/5 U2F (1050:0402)\n";
        assert_eq!(
            parse_exported_yubico_busids(text),
            vec!["1-3".to_string(), "2-4.1".to_string()]
        );
    }

    fn write_device(dir: &Path, name: &str, id_vendor: Option<&str>) {
        let d = dir.join(name);
        std::fs::create_dir_all(&d).unwrap();
        if let Some(v) = id_vendor {
            std::fs::write(d.join("idVendor"), format!("{v}\n")).unwrap();
        }
    }

    #[test]
    fn devices_contain_vendor_finds_a_matching_device_among_others() {
        let t = std::env::temp_dir()
            .join(format!("ra-usb-fixture-{}-a", std::process::id()));
        let _ = std::fs::remove_dir_all(&t);
        write_device(&t, "1-1", Some("8087")); // unrelated (Intel hub)
        write_device(&t, "1-2", Some("1050")); // the key
        write_device(&t, "1-3", None);         // no idVendor file at all
        assert!(devices_contain_vendor(&t, "1050"));
        assert!(!devices_contain_vendor(&t, "0403"));
        let _ = std::fs::remove_dir_all(&t);
    }

    #[test]
    fn devices_contain_vendor_is_false_on_an_empty_or_missing_tree() {
        let t = std::env::temp_dir()
            .join(format!("ra-usb-fixture-{}-b", std::process::id()));
        let _ = std::fs::remove_dir_all(&t);
        std::fs::create_dir_all(&t).unwrap();
        assert!(!devices_contain_vendor(&t, "1050"));
        assert!(!devices_contain_vendor(&t.join("does-not-exist"), "1050"));
        let _ = std::fs::remove_dir_all(&t);
    }

    fn write_hidraw(dir: &Path, name: &str, uevent: Option<&str>) {
        let d = dir.join(name).join("device");
        std::fs::create_dir_all(&d).unwrap();
        if let Some(u) = uevent {
            std::fs::write(d.join("uevent"), u).unwrap();
        }
    }

    #[test]
    fn yubico_hidraw_paths_finds_only_the_matching_vendor() {
        let t = std::env::temp_dir()
            .join(format!("ra-hidraw-fixture-{}-a", std::process::id()));
        let _ = std::fs::remove_dir_all(&t);
        write_hidraw(&t, "hidraw0",
            Some("DRIVER=hid-generic\nHID_ID=0003:0000046D:0000C52B\nHID_NAME=Logitech Receiver\n"));
        write_hidraw(&t, "hidraw1",
            Some("DRIVER=hid-generic\nHID_ID=0003:00001050:00000407\nHID_NAME=Yubico YubiKey\n"));
        write_hidraw(&t, "hidraw2", None); // no uevent at all
        let mut found: Vec<String> = yubico_hidraw_paths(&t).iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        found.sort();
        assert_eq!(found, vec!["hidraw1".to_string()]);
        let _ = std::fs::remove_dir_all(&t);
    }

    #[test]
    fn yubico_hidraw_paths_is_empty_on_a_missing_tree() {
        assert!(yubico_hidraw_paths(Path::new("/does/not/exist/at/all")).is_empty());
    }
}
