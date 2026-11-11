//! Firmware + shim state snapshot, and the drift check over it.
//!
//! Why this exists (Osiris obligation 060e8d7c): on the Dell, a one-boot
//! debug toggle -- shim's `SHIM_VERBOSE` efivar, set by
//! `mokutil --set-verbosity true` -- was left on for two weeks and made the
//! firmware hang on every shim boot. A BIOS update landed in the same window
//! and took the blame. Snapshotting firmware/shim state and flagging any
//! change, plus any non-default debug toggle, would have caught it on day one.
//!
//! READ-ONLY by construction: this module only ever reads an efivars-shaped
//! directory and /sys/class/dmi/id. It never writes efivars, NVRAM or /boot.
//! A var we could not read (root-only, EACCES) is recorded as `unreadable`,
//! never `absent` -- "couldn't look" and "isn't there" are different answers
//! and a check that conflates them is confidently wrong.
//!
//! Baseline format: one `key<TAB>value` line per item, sorted. Neither crate
//! depends on serde_json, so this stays dependency-free.
//!
//! A per-boot hook (systemd unit or the bootstrapper's init) belongs on the
//! `rotten-apple firmware-drift` CLI command; it is deliberately not wired.

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::Path;

pub const GLOBAL_GUID: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
pub const DB_GUID: &str = "d719b2cb-3d3a-4596-a3bc-dad00e67656f";
pub const SHIM_GUID: &str = "605dab50-e046-4300-abb6-3dd810dd8b23";

pub const DEFAULT_EFIVARS: &str = "/sys/firmware/efi/efivars";
pub const DEFAULT_DMI: &str = "/sys/class/dmi/id";
pub const DEFAULT_BASELINE: &str = "/var/lib/rotten-apple/firmware-baseline.tsv";

/// Toggles whose presence is recorded (name, under the shim GUID).
const TOGGLES: [&str; 7] = [
    "SHIM_VERBOSE", "SHIM_DEBUG", "SbatPolicy", "MokSBState", "MokDBState",
    "MokIgnoreDB", "MokPolicy",
];
const DIGESTED: [(&str, &str); 8] = [
    ("PK", GLOBAL_GUID), ("KEK", GLOBAL_GUID), ("db", DB_GUID), ("dbx", DB_GUID),
    ("MokListRT", SHIM_GUID), ("MokListXRT", SHIM_GUID),
    ("MokListTrustedRT", SHIM_GUID), ("SbatLevelRT", SHIM_GUID),
];
const DMI: [&str; 4] = ["bios_version", "bios_date", "board_vendor", "board_name"];

/// Every item is a short string: `absent`, `unreadable`, `malformed`,
/// `byte=NN`, `sha256=HEX size=N` (SbatLevelRT adds ` text=...`), or for
/// toggles `present data=HEX`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Snapshot {
    pub items: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// Both sides readable and different.
    Changed,
    /// One side could not be read, so we cannot say whether it changed.
    Inconclusive,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub key: String,
    pub old: String,
    pub new: String,
    pub kind: Kind,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Toggles {
    /// Loud: debug output is on.
    pub warnings: Vec<String>,
    /// Notable, not a failure.
    pub notes: Vec<String>,
    /// Toggles we could not read -- unknown, not "off".
    pub unreadable: Vec<String>,
}

enum Var {
    Absent,
    Unreadable,
    Malformed,
    Data(Vec<u8>),
}

fn read_var(dir: &Path, name: &str, guid: &str) -> Var {
    match std::fs::read(dir.join(format!("{name}-{guid}"))) {
        Ok(b) if b.len() >= 4 => Var::Data(b[4..].to_vec()), // strip 4-byte attributes
        Ok(_) => Var::Malformed,
        Err(e) if e.kind() == ErrorKind::NotFound => Var::Absent,
        Err(_) => Var::Unreadable, // EACCES, EISDIR, ...: could not look
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn digest(d: &[u8]) -> String {
    format!("sha256={} size={}", hex(&Sha256::digest(d)), d.len())
}

fn first_byte(v: Var) -> String {
    match v {
        Var::Absent => "absent".into(),
        Var::Unreadable => "unreadable".into(),
        Var::Malformed => "malformed".into(),
        Var::Data(d) => match d.first() {
            Some(b) => format!("byte={b:02x}"),
            None => "malformed".into(),
        },
    }
}

fn read_dmi(root: &Path, name: &str) -> String {
    match std::fs::read_to_string(root.join(name)) {
        Ok(s) => s.trim().to_string(),
        Err(e) if e.kind() == ErrorKind::NotFound => "absent".into(),
        Err(_) => "unreadable".into(),
    }
}

/// Pure read of an efivars-shaped dir and a DMI-shaped dir.
pub fn snapshot(efivars: &Path, dmi: &Path) -> Snapshot {
    let mut items = BTreeMap::new();
    items.insert("SecureBoot".into(), first_byte(read_var(efivars, "SecureBoot", GLOBAL_GUID)));
    items.insert("SetupMode".into(), first_byte(read_var(efivars, "SetupMode", GLOBAL_GUID)));
    for (name, guid) in DIGESTED {
        let v = match read_var(efivars, name, guid) {
            Var::Absent => "absent".into(),
            Var::Unreadable => "unreadable".into(),
            Var::Malformed => "malformed".into(),
            Var::Data(d) => {
                let mut s = digest(&d);
                if name == "SbatLevelRT" {
                    s.push_str(&format!(
                        " text={}",
                        String::from_utf8_lossy(&d).trim_end_matches('\0')
                            .replace('\\', "\\\\").replace('\n', "\\n").replace('\t', "\\t")
                    ));
                }
                s
            }
        };
        items.insert(name.into(), v);
    }
    for name in TOGGLES {
        let v = match read_var(efivars, name, SHIM_GUID) {
            Var::Absent => "absent".into(),
            Var::Unreadable => "unreadable".into(),
            Var::Malformed => "malformed".into(),
            Var::Data(d) => format!("present data={}", hex(&d)),
        };
        items.insert(name.into(), v);
    }
    for name in DMI {
        items.insert(format!("dmi.{name}"), read_dmi(dmi, name));
    }
    Snapshot { items }
}

/// Changes from `old` to `new`, in key order. A key on only one side counts
/// as `absent` on the other.
pub fn diff(old: &Snapshot, new: &Snapshot) -> Vec<Change> {
    let mut keys: Vec<&String> = old.items.keys().chain(new.items.keys()).collect();
    keys.sort();
    keys.dedup();
    let mut out = Vec::new();
    for k in keys {
        let a = old.items.get(k).map(String::as_str).unwrap_or("absent");
        let b = new.items.get(k).map(String::as_str).unwrap_or("absent");
        if a == b {
            continue;
        }
        let kind = if a == "unreadable" || b == "unreadable" { Kind::Inconclusive } else { Kind::Changed };
        out.push(Change { key: k.clone(), old: a.into(), new: b.into(), kind });
    }
    out
}

/// Debug/policy toggle verdict over one snapshot.
pub fn toggles(s: &Snapshot) -> Toggles {
    let mut t = Toggles::default();
    for name in TOGGLES {
        let v = s.items.get(name).map(String::as_str).unwrap_or("absent");
        match (name, v) {
            (_, "unreadable") => t.unreadable.push(name.into()),
            ("SHIM_VERBOSE" | "SHIM_DEBUG", v) if v.starts_with("present data=") => {
                let data = &v["present data=".len()..];
                // first byte = first two hex chars
                if data.len() >= 2 && &data[..2] != "00" {
                    t.warnings.push(format!(
                        "{name} is set ({v}): shim debug output is on; on some firmware this \
                         hangs the boot; clear it with `sudo mokutil --set-verbosity false`"
                    ));
                }
            }
            ("SbatPolicy" | "MokSBState" | "MokDBState", v) if v.starts_with("present") => {
                t.notes.push(format!("{name} present ({v})"));
            }
            _ => {}
        }
    }
    t
}

/// Items we could not read, for the "could not judge" verdict.
pub fn unreadable_keys(s: &Snapshot) -> Vec<&str> {
    s.items.iter().filter(|(_, v)| *v == "unreadable").map(|(k, _)| k.as_str()).collect()
}

pub fn serialize(s: &Snapshot) -> String {
    s.items.iter().map(|(k, v)| format!("{k}\t{v}\n")).collect()
}

pub fn parse(text: &str) -> Result<Snapshot, String> {
    let mut items = BTreeMap::new();
    for (i, line) in text.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let (k, v) = line.split_once('\t').ok_or_else(|| format!("line {}: no tab", i + 1))?;
        items.insert(k.to_string(), v.to_string());
    }
    if items.is_empty() {
        return Err("empty baseline".into());
    }
    Ok(Snapshot { items })
}

/// Atomic write (temp + rename); creates the parent dir.
pub fn record(s: &Snapshot, path: &Path) -> std::io::Result<()> {
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, serialize(s))?;
    std::fs::rename(&tmp, path)
}

/// `Ok(None)` = no baseline; `Err` = exists but unreadable/garbled.
pub fn load(path: &Path) -> Result<Option<Snapshot>, String> {
    match std::fs::read_to_string(path) {
        Ok(t) => parse(&t).map(Some),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn put(dir: &Path, name: &str, guid: &str, data: &[u8]) {
        let mut b = vec![7, 0, 0, 0];
        b.extend_from_slice(data);
        fs::write(dir.join(format!("{name}-{guid}")), b).unwrap();
    }
    fn snap(d: &Path) -> Snapshot {
        snapshot(d, &d.join("nodmi"))
    }

    #[test]
    fn strips_attribute_prefix() {
        let d = tempfile::tempdir().unwrap();
        put(d.path(), "SecureBoot", GLOBAL_GUID, &[1]);
        put(d.path(), "db", DB_GUID, b"abc");
        put(d.path(), "SbatLevelRT", SHIM_GUID, b"sbat,1,2022052400\n");
        let s = snap(d.path());
        assert_eq!(s.items["SecureBoot"], "byte=01");
        assert!(s.items["db"].contains("size=3"), "{}", s.items["db"]);
        assert!(s.items["db"].contains(&hex(&Sha256::digest(b"abc"))));
        assert!(s.items["SbatLevelRT"].contains("text=sbat,1,2022052400\\n"));
        assert_eq!(s.items["PK"], "absent");
    }

    #[test]
    fn verbose_toggle_verdicts() {
        for (data, warn) in [(Some(1u8), true), (Some(0), false), (None, false)] {
            let d = tempfile::tempdir().unwrap();
            if let Some(b) = data {
                put(d.path(), "SHIM_VERBOSE", SHIM_GUID, &[b]);
            }
            let t = toggles(&snap(d.path()));
            assert_eq!(!t.warnings.is_empty(), warn, "{data:?}");
            if warn {
                assert!(t.warnings[0].contains("mokutil --set-verbosity false"));
            }
        }
    }

    #[test]
    fn notable_toggles_are_notes_not_warnings() {
        let d = tempfile::tempdir().unwrap();
        put(d.path(), "MokSBState", SHIM_GUID, &[1]);
        let t = toggles(&snap(d.path()));
        assert!(t.warnings.is_empty());
        assert_eq!(t.notes.len(), 1);
    }

    #[test]
    fn unreadable_is_not_absent() {
        let d = tempfile::tempdir().unwrap();
        // directory in place of the file -> read fails with non-NotFound
        fs::create_dir(d.path().join(format!("SHIM_VERBOSE-{SHIM_GUID}"))).unwrap();
        // chmod 000 file
        put(d.path(), "PK", GLOBAL_GUID, b"k");
        let p = d.path().join(format!("PK-{GLOBAL_GUID}"));
        fs::set_permissions(&p, fs::Permissions::from_mode(0)).unwrap();
        let s = snap(d.path());
        assert_eq!(s.items["SHIM_VERBOSE"], "unreadable");
        assert_eq!(s.items["KEK"], "absent");
        let t = toggles(&s);
        assert_eq!(t.unreadable, vec!["SHIM_VERBOSE"]);
        assert!(t.warnings.is_empty());
        // unreadable -> readable is inconclusive, absent -> present is changed
        let mut s2 = s.clone();
        s2.items.insert("SHIM_VERBOSE".into(), "absent".into());
        s2.items.insert("KEK".into(), "sha256=x size=1".into());
        let c = diff(&s, &s2);
        let kind = |k: &str| c.iter().find(|c| c.key == k).unwrap().kind.clone();
        assert_eq!(kind("SHIM_VERBOSE"), Kind::Inconclusive);
        assert_eq!(kind("KEK"), Kind::Changed);
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn diff_detects_db_and_bios_change_and_identity_is_clean() {
        let d = tempfile::tempdir().unwrap();
        let dmi = d.path().join("dmi");
        fs::create_dir(&dmi).unwrap();
        fs::write(dmi.join("bios_version"), "1.2.3\n").unwrap();
        put(d.path(), "db", DB_GUID, b"one");
        let a = snapshot(d.path(), &dmi);
        assert_eq!(a.items["dmi.bios_version"], "1.2.3");
        assert!(diff(&a, &snapshot(d.path(), &dmi)).is_empty());
        put(d.path(), "db", DB_GUID, b"two");
        fs::write(dmi.join("bios_version"), "1.2.4\n").unwrap();
        let keys: Vec<_> = diff(&a, &snapshot(d.path(), &dmi)).into_iter().map(|c| c.key).collect();
        assert_eq!(keys, vec!["db", "dmi.bios_version"]);
    }

    #[test]
    fn record_and_compare_round_trip() {
        let d = tempfile::tempdir().unwrap();
        put(d.path(), "SbatLevelRT", SHIM_GUID, b"a\tb\\c\n");
        let s = snap(d.path());
        let base = d.path().join("sub/dir/baseline.json");
        assert_eq!(load(&base).unwrap(), None);
        record(&s, &base).unwrap();
        let back = load(&base).unwrap().unwrap();
        assert_eq!(back, s);
        assert!(diff(&back, &snap(d.path())).is_empty());
    }
}
