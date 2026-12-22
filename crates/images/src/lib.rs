//! rotten-apple image catalog.
//!
//! Step 1 of the "spawn fresh Linux instances quickly" pipeline: keep a
//! local catalog of upstream cloud images. This crate does three things:
//!
//!   1. defines the on-disk catalog (`/var/lib/rotten-apple/images/index.toml`)
//!      with `Catalog` + `ImageEntry` (TOML, serde-driven),
//!   2. ships a hard-coded registry of known sources (distro shorthand →
//!      URL + checksum list), keyed by names like "ubuntu:24.04",
//!   3. drives `pull(name)` — curl the file into the cache dir, verify
//!      it against the publisher's list, hand back an `ImageEntry` for the caller
//!      to register.
//!
//! No image creation here. That's `crates/instance` (separate agent).
//! No tokio, no reqwest — `curl` subprocess + std + sha2.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

/// Default catalog file. Operators can pass another path explicitly.
pub const DEFAULT_CATALOG_PATH: &str = "/var/lib/rotten-apple/images/index.toml";

/// One row in the catalog. Mirrors the [[image]] table-array in
/// index.toml. `pulled_at` is an RFC-3339 string; we don't pull in
/// chrono just to format a timestamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageEntry {
    pub name:       String,
    pub backing:    PathBuf,
    pub format:     String,
    pub distro:     String,
    pub version:    String,
    pub arch:       String,
    pub sha256:     String,
    pub source:     String,
    pub size_bytes: u64,
    pub pulled_at:  String,
}

/// The catalog file as a whole. `[[image]]` table-array under the key
/// `image`; serde renames the field so the TOML stays human-friendly.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Catalog {
    #[serde(default, rename = "image")]
    pub images: Vec<ImageEntry>,
}

impl Catalog {
    /// Load the catalog at `path`. Missing file or empty file → empty
    /// catalog (first-run friendly). Malformed file → empty catalog
    /// with a stderr warning; operators can recover by `image rm`-ing
    /// or hand-editing.
    pub fn load_or_empty(path: &Path) -> Self {
        let raw = match fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Catalog::default(),
            Err(e) => {
                eprintln!("catalog: read {}: {e} (treating as empty)", path.display());
                return Catalog::default();
            }
        };
        if raw.trim().is_empty() { return Catalog::default(); }
        match toml::from_str::<Catalog>(&raw) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("catalog: parse {}: {e} (treating as empty)", path.display());
                Catalog::default()
            }
        }
    }

    /// Serialise + atomic-ish write. Creates parent dirs as needed.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let body = toml::to_string_pretty(self)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        fs::write(path, body)
    }

    pub fn find(&self, name: &str) -> Option<&ImageEntry> {
        self.images.iter().find(|e| e.name == name)
    }

    /// Insert or replace by `name`. Newest wins.
    pub fn upsert(&mut self, entry: ImageEntry) {
        if let Some(slot) = self.images.iter_mut().find(|e| e.name == entry.name) {
            *slot = entry;
        } else {
            self.images.push(entry);
        }
    }

    /// Remove by name. Returns true if an entry was actually removed.
    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.images.len();
        self.images.retain(|e| e.name != name);
        self.images.len() != before
    }
}

/// Where a publisher lists the checksums of its images.
///
/// The image URLs are moving targets (rebuilt in place every few weeks), so
/// a hash compiled in here would go stale and break every pull. The list is
/// fetched next to the image instead and the image must match it.
#[derive(Debug, Clone, Copy)]
pub struct Sums {
    /// `sha256sum`/`sha512sum`-format list. The hash length picks the algorithm.
    pub url: &'static str,
    /// Detached signature over the list and the distro keyring that checks
    /// it. Mandatory when the keyring is installed; without it (a host of
    /// another distro) the list rests on HTTPS alone, and we say so.
    pub signature: Option<(&'static str, &'static str)>,
}

/// One supported upstream image. Compiled in, so `image list-known` works
/// offline.
#[derive(Debug, Clone, Copy)]
pub struct SourceSpec {
    pub name:    &'static str,
    pub distro:  &'static str,
    pub version: &'static str,
    pub arch:    &'static str,
    pub url:     &'static str,
    pub sums:    Sums,
    pub format:  &'static str,
}

const UBUNTU_KEYRING: &str = "/usr/share/keyrings/ubuntu-cloudimage-keyring.gpg";

const SOURCES: &[SourceSpec] = &[
    SourceSpec {
        name:    "ubuntu:24.04",
        distro:  "ubuntu",
        version: "24.04",
        arch:    "amd64",
        url:     "https://cloud-images.ubuntu.com/releases/24.04/release/ubuntu-24.04-server-cloudimg-amd64.img",
        sums:    Sums {
            url: "https://cloud-images.ubuntu.com/releases/24.04/release/SHA256SUMS",
            signature: Some((
                "https://cloud-images.ubuntu.com/releases/24.04/release/SHA256SUMS.gpg",
                UBUNTU_KEYRING)),
        },
        format:  "qcow2",
    },
    SourceSpec {
        name:    "ubuntu:22.04",
        distro:  "ubuntu",
        version: "22.04",
        arch:    "amd64",
        url:     "https://cloud-images.ubuntu.com/releases/22.04/release/ubuntu-22.04-server-cloudimg-amd64.img",
        sums:    Sums {
            url: "https://cloud-images.ubuntu.com/releases/22.04/release/SHA256SUMS",
            signature: Some((
                "https://cloud-images.ubuntu.com/releases/22.04/release/SHA256SUMS.gpg",
                UBUNTU_KEYRING)),
        },
        format:  "qcow2",
    },
    SourceSpec {
        name:    "debian:12",
        distro:  "debian",
        version: "12",
        arch:    "amd64",
        url:     "https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2",
        // Debian publishes no signature for this list.
        sums:    Sums {
            url: "https://cloud.debian.org/images/cloud/bookworm/latest/SHA512SUMS",
            signature: None,
        },
        format:  "qcow2",
    },
];

/// All supported shorthand → upstream specs.
pub fn known_sources() -> &'static [SourceSpec] { SOURCES }

/// Errors from `pull()`. Display impl is short and operator-friendly.
#[derive(Debug)]
pub enum PullError {
    UnknownSource(String),
    Mkdir(PathBuf, io::Error),
    CurlSpawn(io::Error),
    CurlExit(i32),
    Hash(io::Error),
    ChecksumMismatch { expected: String, actual: String },
    /// The publisher's list has no usable line for this file.
    NotListed(String),
    /// The list's signature does not verify.
    BadSignature(String),
    Stat(io::Error),
}

impl std::fmt::Display for PullError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PullError::UnknownSource(n) => write!(f, "unknown source: {n} (try `image list-known`)"),
            PullError::Mkdir(p, e)      => write!(f, "mkdir -p {}: {e}", p.display()),
            PullError::CurlSpawn(e)     => write!(f, "spawn curl: {e} (is curl installed?)"),
            PullError::CurlExit(c)      => write!(f, "curl exited {c}"),
            PullError::Hash(e)          => write!(f, "hash: {e}"),
            PullError::ChecksumMismatch { expected, actual } =>
                write!(f, "checksum mismatch: expected {expected}, got {actual}; \
                           the download was discarded (try again: the publisher may \
                           have replaced the image meanwhile)"),
            PullError::NotListed(n) =>
                write!(f, "the publisher's checksum list has no entry for {n}; refusing it"),
            PullError::BadSignature(e) =>
                write!(f, "the checksum list's signature does not verify: {e}"),
            PullError::Stat(e)          => write!(f, "stat downloaded file: {e}"),
        }
    }
}

impl std::error::Error for PullError {}

/// Resolve `name` against `known_sources()`, download the image into
/// `dest_dir`, check it against the publisher's checksum list and produce an
/// `ImageEntry`. The caller owns the catalog. `dry_run` prints the curl
/// command and returns a synthetic entry so the caller can show what would land.
pub fn pull(name: &str, dest_dir: &Path, dry_run: bool) -> Result<ImageEntry, PullError> {
    let spec = known_sources().iter().find(|s| s.name == name)
        .ok_or_else(|| PullError::UnknownSource(name.to_string()))?;
    pull_spec(spec, dest_dir, dry_run)
}

fn pull_spec(spec: &SourceSpec, dest_dir: &Path, dry_run: bool) -> Result<ImageEntry, PullError> {
    fs::create_dir_all(dest_dir)
        .map_err(|e| PullError::Mkdir(dest_dir.to_path_buf(), e))?;
    let filename = url_basename(spec.url);
    let dst = dest_dir.join(filename);
    if dry_run {
        println!("[dry-run] curl -fsSL --retry 3 -o {} {}", dst.display(), spec.url);
        println!("[dry-run] verify against {}", spec.sums.url);
        return Ok(synth_entry(spec, &dst, 0, String::new()));
    }

    // Everything lands under temporary names; only a verified image gets
    // the real one, so a failed pull never replaces a good image.
    let part = Scratch(dest_dir.join(format!("{filename}.part")));
    let sums = Scratch(dest_dir.join(format!("{filename}.sums")));
    let sig = Scratch(dest_dir.join(format!("{filename}.sums.gpg")));

    // The list first: a bad one should not cost a gigabyte.
    curl(spec.sums.url, &sums.0)?;
    if let Some((sig_url, keyring)) = spec.sums.signature {
        if Path::new(keyring).exists() {
            curl(sig_url, &sig.0)?;
            verify_signature(keyring, &sig.0, &sums.0)?;
        } else {
            eprintln!("warning: {keyring} is not installed; trusting {} on HTTPS alone",
                spec.sums.url);
        }
    }
    let list = fs::read_to_string(&sums.0).map_err(PullError::Hash)?;
    let expected = listed_hash(&list, filename)
        .ok_or_else(|| PullError::NotListed(filename.to_string()))?;

    curl(spec.url, &part.0)?;
    let (sha256, sha512) = hash_file(&part.0).map_err(PullError::Hash)?;
    let actual = if expected.len() == 64 { &sha256 } else { &sha512 };
    if *actual != expected {
        return Err(PullError::ChecksumMismatch { expected, actual: actual.clone() });
    }
    let size_bytes = fs::metadata(&part.0).map_err(PullError::Stat)?.len();
    fs::rename(&part.0, &dst).map_err(PullError::Stat)?;
    Ok(synth_entry(spec, &dst, size_bytes, sha256))
}

/// A temporary download, removed on every way out.
struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) { let _ = fs::remove_file(&self.0); }
}

fn curl(url: &str, dst: &Path) -> Result<(), PullError> {
    let status = Command::new("curl")
        .args(["-fsSL", "--retry", "3", "-o"]).arg(dst).arg(url)
        .status().map_err(PullError::CurlSpawn)?;
    if status.success() { Ok(()) } else { Err(PullError::CurlExit(status.code().unwrap_or(-1))) }
}

fn verify_signature(keyring: &str, sig: &Path, data: &Path) -> Result<(), PullError> {
    let out = Command::new("gpgv").args(["--keyring", keyring]).arg(sig).arg(data)
        .output().map_err(|e| PullError::BadSignature(format!("gpgv: {e}")))?;
    if out.status.success() { return Ok(()); }
    let err = String::from_utf8_lossy(&out.stderr);
    Err(PullError::BadSignature(err.lines().last().unwrap_or("gpgv failed").to_string()))
}

/// The SHA-256 or SHA-512 a `sha*sum` list gives for exactly `filename`
/// (`<hex>  name`, or `<hex> *name` for binary mode), lowercase.
fn listed_hash(list: &str, filename: &str) -> Option<String> {
    list.lines().find_map(|l| {
        let (hash, name) = l.split_once(char::is_whitespace)?;
        let name = name.trim_start();
        let ok = name.strip_prefix('*').unwrap_or(name) == filename
            && matches!(hash.len(), 64 | 128)
            && hash.bytes().all(|b| b.is_ascii_hexdigit());
        ok.then(|| hash.to_ascii_lowercase())
    })
}

fn synth_entry(spec: &SourceSpec, dst: &Path, size_bytes: u64, sha256: String) -> ImageEntry {
    ImageEntry {
        name:       spec.name.to_string(),
        backing:    dst.to_path_buf(),
        format:     spec.format.to_string(),
        distro:     spec.distro.to_string(),
        version:    spec.version.to_string(),
        arch:       spec.arch.to_string(),
        sha256,
        source:     spec.url.to_string(),
        size_bytes,
        pulled_at:  now_rfc3339(),
    }
}

/// Last path component of a URL, sans query string. We don't want a
/// real URL parser for one job; cloud-image URLs don't have queries.
fn url_basename(url: &str) -> &str {
    let no_query = url.split('?').next().unwrap_or(url);
    no_query.rsplit('/').next().filter(|s| !s.is_empty()).unwrap_or("image.bin")
}

/// SHA-256 and SHA-512 of a file in one pass, lowercase hex. Streamed: a
/// 1 GiB qcow2 in RAM is rude.
fn hash_file(path: &Path) -> io::Result<(String, String)> {
    use io::Read as _;
    let mut f = fs::File::open(path)?;
    let (mut a, mut b) = (Sha256::new(), Sha512::new());
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 { break; }
        a.update(&buf[..n]);
        b.update(&buf[..n]);
    }
    let hex = |d: &[u8]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
    Ok((hex(&a.finalize()), hex(&b.finalize())))
}

/// Best-effort RFC-3339 UTC timestamp without pulling chrono. Uses
/// libc's `time` + `gmtime_r`. If the syscall fails we return "unknown"
/// — the catalog still parses, the operator just loses the audit trail
/// for that one row.
fn now_rfc3339() -> String {
    // SAFETY: time(NULL) and gmtime_r are signal-safe, thread-safe wrt
    // the buffer the caller owns; we pass a stack tm.
    unsafe {
        let t = libc_time();
        if t < 0 { return "unknown".into(); }
        let mut tm: TmShim = std::mem::zeroed();
        if gmtime_r_shim(&t, &mut tm).is_null() { return "unknown".into(); }
        format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
            tm.tm_hour, tm.tm_min, tm.tm_sec)
    }
}

// Minimal libc shims, kept private so we don't add a `libc` dep just
// for a timestamp. This crate's Cargo.toml deliberately avoids libc.
#[repr(C)]
struct TmShim {
    tm_sec:   i32, tm_min:  i32, tm_hour: i32,
    tm_mday:  i32, tm_mon:  i32, tm_year: i32,
    tm_wday:  i32, tm_yday: i32, tm_isdst: i32,
    tm_gmtoff: i64, tm_zone: *const i8,
}

unsafe extern "C" {
    #[link_name = "time"]
    fn libc_time_inner(tloc: *mut i64) -> i64;
    #[link_name = "gmtime_r"]
    fn gmtime_r_inner(timep: *const i64, result: *mut TmShim) -> *mut TmShim;
}

unsafe fn libc_time() -> i64 { unsafe { libc_time_inner(std::ptr::null_mut()) } }
unsafe fn gmtime_r_shim(t: *const i64, tm: *mut TmShim) -> *mut TmShim {
    unsafe { gmtime_r_inner(t, tm) }
}

// ---------------------------------------------------------------------
// tests

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entry(name: &str) -> ImageEntry {
        ImageEntry {
            name:       name.into(),
            backing:    PathBuf::from(format!("/var/lib/rotten-apple/images/{name}.qcow2")),
            format:     "qcow2".into(),
            distro:     "ubuntu".into(),
            version:    "24.04".into(),
            arch:       "amd64".into(),
            sha256:     "abc123".into(),
            source:     "https://example.com/img".into(),
            size_bytes: 614_400_000,
            pulled_at:  "2026-05-05T16:00:00Z".into(),
        }
    }

    #[test]
    fn catalog_round_trips_through_toml() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.toml");
        let mut c = Catalog::default();
        c.upsert(sample_entry("ubuntu-24.04"));
        c.save(&path).unwrap();

        let loaded = Catalog::load_or_empty(&path);
        assert_eq!(loaded.images.len(), 1);
        assert_eq!(loaded.images[0], c.images[0]);
    }

    #[test]
    fn catalog_load_or_empty_handles_missing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("does-not-exist.toml");
        let c = Catalog::load_or_empty(&path);
        assert!(c.images.is_empty());
    }

    #[test]
    fn catalog_upsert_replaces_existing() {
        let mut c = Catalog::default();
        c.upsert(sample_entry("ubuntu-24.04"));
        let mut second = sample_entry("ubuntu-24.04");
        second.size_bytes = 999;
        c.upsert(second);
        assert_eq!(c.images.len(), 1);
        assert_eq!(c.images[0].size_bytes, 999);
    }

    #[test]
    fn catalog_find_returns_entry() {
        let mut c = Catalog::default();
        c.upsert(sample_entry("ubuntu-24.04"));
        assert!(c.find("ubuntu-24.04").is_some());
        assert!(c.find("nope").is_none());
    }

    #[test]
    fn catalog_remove_returns_true_when_present() {
        let mut c = Catalog::default();
        c.upsert(sample_entry("ubuntu-24.04"));
        assert!(c.remove("ubuntu-24.04"));
        assert!(!c.remove("ubuntu-24.04"));
        assert!(c.images.is_empty());
    }

    #[test]
    fn known_sources_includes_ubuntu_24_04() {
        let names: Vec<&str> = known_sources().iter().map(|s| s.name).collect();
        assert!(names.contains(&"ubuntu:24.04"),
            "expected ubuntu:24.04 in known_sources, got {names:?}");
    }

    #[test]
    fn url_basename_extracts_filename() {
        assert_eq!(url_basename("https://example.com/path/to/foo.qcow2"), "foo.qcow2");
        assert_eq!(url_basename("https://example.com/foo.img?x=1"), "foo.img");
        assert_eq!(url_basename("https://example.com/"), "image.bin");
    }

    /// A publisher in a directory: file:// URLs through the real curl.
    fn publisher(sums: &str, signature: Option<(&'static str, &'static str)>)
        -> (tempfile::TempDir, SourceSpec)
    {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("img.qcow2"), b"image bytes").unwrap();
        fs::write(d.path().join("SUMS"), sums).unwrap();
        let url = |f: &str| -> &'static str {
            Box::leak(format!("file://{}/{f}", d.path().display()).into_boxed_str())
        };
        let spec = SourceSpec {
            name: "t", distro: "t", version: "1", arch: "amd64", format: "qcow2",
            url: url("img.qcow2"), sums: Sums { url: url("SUMS"), signature },
        };
        (d, spec)
    }

    fn files(d: &Path) -> Vec<String> {
        fs::read_dir(d).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect()
    }

    #[test]
    fn pull_accepts_a_listed_image_by_either_algorithm() {
        let src = tempfile::NamedTempFile::new().unwrap();
        fs::write(src.path(), b"image bytes").unwrap();
        let (h256, h512) = hash_file(src.path()).unwrap();
        for sums in [format!("{h256} *img.qcow2\n"), format!("{}  img.qcow2\n", h512.to_uppercase())] {
            let (_d, spec) = publisher(&sums, None);
            let out = tempfile::tempdir().unwrap();
            let e = pull_spec(&spec, out.path(), false).unwrap();
            assert_eq!((e.sha256.as_str(), e.size_bytes), (h256.as_str(), 11));
            assert_eq!(files(out.path()), ["img.qcow2"], "no leftovers");
        }
    }

    #[test]
    fn a_bad_pull_keeps_the_image_that_was_there() {
        let wrong = format!("{}  img.qcow2\n", "0".repeat(64));
        for (sums, want) in [(wrong.as_str(), "mismatch"), ("junk\n", "no entry")] {
            let (_d, spec) = publisher(sums, None);
            let out = tempfile::tempdir().unwrap();
            fs::write(out.path().join("img.qcow2"), b"good old image").unwrap();
            let err = pull_spec(&spec, out.path(), false).unwrap_err().to_string();
            assert!(err.contains(want), "{err}");
            assert_eq!(files(out.path()), ["img.qcow2"]);
            assert_eq!(fs::read(out.path().join("img.qcow2")).unwrap(), b"good old image");
        }
    }

    #[test]
    fn an_unsigned_list_is_refused_where_the_keyring_exists() {
        // Any existing file serves as the keyring: nothing verifies under it.
        let (d, mut spec) = publisher("", None);
        fs::write(d.path().join("sig"), b"not a signature").unwrap();
        let sig = Box::leak(format!("file://{}/sig", d.path().display()).into_boxed_str());
        spec.sums.signature = Some((sig, "/etc/hostname"));
        let out = tempfile::tempdir().unwrap();
        assert!(matches!(pull_spec(&spec, out.path(), false), Err(PullError::BadSignature(_))));
        assert!(files(out.path()).is_empty());
    }

    #[test]
    fn only_the_exact_file_name_matches() {
        let h = "a".repeat(64);
        assert_eq!(listed_hash(&format!("{h}  other-img.qcow2\n{h}  img.qcow2.bak"), "img.qcow2"), None);
        assert_eq!(listed_hash("abc  img.qcow2", "img.qcow2"), None, "not a sha2 hash");
    }
}
