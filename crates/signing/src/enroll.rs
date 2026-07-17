//! Enrollment logic (#22): the pure, testable half of `rotten-apple enroll`.
//!
//! Key-file discovery and the allowed_signers REBUILD. Rebuilding from ALL
//! on-disk `.pub` files — never appending per-key — is the load-bearing
//! lesson from the operator's first ceremony (2026-07-16): three of four
//! keys went unpinned because pinning ran per-key while key generation ran
//! ahead of it. The `.pub` files are the source of truth; the trust root is
//! DERIVED state, regenerated whole every time.
//!
//! KEY-HOME DOCTRINE (operator ruling, 2026-07-17): the master identity —
//! handles AND `.pub` files — lives in ONE canonical place OUTSIDE every
//! repo: `~/.ssh/asuramaya-master/`. A repo carries only its own derived
//! `allowed_signers` (each pin line embeds the full public key, so repos
//! need no `.pub` copies). Handles inside a working tree are exposed to
//! `git clean -fdx` and to gitignore drift; and since the credentials are
//! RESIDENT, handles are regenerable from any enrolled hardware key via
//! `ssh-keygen -K` — the keys themselves are the backup.
//!
//! The interactive wizard (prompts, running ssh-keygen, the sign/verify
//! round-trip) lives in the CLI; everything here is deterministic.

use std::path::{Path, PathBuf};

use crate::{IDENTITY, NS_ENROLL, NS_RELEASE, NS_STAGE};

/// Stem of every enrolled key handle: `id_asuramaya_master_<n>` / `.pub`.
/// Fleet-neutral (matches the `ssh:asuramaya-master-<n>` RP IDs) — the same
/// identity signs for every project; namespaces do role separation.
pub const KEY_STEM: &str = "id_asuramaya_master";
/// Header/enrolled-keys boundary in allowed_signers. Matched by prefix so
/// the historical "(none yet)" suffix keeps working.
const MARKER_PREFIX: &str = "# --- enrolled keys below this line";
/// The trust-root filename.
pub const SIGNERS_FILE: &str = "allowed_signers";

/// The canonical fleet key home: `~/.ssh/asuramaya-master`. Outside every
/// repo by design. Falls back to a relative path only if `$HOME` is unset.
pub fn default_key_home() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default()
        .join(".ssh/asuramaya-master")
}

/// Path of key handle `n` in the key home.
pub fn key_path(dir: &Path, n: u32) -> PathBuf {
    dir.join(format!("{KEY_STEM}_{n}"))
}

/// Numbers of every enrolled key present in `dir` (by `.pub` file), sorted.
pub fn enrolled_numbers(dir: &Path) -> Vec<u32> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for ent in rd.flatten() {
            if let Some(name) = ent.file_name().to_str()
                && let Some(mid) = name.strip_prefix(KEY_STEM)
                && let Some(numstr) = mid.strip_prefix('_')
                && let Some(numstr) = numstr.strip_suffix(".pub")
                && let Ok(n) = numstr.parse::<u32>()
            {
                out.push(n);
            }
        }
    }
    out.sort_unstable();
    out
}

/// The next identity number to enroll: max+1, never gap-fill — a gap is a
/// revoked or lost key's number, and numbers are identity history.
pub fn next_free_number(dir: &Path) -> u32 {
    enrolled_numbers(dir).last().map_or(1, |n| n + 1)
}

/// Render one allowed_signers line for a `.pub` line: the rotten-apple
/// principal, all three namespaces, the key as-is (type + base64 + comment).
pub fn signer_line(publine: &str) -> String {
    format!(
        "{IDENTITY} namespaces=\"{NS_RELEASE},{NS_STAGE},{NS_ENROLL}\" {}",
        publine.trim()
    )
}

/// Rebuild the allowed_signers CONTENT from every `id_asuramaya_master_<n>.pub`
/// in the key home `key_dir`, preserving the existing header (everything
/// through the marker line) of the trust root at `signers_path`; a missing
/// file or marker gets the default header. Errors on an empty key home or a
/// malformed `.pub` — an enrollment tool must never write a trust root it
/// isn't sure of.
pub fn rebuild_allowed_signers(key_dir: &Path, signers_path: &Path) -> Result<String, String> {
    let existing = std::fs::read_to_string(signers_path).unwrap_or_default();
    let mut out = String::new();
    let mut kept_header = false;
    for line in existing.lines() {
        out.push_str(line);
        out.push('\n');
        if line.starts_with(MARKER_PREFIX) {
            kept_header = true;
            break;
        }
    }
    if !kept_header {
        out = default_header();
    }

    let nums = enrolled_numbers(key_dir);
    if nums.is_empty() {
        return Err(format!(
            "no {KEY_STEM}_<n>.pub files in {} — generate a key first",
            key_dir.display()
        ));
    }
    for n in &nums {
        let pub_path = key_dir.join(format!("{KEY_STEM}_{n}.pub"));
        let publine = std::fs::read_to_string(&pub_path)
            .map_err(|e| format!("read {}: {e}", pub_path.display()))?;
        let t = publine.trim();
        // A .pub line is at least "<keytype> <base64>".
        if t.split_whitespace().count() < 2 || t.contains('\n') {
            return Err(format!("malformed public key file: {}", pub_path.display()));
        }
        // Hardware-mandatory (operator ruling, 2026-07-17): the trust root
        // pins only sk (FIDO2 hardware-backed) keys. Refuse loudly here —
        // the verifier would silently drop the line anyway, and a pin that
        // can never verify is a trap.
        if !t.starts_with("sk-ssh-ed25519@openssh.com ") {
            return Err(format!(
                "{} is not a hardware-backed (sk-ssh-ed25519) key — the trust \
                 root is hardware-mandatory",
                pub_path.display()
            ));
        }
        out.push_str(&signer_line(t));
        out.push('\n');
    }
    Ok(out)
}

fn default_header() -> String {
    "\
# rotten-apple release/stage signing — pinned public keys (the trust root).
#
# REGENERATED by `rotten-apple enroll` from the id_asuramaya_master_<n>.pub
# files in the fleet key home (~/.ssh/asuramaya-master — OUTSIDE every repo;
# the .pub files there are the source of truth, this file is derived).
# Committed to the repo, baked into dom0's cpio at lift time, shipped in
# the installer. Private keys live on the operator's hardware keys and
# NEVER here — each pin line already embeds the full public key, so this
# file is the only signing artifact a repo carries.
#
# EMPTY = signing is inert: verifiers degrade to SHA256-only with a warning.
# The moment a real line lands, verification becomes MANDATORY, fail-closed.
# See docs/RELEASE-SIGNING.md and docs/TRUST.md.
#
# --- enrolled keys below this line ---
"
    .to_string()
}

/// Content for a signing dir's `.gitignore` — the never-commit-key-material
/// rule, institutionalized. Defensive only: the key home lives outside git,
/// but if anyone ever points the wizard at an in-repo dir, no handle of any
/// stem generation may be committable.
pub fn gitignore_content() -> &'static str {
    "# No key material of any kind may live in a repo. The master identity\n\
     # (handles + .pub) lives in the fleet key home, ~/.ssh/asuramaya-master.\n\
     # A repo tracks only allowed_signers (public pins). Defensive catch-all:\n\
     id_*\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUB_SK: &str = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAvqlv848gk9uzM40ZsFZTQeXsQKpxYaK4Fi8ubNl1H7AAAAFnNzaDphc3VyYW1heWEtbWFzdGVyLTE= ra-master-1";
    const PUB_SK2: &str = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIFJBKAsk6b4YR2UH/UZ1Rk24PxepTYNkF7zflo01AmlZAAAAFnNzaDphc3VyYW1heWEtbWFzdGVyLTI= ra-master-2";
    const PUB_SW: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIP15ZeSJYWryHN2WEHDlJbWk/vA+j5JFgb9RSzT1SHve software-key";

    fn seed(dir: &Path, n: u32, publine: &str) {
        std::fs::write(dir.join(format!("{KEY_STEM}_{n}.pub")), format!("{publine}\n")).unwrap();
        // The private handle beside it must NOT confuse discovery.
        std::fs::write(dir.join(format!("{KEY_STEM}_{n}")), "handle").unwrap();
    }

    #[test]
    fn numbering_is_max_plus_one_never_gap_fill() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(next_free_number(tmp.path()), 1);
        seed(tmp.path(), 1, PUB_SK);
        seed(tmp.path(), 4, PUB_SK2); // 2 and 3 revoked/lost — never reused
        assert_eq!(enrolled_numbers(tmp.path()), vec![1, 4]);
        assert_eq!(next_free_number(tmp.path()), 5);
    }

    #[test]
    fn rebuild_refuses_software_keys() {
        // Hardware-mandatory: a plain ssh-ed25519 .pub must fail the rebuild
        // loudly — a pin the verifier would never honor is a trap.
        let tmp = tempfile::tempdir().unwrap();
        seed(tmp.path(), 1, PUB_SW);
        let r = rebuild_allowed_signers(tmp.path(), &tmp.path().join(SIGNERS_FILE));
        assert!(r.is_err(), "software key must be refused");
        assert!(r.unwrap_err().contains("hardware-mandatory"));
    }

    #[test]
    fn rebuild_pins_every_pub_sorted_and_parses() {
        let tmp = tempfile::tempdir().unwrap();
        seed(tmp.path(), 2, PUB_SK2);
        seed(tmp.path(), 1, PUB_SK);
        // Noise that must be ignored by discovery.
        std::fs::write(tmp.path().join("random.pub"), "junk junk\n").unwrap();

        let signers = tmp.path().join(SIGNERS_FILE);
        let content = rebuild_allowed_signers(tmp.path(), &signers).unwrap();
        let enrolled: Vec<&str> = content.lines().filter(|l| l.starts_with(IDENTITY)).collect();
        assert_eq!(enrolled.len(), 2);
        assert!(enrolled[0].ends_with("ra-master-1"), "sorted by number: {enrolled:?}");
        assert!(enrolled[1].ends_with("ra-master-2"));
        for l in &enrolled {
            assert!(l.contains(&format!(
                "namespaces=\"{NS_RELEASE},{NS_STAGE},{NS_ENROLL}\""
            )));
        }
        // The verifier itself must accept every line we write: write the
        // content out and check it registers as a pinned trust root.
        std::fs::write(&signers, &content).unwrap();
        assert!(crate::signers_present(&signers));
        // And the pure verifier's parser keeps both entries (via its
        // fail-closed line-dropping rules — nothing we write may be dropped).
        assert_eq!(crate::sshsig::parse_signers_for_test(&content), 2);
    }

    #[test]
    fn rebuild_preserves_existing_header_and_replaces_stale_pins() {
        let tmp = tempfile::tempdir().unwrap();
        let signers = tmp.path().join(SIGNERS_FILE);
        std::fs::write(
            &signers,
            "# custom header kept intact\n\
             # --- enrolled keys below this line (none yet) ---\n\
             rotten-apple namespaces=\"x\" ssh-ed25519 STALEKEY old-line\n",
        )
        .unwrap();
        seed(tmp.path(), 1, PUB_SK);
        let content = rebuild_allowed_signers(tmp.path(), &signers).unwrap();
        assert!(content.starts_with("# custom header kept intact\n"));
        assert!(content.contains("(none yet)"), "marker line kept verbatim");
        assert!(!content.contains("STALEKEY"), "stale pins are dropped, not kept");
        assert_eq!(content.lines().filter(|l| l.starts_with(IDENTITY)).count(), 1);
    }

    #[test]
    fn rebuild_reads_header_from_signers_path_not_key_home() {
        // The key-home split (2026-07-17): keys in one dir, trust root in
        // another. The header must come from the SIGNERS file's location.
        let keys = tempfile::tempdir().unwrap();
        let repo = tempfile::tempdir().unwrap();
        seed(keys.path(), 1, PUB_SK);
        let signers = repo.path().join(SIGNERS_FILE);
        std::fs::write(&signers, "# repo header\n# --- enrolled keys below this line ---\n")
            .unwrap();
        let content = rebuild_allowed_signers(keys.path(), &signers).unwrap();
        assert!(content.starts_with("# repo header\n"));
        assert_eq!(content.lines().filter(|l| l.starts_with(IDENTITY)).count(), 1);
    }

    #[test]
    fn rebuild_refuses_empty_dir_and_malformed_pub() {
        let tmp = tempfile::tempdir().unwrap();
        let signers = tmp.path().join(SIGNERS_FILE);
        assert!(rebuild_allowed_signers(tmp.path(), &signers).is_err());
        std::fs::write(tmp.path().join(format!("{KEY_STEM}_1.pub")), "onlyonetoken\n").unwrap();
        assert!(rebuild_allowed_signers(tmp.path(), &signers).is_err());
    }

    #[test]
    fn fixture_pubs_reproduce_live_trust_root() {
        // Rebuilding from the committed .pub fixtures (copies of the fleet
        // key home's public halves) against the repo's LIVE allowed_signers
        // must reproduce exactly the four pinned keys (same count, same key
        // material) — proof the wizard would not perturb the operator's real
        // trust root, kept hermetic now that the key home lives outside the
        // repo (~/.ssh/asuramaya-master).
        let keys =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/master-pubs");
        let signers = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../release-signing/allowed_signers");
        assert_eq!(enrolled_numbers(&keys), vec![1, 2, 3, 4]);
        let rebuilt = rebuild_allowed_signers(&keys, &signers).unwrap();
        let live = std::fs::read_to_string(&signers).unwrap();
        let key_of = |l: &str| l.split_whitespace().nth(3).map(str::to_string);
        let rebuilt_keys: Vec<_> =
            rebuilt.lines().filter(|l| l.starts_with(IDENTITY)).filter_map(key_of).collect();
        let live_keys: Vec<_> =
            live.lines().filter(|l| l.starts_with(IDENTITY)).filter_map(key_of).collect();
        assert_eq!(rebuilt_keys, live_keys, "rebuild must preserve the live pins");
    }
}
