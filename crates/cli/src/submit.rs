//! `rotten-apple submit` — the guest side of build-from-inside (#20).
//!
//! Runs INSIDE the user-desktop guest. Packages a set of boot assets into
//! the outbox vdisk with the exact protocol dom0's scan expects — assets +
//! `SHA256SUMS` + `KIND`, everything fsynced, `COMMIT` written LAST — so a
//! torn submission is structurally impossible to ingest. dom0's cockpit
//! then scans ([S]), the operator reviews and authorizes with a signature,
//! and the candidate promotes to the live ESP. The guest never touches the
//! live path, never signs, and cleans up its own outbox.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use rotten_apple_staging::{candidate_id, write_sums, COMMIT, KIND, OUTBOX_CANDIDATES, SIG, SUMS};

/// Where the guest's udev names the outbox filesystem (mkfs.ext4 -L).
const OUTBOX_BY_LABEL: &str = "/dev/disk/by-label/ra-outbox";
const OUTBOX_MARKER: &str = ".rotten-apple-outbox";
const MNT: &str = "/run/rotten-apple/outbox";

pub fn cmd_submit(
    assets: Vec<PathBuf>,
    kind: String,
    label: Option<String>,
    device: Option<PathBuf>,
    sig: Option<PathBuf>,
    clean: bool,
) -> ExitCode {
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("submit: mounting the outbox needs root — run with sudo.");
        return ExitCode::from(2);
    }
    if assets.is_empty() && !clean {
        eprintln!("submit: nothing to do — pass asset files, or --clean.");
        return ExitCode::from(2);
    }
    // Validate names before touching the outbox: flat basenames, no
    // bookkeeping collisions (mirrors dom0's ingest rules — better to be
    // refused here than staged-and-rejected there).
    let mut names: Vec<String> = Vec::new();
    for a in &assets {
        if !a.is_file() {
            eprintln!("submit: not a file: {}", a.display());
            return ExitCode::from(2);
        }
        let name = match a.file_name().and_then(|n| n.to_str()) {
            Some(n) => n.to_string(),
            None => {
                eprintln!("submit: unusable file name: {}", a.display());
                return ExitCode::from(2);
            }
        };
        if name.starts_with('.') || [SUMS, SIG, KIND, COMMIT].contains(&name.as_str()) {
            eprintln!("submit: asset name not allowed: {name}");
            return ExitCode::from(2);
        }
        if let Err(e) = check_asset_name_for_kind(&kind, &name) {
            eprintln!("submit: {e}");
            return ExitCode::from(2);
        }
        if names.contains(&name) {
            eprintln!("submit: duplicate asset basename: {name}");
            return ExitCode::from(2);
        }
        names.push(name);
    }

    let device = device.unwrap_or_else(|| PathBuf::from(OUTBOX_BY_LABEL));
    if let Err(e) = mount_outbox_rw(&device) {
        eprintln!("submit: {e}");
        return ExitCode::from(2);
    }
    // From here on, always unmount on the way out.
    let code = submit_mounted(&assets, &names, &kind, label, sig, clean);
    umount_outbox();
    code
}

/// Mount the outbox device rw at [`MNT`]. The error text explains the
/// most common cause (not inside the guest / pre-#20 lift).
fn mount_outbox_rw(device: &Path) -> Result<(), String> {
    if !device.exists() {
        return Err(format!(
            "outbox device not found at {}.\n\
             Are you inside the rotten-apple guest, with the outbox disk\n\
             attached? (dom0 binds <esp>/rotten-apple/outbox.img and the\n\
             manifest hands it to this guest; a lift older than #20 has\n\
             no outbox — re-lift first.) Override with --device.",
            device.display()
        ));
    }
    std::fs::create_dir_all(MNT).map_err(|e| format!("mkdir {MNT}: {e}"))?;
    let mounted = Command::new("mount")
        .arg(device)
        .arg(MNT)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !mounted {
        return Err(format!("mount {} at {MNT} failed.", device.display()));
    }
    Ok(())
}

fn umount_outbox() {
    let _ = Command::new("umount").arg(MNT).output();
}

fn submit_mounted(
    assets: &[PathBuf],
    names: &[String],
    kind: &str,
    label: Option<String>,
    sig: Option<PathBuf>,
    clean: bool,
) -> ExitCode {
    let root = Path::new(MNT);
    if !root.join(OUTBOX_MARKER).is_file() {
        eprintln!("submit: mounted filesystem carries no outbox marker — refusing.");
        return ExitCode::from(2);
    }
    let candidates = root.join(OUTBOX_CANDIDATES);

    if clean {
        if let Ok(rd) = std::fs::read_dir(&candidates) {
            for ent in rd.flatten() {
                if ent.path().is_dir() {
                    match std::fs::remove_dir_all(ent.path()) {
                        Ok(()) => println!("cleaned: {}", ent.file_name().to_string_lossy()),
                        Err(e) => eprintln!(
                            "submit: clean {}: {e}",
                            ent.file_name().to_string_lossy()
                        ),
                    }
                }
            }
        }
        if assets.is_empty() {
            return ExitCode::SUCCESS;
        }
    }

    let label = label.unwrap_or_else(|| kind.to_string());
    let dir = candidates.join(&label);
    // Same label resubmits: replace wholesale — never merge into a
    // half-old candidate.
    let _ = std::fs::remove_dir_all(&dir);
    if let Err(e) = std::fs::create_dir_all(&dir) {
        eprintln!("submit: mkdir {}: {e}", dir.display());
        return ExitCode::from(2);
    }

    for (a, name) in assets.iter().zip(names) {
        if let Err(e) = std::fs::copy(a, dir.join(name)) {
            eprintln!("submit: copy {}: {e}", a.display());
            return ExitCode::from(2);
        }
    }
    let sums = match write_sums(&dir) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("submit: hash assets: {e}");
            return ExitCode::from(2);
        }
    };
    if let Err(e) = std::fs::write(dir.join(KIND), kind) {
        eprintln!("submit: write KIND: {e}");
        return ExitCode::from(2);
    }
    if let Some(s) = &sig
        && let Err(e) = std::fs::copy(s, dir.join(SIG))
    {
        eprintln!("submit: copy signature {}: {e}", s.display());
        return ExitCode::from(2);
    }

    // The ordering that makes torn submissions unreadable: every byte on
    // disk BEFORE the COMMIT marker exists.
    if let Err(e) = sync_dir_tree(&dir) {
        eprintln!("submit: fsync candidate: {e}");
        return ExitCode::from(2);
    }
    if let Err(e) = std::fs::write(dir.join(COMMIT), b"") {
        eprintln!("submit: write COMMIT: {e}");
        return ExitCode::from(2);
    }
    if let Err(e) = sync_dir_tree(&dir) {
        eprintln!("submit: fsync COMMIT: {e}");
        return ExitCode::from(2);
    }

    let id = candidate_id(&sums);
    println!();
    println!("submitted: candidates/{label} ({kind}, {} asset(s))", names.len());
    println!("candidate id at the cockpit: {id}");
    print!("{sums}");
    if sig.is_some() {
        println!("signature: included (SHA256SUMS.sig rides with the candidate)");
        println!("dom0 verifies and promotes it on its next outbox scan.");
    } else {
        println!();
        println!("no signature yet. One rune finishes it:");
        println!("  sudo rotten-apple seal        # PIN + touch; signs in place");
        println!("dom0 then verifies and promotes on its next outbox scan.");
        println!("(Manual fallback: sign SHA256SUMS under rotten-apple-stage and");
        println!(" deliver it to /var/lib/rotten-apple/staging/pending/{id}/,");
        println!(" or at the cockpit press [S] then [a].)");
    }
    let _ = std::io::stdout().flush();
    ExitCode::SUCCESS
}

/// `rotten-apple seal` — the mudra-shaped signer for dev-from-inside.
///
/// Signs a candidate's SHA256SUMS with the master key under the
/// rotten-apple-stage namespace, producing SHA256SUMS.sig. Delegates the
/// crypto to the signing crate's seal (which shells to ssh-keygen -Y sign
/// against the FIDO2-resident key) — this function is only resolution,
/// the touch prompt, and next-step guidance.
///
/// TWO modes:
/// - **zero-arg** (the console flow, one rune): find the committed
///   candidate in the outbox, sign its SHA256SUMS IN PLACE, fsync. The
///   signature rides the candidate; dom0's next scan verifies and
///   promotes. Needs sudo for the mount — key discovery still resolves
///   the INVOKING user's home, not root's.
/// - **explicit path**: sign that file, then courier the .sig yourself
///   (the mudra-desk / bare-metal case).
pub fn cmd_seal(
    sums: Option<PathBuf>,
    namespace: String,
    key: Option<PathBuf>,
    key_number: Option<u32>,
    label: Option<String>,
) -> ExitCode {
    // Key handle: --key, else -n <number>, else MUDRA_SIGN_KEY (parity
    // with the mudra desk), else the canonical fleet home's first handle
    // — always resolved for the human who typed sudo, not for root.
    let key_handle = key
        .or_else(|| {
            key_number.map(|n| rotten_apple_signing::enroll::key_path(&invoker_key_home(), n))
        })
        .or_else(|| std::env::var_os("MUDRA_SIGN_KEY").map(PathBuf::from))
        .unwrap_or_else(|| {
            invoker_key_home().join(format!("{}_1", rotten_apple_signing::enroll::KEY_STEM))
        });
    if !key_handle.is_file() {
        eprintln!("seal: signing key not found at {}.", key_handle.display());
        eprintln!("This machine cannot reach the master key. Either:");
        eprintln!("  - run seal where the key lives (bare metal, or the guest");
        eprintln!("    once dom0 usbip-exports the YubiKey), or");
        eprintln!("  - pass -n <enrolled number> / --key <handle> / set MUDRA_SIGN_KEY.");
        return ExitCode::from(2);
    }

    match sums {
        Some(path) => {
            if !path.is_file() {
                eprintln!("seal: no such file: {}", path.display());
                eprintln!("Pass the SHA256SUMS a `submit` (or `build-dom0`) produced,");
                eprintln!("or pass nothing to seal the candidate waiting in the outbox.");
                return ExitCode::from(2);
            }
            match sign_one(&path, &namespace, &key_handle) {
                Ok(sig) => {
                    println!();
                    println!("sealed: {}", sig.display());
                    println!("Now ride it with the candidate:");
                    println!("  sudo rotten-apple submit <assets…> --sig {}", sig.display());
                    println!("(or drop the .sig at dom0's");
                    println!("/var/lib/rotten-apple/staging/pending/<id>/ over dropbear.)");
                    ExitCode::SUCCESS
                }
                Err(code) => code,
            }
        }
        None => seal_outbox_candidate(&namespace, &key_handle, label),
    }
}

/// The zero-arg flow: mount the outbox, find THE committed candidate,
/// sign its SHA256SUMS where it lies, fsync, unmount. One command, one
/// touch — everything else about the old flow (copying sums out,
/// resubmitting with --sig) existed only because seal couldn't reach the
/// outbox itself.
fn seal_outbox_candidate(
    namespace: &str,
    key_handle: &Path,
    label: Option<String>,
) -> ExitCode {
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("seal: reaching the outbox needs the mount — run: sudo rotten-apple seal");
        return ExitCode::from(2);
    }
    // The key first, the mount second: fail before touching the outbox
    // when there is nothing to sign WITH.
    if let Err(e) = ensure_key_attached() {
        eprintln!("seal: {e}");
        return ExitCode::from(2);
    }
    let device = PathBuf::from(OUTBOX_BY_LABEL);
    if let Err(e) = mount_outbox_rw(&device) {
        eprintln!("seal: {e}");
        return ExitCode::from(2);
    }
    let code = seal_mounted(namespace, key_handle, label);
    umount_outbox();
    code
}

/// dom0's usbipd, reachable on the guest bridge.
const DOM0_USBIP_HOST: &str = "10.42.0.1";

/// Make the master key reachable before signing. The guest sees no USB
/// except what dom0 lends it: if no Yubico device is visible, attach one
/// from dom0's usbip exports. dom0's usb-key-export watcher keeps any
/// plugged key exported WHEREVER it lands — busids are discovered fresh
/// on both sides, never remembered (the operator moving the key twice on
/// 2026-07-20 is why nothing here may hardcode a location).
fn ensure_key_attached() -> Result<(), String> {
    if guest_sees_yubico() {
        return Ok(());
    }
    let _ = Command::new("modprobe").arg("vhci-hcd").output();
    let list = Command::new("usbip")
        .args(["list", "-r", DOM0_USBIP_HOST])
        .output()
        .map_err(|e| format!("spawn usbip: {e} (is linux-tools installed?)"))?;
    let text = String::from_utf8_lossy(&list.stdout).into_owned();
    let busids = parse_exported_yubico_busids(&text);
    if busids.is_empty() {
        return Err(format!(
            "no YubiKey visible in the guest, and dom0 ({DOM0_USBIP_HOST}) \
             exports none.\nIs a key plugged in? A dom0 with the usb-key-export \
             watcher exports it\nautomatically wherever it lands; on an older \
             dom0, bind it by hand:\n  ssh root@{DOM0_USBIP_HOST} \
             \"usbip bind -b <busid of the 1050:* device>\""
        ));
    }
    for b in &busids {
        let _ = Command::new("usbip")
            .args(["attach", "-r", DOM0_USBIP_HOST, "-b", b])
            .output();
    }
    // Enumeration and the hidraw nodes take a beat.
    for _ in 0..10 {
        if guest_sees_yubico() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    if !guest_sees_yubico() {
        return Err("attached dom0's exported key but it never enumerated — \
                    check dmesg for vhci_hcd errors"
            .into());
    }
    grant_hidraw_to_invoker();
    println!("    (YubiKey attached from dom0: {})", busids.join(", "));
    Ok(())
}

fn guest_sees_yubico() -> bool {
    std::fs::read_dir("/sys/bus/usb/devices")
        .map(|rd| {
            rd.flatten().any(|e| {
                std::fs::read_to_string(e.path().join("idVendor"))
                    .is_ok_and(|v| v.trim() == "1050")
            })
        })
        .unwrap_or(false)
}

/// Busids of Yubico devices in `usbip list -r` output. The line shape:
/// `        1-3: Yubico.com : unknown product (1050:0402)`
fn parse_exported_yubico_busids(text: &str) -> Vec<String> {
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

/// FIDO access for the human: logind grants uaccess only to graphical
/// seats, and the operator's session may be a console — ACL the hidraw
/// nodes to the invoking user. (The durable fix is a udev rule; this
/// keeps one rune one rune.)
fn grant_hidraw_to_invoker() {
    let Some(user) = std::env::var_os("SUDO_USER") else {
        return;
    };
    let Ok(rd) = std::fs::read_dir("/dev") else {
        return;
    };
    for e in rd.flatten() {
        if e.file_name().to_string_lossy().starts_with("hidraw") {
            let _ = Command::new("setfacl")
                .arg("-m")
                .arg(format!("u:{}:rw", user.to_string_lossy()))
                .arg(e.path())
                .output();
        }
    }
}

fn seal_mounted(namespace: &str, key_handle: &Path, label: Option<String>) -> ExitCode {
    let root = Path::new(MNT);
    if !root.join(OUTBOX_MARKER).is_file() {
        eprintln!("seal: mounted filesystem carries no outbox marker — refusing.");
        return ExitCode::from(2);
    }
    let committed = find_committed_candidates(root);
    let dir = match (committed.len(), &label) {
        (0, _) => {
            eprintln!("seal: no committed candidate in the outbox.");
            eprintln!("Build and submit one first (build-dom0 prints the exact runes).");
            return ExitCode::from(2);
        }
        (_, Some(want)) => match committed.iter().find(|(l, _)| l == want) {
            Some((_, d)) => d.clone(),
            None => {
                eprintln!("seal: no committed candidate labelled {want:?}. Present:");
                for (l, _) in &committed {
                    eprintln!("  - {l}");
                }
                return ExitCode::from(2);
            }
        },
        (1, None) => committed[0].1.clone(),
        (n, None) => {
            eprintln!("seal: {n} candidates in the outbox — pick one with --label:");
            for (l, _) in &committed {
                eprintln!("  - {l}");
            }
            return ExitCode::from(2);
        }
    };

    let sums_path = dir.join(SUMS);
    let sums = match std::fs::read_to_string(&sums_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("seal: read {}: {e}", sums_path.display());
            return ExitCode::from(2);
        }
    };
    let id = candidate_id(&sums);
    println!("==> candidate {id}");
    print!("{sums}");

    match sign_one(&sums_path, namespace, key_handle) {
        Ok(_) => {}
        Err(code) => return code,
    }
    // The signature must be durable BEFORE we report success — the whole
    // point of signing in place is that there is no second delivery step
    // to retry if this one tears.
    if let Err(e) = sync_dir_tree(&dir) {
        eprintln!("seal: fsync signature: {e}");
        return ExitCode::from(2);
    }

    println!();
    println!("sealed + delivered: the signature rides candidate {id}.");
    println!("dom0 verifies and promotes it on its next outbox scan (~20s) —");
    println!("the cockpit's status band announces the promote; reboot when ready.");
    println!("(On a dom0 older than this feature: [S] rescan → [a] authorize.)");
    ExitCode::SUCCESS
}

/// Sign one file under `namespace`, with the touch prompt. Returns the
/// .sig path, or the exit code to bubble.
fn sign_one(path: &Path, namespace: &str, key_handle: &Path) -> Result<PathBuf, ExitCode> {
    use rotten_apple_signing::sign::{seal, SealRequest};
    let req = SealRequest {
        key_handle: key_handle.to_path_buf(),
        namespace: namespace.to_string(),
        message: path.to_path_buf(),
    };
    println!("==> sealing {} under {namespace}", path.display());
    println!("    key: {}", key_handle.display());
    let r = seal(&req, || {
        println!();
        println!("    👆 TOUCH YOUR KEY NOW");
        let _ = std::io::stdout().flush();
    });
    r.map_err(|e| {
        eprintln!();
        eprintln!("seal: {e}");
        // The wrong-physical-key signature: ssh-keygen surfaces the
        // authenticator's "no such credential" as "invalid format". Each
        // handle is bound to ONE physical key, so the fix is naming the
        // key that is actually plugged in — say so, in those words,
        // instead of leaving the operator to decode libfido2.
        if e.to_string().contains("invalid format") {
            let home = invoker_key_home();
            let nums = rotten_apple_signing::enroll::enrolled_numbers(&home)
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            eprintln!();
            eprintln!("This usually means the INSERTED YubiKey is not the one this");
            eprintln!("handle was enrolled from — each handle is bound to one");
            eprintln!("physical key. Enrolled handles here: {nums}.");
            eprintln!("Insert that key, or name the one you plugged in:");
            eprintln!("  sudo rotten-apple seal -n <number-of-the-inserted-key>");
        }
        ExitCode::from(3)
    })
}

/// Every committed candidate in a mounted outbox, as (label, dir).
/// Uncommitted dirs (mid-write or torn) are invisible here exactly as
/// they are to dom0's scan.
fn find_committed_candidates(root: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(root.join(OUTBOX_CANDIDATES)) {
        for ent in rd.flatten() {
            let dir = ent.path();
            if dir.is_dir() && dir.join(COMMIT).is_file() && dir.join(SUMS).is_file() {
                out.push((ent.file_name().to_string_lossy().into_owned(), dir));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// The key home of the human who invoked us: under sudo, $HOME says
/// /root, but the master-key handles live in the OPERATOR's ~/.ssh —
/// resolve SUDO_USER through /etc/passwd. Plain (non-sudo) runs keep the
/// normal $HOME resolution.
fn invoker_key_home() -> PathBuf {
    if unsafe { libc::geteuid() } == 0
        && let Some(user) = std::env::var_os("SUDO_USER")
        && let Some(home) = passwd_home(
            &user.to_string_lossy(),
            &std::fs::read_to_string("/etc/passwd").unwrap_or_default(),
        )
    {
        return PathBuf::from(home).join(".ssh/asuramaya-master");
    }
    rotten_apple_signing::enroll::default_key_home()
}

/// `user`'s home dir out of passwd(5) text. Hand-rolled for the same
/// reason as build-dom0's lift-inputs scan: one field, a fixed format,
/// no reason to link a crate for it.
fn passwd_home(user: &str, passwd: &str) -> Option<String> {
    for line in passwd.lines() {
        let mut f = line.split(':');
        if f.next() == Some(user) {
            return f.nth(4).map(str::to_string); // skip pw,uid,gid,gecos
        }
    }
    None
}

/// Names a candidate of `kind` may carry. dom0-core is a CLOSED set —
/// promote copies assets BY NAME into the live ESP dir, and xen.cfg only
/// loads the canonical names, so anything else would verify, promote, and
/// then be a file NOTHING boots (caught 2026-07-20: four candidates were
/// staged as "dom0-pruned.cpio.gz" before anything ever promoted). Other
/// kinds (daemon:*) stay free-form.
fn check_asset_name_for_kind(kind: &str, name: &str) -> Result<(), String> {
    if kind == "dom0-core"
        && !rotten_apple_staging::DOM0_CORE_ASSET_NAMES.contains(&name)
    {
        return Err(format!(
            "a dom0-core asset must be named what the boot path boots \
             ({}) — got {name:?}. Promote copies by name to the live ESP \
             dir; a stray name becomes a file the next boot silently \
             ignores. Rename it (the dom0 rootfs is initrd.cpio.gz).",
            rotten_apple_staging::DOM0_CORE_ASSET_NAMES.join(", ")
        ));
    }
    Ok(())
}

/// fsync every file in `dir`, then the directory itself.
fn sync_dir_tree(dir: &Path) -> std::io::Result<()> {
    for ent in std::fs::read_dir(dir)?.flatten() {
        if ent.path().is_file() {
            std::fs::File::open(ent.path())?.sync_all()?;
        }
    }
    std::fs::File::open(dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn committed_candidates_are_found_and_torn_ones_are_invisible() {
        // seal's discovery must see exactly what dom0's scan would see:
        // COMMIT is the one truth. A dir mid-write (no COMMIT) or without
        // a manifest must be invisible — signing a torn candidate would
        // waste the operator's touch on bytes dom0 will refuse.
        let t = std::env::temp_dir().join(format!("ra-seal-find-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&t);
        let mk = |label: &str, commit: bool, sums: bool| {
            let d = t.join(OUTBOX_CANDIDATES).join(label);
            std::fs::create_dir_all(&d).unwrap();
            if sums {
                std::fs::write(d.join(SUMS), "aa  x\n").unwrap();
            }
            if commit {
                std::fs::write(d.join(COMMIT), "").unwrap();
            }
        };
        mk("dom0-core", true, true);
        mk("mid-write", false, true);
        mk("no-manifest", true, false);

        let found = find_committed_candidates(&t);
        assert_eq!(
            found.iter().map(|(l, _)| l.as_str()).collect::<Vec<_>>(),
            vec!["dom0-core"],
        );
        let _ = std::fs::remove_dir_all(&t);

        // No candidates dir at all: empty, not an error.
        assert!(find_committed_candidates(Path::new("/nonexistent-outbox")).is_empty());
    }

    #[test]
    fn dom0_core_assets_must_carry_the_names_the_boot_path_loads() {
        // The near-miss of 2026-07-20: a signed "dom0-pruned.cpio.gz"
        // would have promoted beside the real initrd and the reboot would
        // have silently run the OLD image. The gate is at submit — the
        // last moment a rename is cheap.
        assert!(check_asset_name_for_kind("dom0-core", "initrd.cpio.gz").is_ok());
        assert!(check_asset_name_for_kind("dom0-core", "vmlinuz").is_ok());
        assert!(check_asset_name_for_kind("dom0-core", "xen.efi").is_ok());
        assert!(check_asset_name_for_kind("dom0-core", "xen.cfg").is_ok());
        let e = check_asset_name_for_kind("dom0-core", "dom0-pruned.cpio.gz");
        assert!(e.is_err(), "the exact stray name that nearly shipped");
        assert!(e.unwrap_err().contains("initrd.cpio.gz"), "the fix must be named");
        // Other kinds stay free-form.
        assert!(check_asset_name_for_kind("daemon:orchestratord", "orchestratord").is_ok());
    }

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
    fn passwd_home_finds_the_sudo_users_home_not_roots() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                      daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
                      asuramaya:x:1000:1000:Asura Maya,,,:/home/asuramaya:/bin/bash\n";
        assert_eq!(
            passwd_home("asuramaya", passwd).as_deref(),
            Some("/home/asuramaya")
        );
        assert_eq!(passwd_home("root", passwd).as_deref(), Some("/root"));
        assert_eq!(passwd_home("nobody-here", passwd), None);
    }
}
