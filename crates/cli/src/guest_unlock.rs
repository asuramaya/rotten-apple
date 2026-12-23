//! `rotten-apple guest-unlock` — TPM-sealed key delivery so a Xen guest's
//! LUKS disk unlocks with no passphrase (Osiris decision e1a355b4).
//!
//! WHY: a stranger who installs this OS must never type a disk passphrase,
//! and the guest's initramfs has neither a TPM nor a YubiKey to ask — only
//! dom0 owns the hardware. So at INSTALL time (`enroll`, operator-consented,
//! bare metal) a random key K becomes an extra LUKS keyslot and is sealed
//! into the TPM; at every boot dom0 unseals it (`prepare`), serves it to the
//! guest as a tiny read-only FAT disk labelled RAKEY, and `release` zeroes
//! and detaches that disk the moment the guest's initramfs has read it.
//! The detach is a SECURITY CONTROL, not tidiness: after it, nothing inside
//! the running guest can ever read the key, and the plaintext image never
//! outlives the unlock.
//!
//! SEAL POLICY: the install-time blob is sealed with NO PCR policy (the
//! first boot under Xen measures differently from the bare-metal install, so
//! PCR7 cannot be predicted at enroll time). The first `prepare` reseals K to
//! the CURRENT PCR7 and only then deletes the install blob; from then on a
//! changed Secure Boot state yields an empty RAKEY and the guest falls back
//! to its interactive prompt. `prepare` never fails the boot.
//!
//! FAT-IMAGE CHOICE: dom0's busybox ships `mkdosfs` but not mtools, and a
//! loop-mount is a privileged side-effect we refuse to take at boot. So the
//! empty filesystem comes from `mkfs.vfat`/`mkdosfs` (never mounted) and the
//! one 64-byte `luks.key` file is written by [`fat`], a ~100-line FAT12/16/32
//! root-directory writer that reads the geometry out of the BPB mkfs wrote.

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use clap::Subcommand;

/// Blob directory below the ESP root.
const BLOB_SUBDIR: &str = "rotten-apple/guest-unlock";
const DEFAULT_ESP_BARE_METAL: &str = "/boot/efi";
const DEFAULT_ESP_DOM0: &str = "/esp";
const DEFAULT_IMG: &str = "/run/rotten-apple/rakey.img";
const DEFAULT_STATUS: &str = "/run/rotten-apple/guest-unlock.status";
const DEFAULT_LOOP: &str = "/dev/loop5";
const IMG_SIZE: u64 = 8 * 1024 * 1024;
const PCR_SPEC: &str = "sha256:7";
/// `tpm2_unseal -p` shorthand: start a policy session that satisfies PCR7.
const PCR_AUTH: &str = "pcr:sha256:7";

#[derive(Subcommand)]
pub enum Action {
    /// Install-time (bare metal, root): add a random key as a LUKS keyslot
    /// and seal it into the TPM. Operator-consented installer step.
    Enroll {
        /// The guest's LUKS device (or file image).
        #[arg(long)]
        luks_device: PathBuf,
        /// ESP root that receives the blobs (default /boot/efi).
        #[arg(long)]
        esp: Option<PathBuf>,
        /// Print the plan; change nothing.
        #[arg(long)]
        dry_run: bool,
        /// Proceed even though sealed blobs already exist (the old
        /// keyslot stays in the LUKS header; remove it by hand).
        #[arg(long)]
        replace: bool,
    },
    /// Boot-time (dom0, root): unseal K and serve it as a read-only RAKEY
    /// disk. Never fails the boot: any error yields an EMPTY image, exit 0.
    Prepare {
        /// ESP root holding the blobs (default /esp).
        #[arg(long)]
        esp: Option<PathBuf>,
        #[arg(long, default_value = DEFAULT_IMG)]
        out: PathBuf,
        #[arg(long, default_value = DEFAULT_STATUS)]
        status: PathBuf,
        /// Loop device to bind the image to.
        #[arg(long = "loop", default_value = DEFAULT_LOOP)]
        loop_dev: String,
        /// Build the image but do not bind it.
        #[arg(long)]
        no_loop: bool,
    },
    /// Dom0 helper, run in the background after guest create: wait until
    /// the guest has read RAKEY, then zero the image and detach it.
    Release {
        #[arg(long)]
        domid: u32,
        /// Guest-side device name of the RAKEY disk, e.g. xvdz.
        #[arg(long)]
        vdev: String,
        /// Guest-side name of the guest's ROOT disk; its first write marks
        /// the unlock as done.
        #[arg(long, default_value = "xvda")]
        root_vdev: String,
        #[arg(long, default_value = DEFAULT_IMG)]
        img: PathBuf,
        #[arg(long = "loop", default_value = DEFAULT_LOOP)]
        loop_dev: String,
        /// Absolute cap on the wait, in seconds. Long enough for a person
        /// to type the passphrase when the key could not be used.
        #[arg(long, default_value_t = 600)]
        timeout: u64,
        #[arg(long, default_value = DEFAULT_STATUS)]
        status: PathBuf,
    },
}

pub fn run(action: Action) -> ExitCode {
    let tpm = Tpm::from_env();
    match action {
        Action::Enroll { luks_device, esp, dry_run, replace } => {
            let esp = esp.unwrap_or_else(|| PathBuf::from(DEFAULT_ESP_BARE_METAL));
            if dry_run {
                return match enroll_dry_run(&luks_device, &esp, replace) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(e) => { eprintln!("guest-unlock enroll: {e}"); ExitCode::FAILURE }
                };
            }
            match enroll_core(&tpm, &CryptEnroll, &luks_device, &esp, replace) {
                Ok(()) => {
                    println!("guest-unlock: enrolled; K sealed to {}", blob_dir(&esp).display());
                    ExitCode::SUCCESS
                }
                Err(e) => { eprintln!("guest-unlock enroll: {e}"); ExitCode::FAILURE }
            }
        }
        Action::Prepare { esp, out, status, loop_dev, no_loop } => {
            let esp = esp.unwrap_or_else(|| PathBuf::from(DEFAULT_ESP_DOM0));
            let line = run_prepare(&tpm, &esp, &out, &status, (!no_loop).then_some(loop_dev.as_str()));
            println!("{line}");
            ExitCode::SUCCESS // the boot never fails on this
        }
        Action::Release { domid, vdev, root_vdev, img, loop_dev, timeout, status } => {
            let (Some(devid), Some(root_devid)) = (vbd_devid(&vdev), vbd_devid(&root_vdev)) else {
                eprintln!("guest-unlock release: unsupported vdev '{vdev}'/'{root_vdev}' (want xvdX)");
                return ExitCode::from(2);
            };
            let stat = |id: u32, f: &str| PathBuf::from(format!(
                "/sys/bus/xen-backend/devices/vbd-{domid}-{id}/statistics/{f}"));
            let line = run_release(&stat(devid, "rd_req"), &stat(root_devid, "wr_req"),
                                   domid, &vdev, &img, &loop_dev,
                                   Duration::from_secs(timeout), &status);
            println!("{line}");
            if line.starts_with("DETACH FAILED") {
                eprintln!("guest-unlock release: {line}");
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
    }
}

// ---------------------------------------------------------------- plumbing

pub fn blob_dir(esp: &Path) -> PathBuf { esp.join(BLOB_SUBDIR) }

fn blob_paths(esp: &Path, kind: Kind) -> (PathBuf, PathBuf) {
    let d = blob_dir(esp);
    (d.join(format!("{}.pub", kind.name())), d.join(format!("{}.priv", kind.name())))
}

fn blobs_exist(esp: &Path, kind: Kind) -> bool {
    let (p, r) = blob_paths(esp, kind);
    p.exists() || r.exists()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind { Install, Pcr7 }
impl Kind {
    fn name(self) -> &'static str {
        match self { Kind::Install => "install", Kind::Pcr7 => "pcr7" }
    }
}

/// Overwrite a secret buffer in a way the optimizer may not elide.
fn zeroize(v: &mut Vec<u8>) {
    for b in v.iter_mut() {
        // SAFETY: `b` is a valid, exclusive &mut u8.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    v.clear();
}

fn urandom(n: usize) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(buf)
}

fn base64(data: &[u8]) -> Vec<u8> {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        out.push(A[(n >> 18) as usize & 63]);
        out.push(A[(n >> 12) as usize & 63]);
        out.push(if c.len() > 1 { A[(n >> 6) as usize & 63] } else { b'=' });
        out.push(if c.len() > 2 { A[n as usize & 63] } else { b'=' });
    }
    out
}

/// K: 48 random bytes as 64 ASCII base64 chars, no trailing newline. The
/// same bytes are the LUKS passphrase and the contents of luks.key.
fn generate_key() -> Result<Vec<u8>, String> {
    let mut raw = urandom(48).map_err(|e| format!("/dev/urandom: {e}"))?;
    let k = base64(&raw);
    zeroize(&mut raw);
    Ok(k)
}

/// Self-deleting 0700 scratch directory (the OS temp dir; nothing in it is
/// secret — contexts and public blobs only — but it is still cleaned up).
struct TmpDir(PathBuf);
impl TmpDir {
    fn new() -> Result<Self, String> {
        let r = urandom(6).map_err(|e| e.to_string())?;
        let name: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let p = std::env::temp_dir().join(format!("ra-guest-unlock-{name}"));
        fs::DirBuilder::new().mode(0o700).create(&p)
            .map_err(|e| format!("tempdir {}: {e}", p.display()))?;
        Ok(TmpDir(p))
    }
    fn path(&self) -> &Path { &self.0 }
}
impl Drop for TmpDir {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
}

/// Last non-empty line of a tool's stderr: tpm2-tools prints a stack of
/// esys noise and the actionable line is the final one, but for the "Unable
/// to run" they end with, which names no cause.
fn last_line(b: &[u8]) -> String {
    let text = String::from_utf8_lossy(b);
    let lines = || text.lines().rev().map(str::trim).filter(|l| !l.is_empty());
    lines().find(|l| !l.contains("Unable to run tpm2_")).or(lines().next()).unwrap_or("").to_string()
}

// --------------------------------------------------------------- tpm runner

/// The ONE door every tpm2-tools invocation goes through. The TCTI comes
/// from the environment (TPM2TOOLS_TCTI, or the kernel resource manager by
/// default); `tcti` is an explicit override only so tests can aim parallel
/// threads at different software TPMs without racing on process env.
pub struct Tpm { tcti: Option<String> }

impl Tpm {
    pub fn from_env() -> Self { Tpm { tcti: None } }
    #[cfg(test)]
    fn with_tcti(tcti: String) -> Self { Tpm { tcti: Some(tcti) } }

    fn cmd(&self, tool: &str) -> Command {
        let mut c = Command::new(tool);
        if let Some(t) = &self.tcti { c.env("TPM2TOOLS_TCTI", t); }
        c
    }

    /// Run a tpm2 tool, optional stdin, return stdout. Afterwards flush
    /// transient objects: without an in-kernel resource manager (swtpm over
    /// TCP) the tools leak transient handles and the third object load
    /// fails "out of memory for object contexts". Against /dev/tpmrm0 the
    /// flush is a harmless no-op.
    fn run(&self, tool: &str, args: &[&str], stdin: Option<&[u8]>) -> Result<Vec<u8>, String> {
        let mut c = self.cmd(tool);
        c.args(args).stdout(Stdio::piped()).stderr(Stdio::piped())
            .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() });
        let mut child = c.spawn().map_err(|e| format!("{tool}: {e}"))?;
        if let (Some(data), Some(mut si)) = (stdin, child.stdin.take()) {
            let _ = si.write_all(data); // dropped here: EOF
        }
        let out = child.wait_with_output().map_err(|e| format!("{tool}: {e}"))?;
        let _ = self.cmd("tpm2_flushcontext").arg("-t")
            .stdout(Stdio::null()).stderr(Stdio::null()).status();
        if out.status.success() {
            Ok(out.stdout)
        } else {
            Err(format!("{tool}: {}", last_line(&out.stderr)))
        }
    }
}

fn p(path: &Path) -> &str { path.to_str().unwrap_or("") }

/// Primary key, recreated deterministically on every use (same owner
/// hierarchy seed + template = same key). Handles are never persisted.
fn primary(tpm: &Tpm, tmp: &Path) -> Result<PathBuf, String> {
    let ctx = tmp.join("primary.ctx");
    let create = || tpm.run("tpm2_createprimary", &["-C", "o", "-g", "sha256", "-G", "ecc", "-c", p(&ctx)], None);
    let mut done = create();
    // A TPM can be busy, or too slow for the kernel. Asking again costs
    // nothing: no password is involved, so none can be wrong too often.
    for _ in 0..3 {
        let Err(e) = &done else { break };
        if !Path::new("/sys/class/tpm/tpm0").exists() { break; }
        eprintln!("guest-unlock: the TPM did not answer, trying again: {e}");
        std::thread::sleep(std::time::Duration::from_secs(1));
        done = create();
    }
    done.map(|_| ctx)
}

/// Seal `key` and write `<dest>/<kind>.pub|.priv`.
fn seal(tpm: &Tpm, tmp: &Path, key: &[u8], kind: Kind, dest: &Path) -> Result<(), String> {
    let ctx = primary(tpm, tmp)?;
    let (pubp, privp) = (tmp.join("seal.pub"), tmp.join("seal.priv"));
    let mut args = vec!["-C", p(&ctx), "-i", "-", "-u", p(&pubp), "-r", p(&privp)];
    let pol = tmp.join("pcr7.policy");
    if kind == Kind::Pcr7 {
        tpm.run("tpm2_createpolicy", &["--policy-pcr", "-l", PCR_SPEC, "-L", p(&pol)], None)?;
        args.extend(["-L", p(&pol)]);
    }
    tpm.run("tpm2_create", &args, Some(key))?;
    fs::create_dir_all(dest).map_err(|e| format!("{}: {e}", dest.display()))?;
    for (src, ext) in [(&pubp, "pub"), (&privp, "priv")] {
        let to = dest.join(format!("{}.{ext}", kind.name()));
        fs::copy(src, &to).map_err(|e| format!("write {}: {e}", to.display()))?;
    }
    Ok(())
}

enum UnsealErr {
    /// No usable TPM / tools: the primary key could not even be created.
    NoTpm(String),
    /// TPM answered but refused: PCR7 moved, or a damaged blob.
    Failed(String),
}
impl UnsealErr {
    fn reason(&self) -> String {
        match self {
            UnsealErr::NoTpm(e) => format!("no TPM ({e})"),
            UnsealErr::Failed(e) => format!("unseal failed: PCR7 changed or blob invalid ({e})"),
        }
    }
}

fn unseal(tpm: &Tpm, tmp: &Path, dir: &Path, kind: Kind) -> Result<Vec<u8>, UnsealErr> {
    let ctx = primary(tpm, tmp).map_err(UnsealErr::NoTpm)?;
    let n = kind.name();
    let (pubp, privp) = (dir.join(format!("{n}.pub")), dir.join(format!("{n}.priv")));
    let obj = tmp.join("obj.ctx");
    tpm.run("tpm2_load", &["-C", p(&ctx), "-u", p(&pubp), "-r", p(&privp), "-c", p(&obj)], None)
        .map_err(UnsealErr::Failed)?;
    let mut args = vec!["-c", p(&obj)];
    if kind == Kind::Pcr7 { args.extend(["-p", PCR_AUTH]); }
    tpm.run("tpm2_unseal", &args, None).map_err(UnsealErr::Failed)
}

// ------------------------------------------------------------------ enroll

/// "Add K as a keyslot" is an abstraction because systemd-cryptenroll
/// refuses a regular file (it wants a block device and a TPM/FIDO token
/// context), so tests substitute `cryptsetup luksAddKey` on a file image.
trait KeySlotAdder {
    fn add(&self, device: &Path, key: &[u8]) -> Result<(), String>;
}

/// Production: `systemd-cryptenroll <dev> --password` with the new
/// passphrase in NEWPASSWORD. Unlock an existing slot via TPM2, else
/// FIDO2, else interactively on the TTY (stdio inherited).
struct CryptEnroll;
impl KeySlotAdder for CryptEnroll {
    fn add(&self, device: &Path, key: &[u8]) -> Result<(), String> {
        let attempt = |unlock: Option<&str>| {
            let mut c = Command::new("systemd-cryptenroll");
            c.arg(device).arg("--password").env("NEWPASSWORD", OsStr::from_bytes(key));
            match unlock {
                Some(u) => {
                    c.arg(u).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
                }
                None => {
                    c.stdin(Stdio::inherit()).stdout(Stdio::inherit()).stderr(Stdio::inherit());
                }
            }
            c.status().map(|s| s.success())
        };
        for u in ["--unlock-tpm2-device=auto", "--unlock-fido2-device=auto"] {
            if matches!(attempt(Some(u)), Ok(true)) { return Ok(()); }
        }
        eprintln!("guest-unlock: no TPM2/FIDO2 token unlocks the disk; \
                   enter an existing passphrase when asked.");
        match attempt(None) {
            Ok(true) => Ok(()),
            Ok(false) => Err("systemd-cryptenroll failed".into()),
            Err(e) => Err(format!("systemd-cryptenroll: {e}")),
        }
    }
}

/// `cryptsetup open --test-passphrase`, fed K on stdin. The flag pair
/// matters: without --disable-external-tokens a LUKS TPM2 token silently
/// answers and the test would pass without ever trying K.
fn verify_slot(device: &Path, key: &[u8]) -> Result<(), String> {
    let mut child = Command::new("cryptsetup")
        .args(["open", "--test-passphrase", "--disable-external-tokens", "--key-file", "-"])
        .arg(device)
        .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped())
        .spawn().map_err(|e| format!("cryptsetup: {e}"))?;
    if let Some(mut si) = child.stdin.take() { let _ = si.write_all(key); }
    let out = child.wait_with_output().map_err(|e| format!("cryptsetup: {e}"))?;
    if out.status.success() { Ok(()) } else {
        Err(format!("K does not open {}: {}", device.display(), last_line(&out.stderr)))
    }
}

fn enroll_dry_run(luks: &Path, esp: &Path, replace: bool) -> Result<(), String> {
    check_no_blobs(esp, replace)?;
    println!("guest-unlock enroll (dry run) — nothing will be changed:");
    println!("  1. generate K (48 random bytes, base64, 64 chars)");
    println!("  2. add K as a LUKS keyslot on {} via systemd-cryptenroll", luks.display());
    println!("     (unlock order: TPM2, FIDO2, then an interactive passphrase)");
    println!("  3. seal K with NO PCR policy -> {}/install.{{pub,priv}}", blob_dir(esp).display());
    println!("  4. verify: unseal == K, and K opens the keyslot");
    println!("  5. wipe K from memory");
    Ok(())
}

fn check_no_blobs(esp: &Path, replace: bool) -> Result<(), String> {
    if !replace && (blobs_exist(esp, Kind::Install) || blobs_exist(esp, Kind::Pcr7)) {
        return Err(format!(
            "sealed blobs already exist in {} — refusing to enroll again; \
             pass --replace to proceed (the old keyslot stays in the LUKS header)",
            blob_dir(esp).display()));
    }
    Ok(())
}

fn enroll_core(tpm: &Tpm, adder: &dyn KeySlotAdder, luks: &Path, esp: &Path, replace: bool)
    -> Result<(), String>
{
    check_no_blobs(esp, replace)?;
    let mut key = generate_key()?;
    let r = enroll_with_key(tpm, adder, luks, esp, replace, &key);
    zeroize(&mut key);
    r
}

fn enroll_with_key(tpm: &Tpm, adder: &dyn KeySlotAdder, luks: &Path, esp: &Path,
                   replace: bool, key: &[u8]) -> Result<(), String>
{
    // Seal and prove the seal into scratch FIRST: if the TPM is unusable we
    // find out before touching the LUKS header or the ESP.
    let tmp = TmpDir::new()?;
    let stage = tmp.path().join("stage");
    seal(tpm, tmp.path(), key, Kind::Install, &stage)?;
    let back = unseal(tpm, tmp.path(), &stage, Kind::Install).map_err(|e| e.reason())?;
    if back != key { return Err("seal verification failed: unsealed bytes differ from K".into()); }

    adder.add(luks, key)?;
    verify_slot(luks, key)?;

    // Only now publish the blobs. With --replace the stale pcr7 blobs go
    // too, or prepare would keep unsealing the OLD key first.
    let dest = blob_dir(esp);
    fs::create_dir_all(&dest).map_err(|e| format!("{}: {e}", dest.display()))?;
    for ext in ["pub", "priv"] {
        let f = format!("install.{ext}");
        fs::copy(stage.join(&f), dest.join(&f)).map_err(|e| format!("write {f}: {e}"))?;
    }
    if replace {
        for ext in ["pub", "priv"] { let _ = fs::remove_file(dest.join(format!("pcr7.{ext}"))); }
    }
    Ok(())
}

// ----------------------------------------------------------------- prepare

/// Unseal K for this boot. Returns (key, one-line status). Order: pcr7
/// blob; else install blob, resealed to the CURRENT PCR7 with the install
/// blob deleted only after the new blobs verifiably unseal.
fn prepare_core(tpm: &Tpm, esp: &Path) -> (Option<Vec<u8>>, String) {
    let tmp = match TmpDir::new() {
        Ok(t) => t,
        Err(e) => return (None, format!("unavailable: {e}")),
    };
    let dir = blob_dir(esp);
    let mut why = String::from("no blobs");
    if blobs_exist(esp, Kind::Pcr7) {
        match unseal(tpm, tmp.path(), &dir, Kind::Pcr7) {
            Ok(k) => return (Some(k), "ready pcr7".into()),
            Err(e) => why = e.reason(),
        }
    }
    if blobs_exist(esp, Kind::Install) {
        let key = match unseal(tpm, tmp.path(), &dir, Kind::Install) {
            Ok(k) => k,
            Err(e) => return (None, format!("unavailable: {}", e.reason())),
        };
        return match reseal(tpm, tmp.path(), &key, esp) {
            Ok(()) => (Some(key), "ready resealed-from-install".into()),
            // K is in hand, so still serve it; the install blob stays and
            // the reseal is retried next boot.
            Err(e) => (Some(key), format!("ready install-blob (reseal failed: {e})")),
        };
    }
    (None, format!("unavailable: {why}"))
}

fn reseal(tpm: &Tpm, tmp: &Path, key: &[u8], esp: &Path) -> Result<(), String> {
    let stage = tmp.join("reseal");
    seal(tpm, tmp, key, Kind::Pcr7, &stage)?;
    let back = unseal(tpm, tmp, &stage, Kind::Pcr7).map_err(|e| e.reason())?;
    if back != key { return Err("pcr7 blob verification mismatch".into()); }
    let dest = blob_dir(esp);
    for ext in ["pub", "priv"] {
        let f = format!("pcr7.{ext}");
        fs::copy(stage.join(&f), dest.join(&f)).map_err(|e| format!("write {f}: {e}"))?;
    }
    // Verify what actually landed on the ESP, then retire the install blob.
    let landed = unseal(tpm, tmp, &dest, Kind::Pcr7).map_err(|e| e.reason())?;
    if landed != key { return Err("pcr7 blob on ESP does not unseal to K".into()); }
    for ext in ["pub", "priv"] { let _ = fs::remove_file(dest.join(format!("install.{ext}"))); }
    Ok(())
}

/// The whole boot-time job. Infallible by construction: every failure
/// degrades to an empty RAKEY and a status reason.
fn run_prepare(tpm: &Tpm, esp: &Path, out: &Path, status: &Path, loop_dev: Option<&str>) -> String {
    let (key, mut line) = prepare_core(tpm, esp);
    let mut key = key;
    if let Some(l) = loop_dev { let _ = Command::new("losetup").args(["-d", l]).stderr(Stdio::null()).status(); }
    let built = build_rakey_image(out, key.as_deref()).or_else(|e| {
        line.push_str(&format!(" [image build failed: {e}; retrying empty]"));
        build_rakey_image(out, None)
    });
    if let Some(k) = key.as_mut() { zeroize(k); }
    if let Err(e) = built {
        line.push_str(&format!(" [empty image build failed: {e}]"));
    } else if let Some(l) = loop_dev {
        match Command::new("losetup").args(["-r", l]).arg(out).output() {
            Ok(o) if o.status.success() => {}
            Ok(o) => line.push_str(&format!(" [loop bind failed: {}]", last_line(&o.stderr))),
            Err(e) => line.push_str(&format!(" [loop bind failed: {e}]")),
        }
    }
    write_status(status, &line);
    line
}

fn write_status(path: &Path, line: &str) {
    if let Some(d) = path.parent() { let _ = fs::create_dir_all(d); }
    let _ = fs::write(path, format!("{line}\n"));
}

fn build_rakey_image(out: &Path, key: Option<&[u8]>) -> Result<(), String> {
    build_rakey_image_with(&[&["mkfs.vfat"], &["mkdosfs"]], out, key)
}

fn build_rakey_image_with(mkfs: &[&[&str]], out: &Path, key: Option<&[u8]>) -> Result<(), String> {
    if let Some(d) = out.parent() { let _ = fs::create_dir_all(d); }
    let f = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600)
        .open(out).map_err(|e| format!("{}: {e}", out.display()))?;
    f.set_len(IMG_SIZE).map_err(|e| e.to_string())?;
    drop(f);
    let mut last = String::new();
    let mut made = false;
    for argv in mkfs {
        let mk = argv.join(" ");
        match Command::new(argv[0]).args(&argv[1..]).args(["-n", "RAKEY"]).arg(out).output() {
            Ok(o) if o.status.success() => { made = true; break; }
            Ok(o) => last = format!("{mk}: {}", last_line(&o.stderr)),
            Err(e) => last = format!("{mk}: {e}"),
        }
    }
    if !made { return Err(last); }
    if let Some(k) = key {
        let mut img = fs::read(out).map_err(|e| e.to_string())?;
        fat::write_root_file(&mut img, "luks.key", k)?;
        fs::write(out, &img).map_err(|e| e.to_string())?;
        zeroize(&mut img);
    }
    Ok(())
}

/// Minimal FAT12/16/32 root-directory file writer over an in-memory image
/// freshly formatted by mkfs: parses the BPB, allocates one cluster chain,
/// adds an 8.3 entry (lowercase flags in the NT byte keep `luks.key`).
mod fat {
    struct Geo {
        bps: usize, spc: usize, fat_start: usize, nfats: usize, fat_sz: usize,
        root_off: usize, root_len: usize, data_off: usize, clusters: usize,
        kind: u8,
    }
    fn u16at(b: &[u8], o: usize) -> usize { u16::from_le_bytes([b[o], b[o + 1]]) as usize }
    fn u32at(b: &[u8], o: usize) -> usize { u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) as usize }

    fn geo(b: &[u8]) -> Result<Geo, String> {
        if b.len() < 512 || b[510] != 0x55 || b[511] != 0xAA { return Err("no FAT boot sector".into()); }
        let (bps, spc) = (u16at(b, 11), b[13] as usize);
        let (res, nfats, rootent) = (u16at(b, 14), b[16] as usize, u16at(b, 17));
        let total = if u16at(b, 19) != 0 { u16at(b, 19) } else { u32at(b, 32) };
        // FAT32 is "no 16-bit FAT length", which is how Linux and blkid decide
        // it. The cluster count does NOT tell: dom0's busybox mkfs.vfat makes
        // an 8 MiB FAT32, and reading that as FAT16 found a zero-entry root
        // directory and shipped the guest an empty key disk (metal 2026-12-05).
        let fat32 = u16at(b, 22) == 0;
        let fat_sz = if fat32 { u32at(b, 36) } else { u16at(b, 22) };
        if bps == 0 || spc == 0 { return Err("bad BPB".into()); }
        let root_secs = (rootent * 32).div_ceil(bps);
        let data_secs = total - (res + nfats * fat_sz + root_secs);
        let clusters = data_secs / spc;
        let kind = if fat32 { 32 } else if clusters < 4085 { 12 } else { 16 };
        let root_sec = res + nfats * fat_sz;
        let data_off = (root_sec + root_secs) * bps;
        let root_cluster = if kind == 32 { u32at(b, 44) } else { 0 };
        let (root_off, root_len) = if kind == 32 {
            (data_off + (root_cluster - 2) * spc * bps, spc * bps)
        } else { (root_sec * bps, rootent * 32) };
        Ok(Geo { bps, spc, fat_start: res * bps, nfats, fat_sz: fat_sz * bps,
                 root_off, root_len, data_off, clusters, kind })
    }

    fn fat_get(b: &[u8], g: &Geo, c: usize) -> usize {
        let o = g.fat_start;
        match g.kind {
            12 => { let i = o + c + c / 2; let v = u16at(b, i); if c & 1 == 1 { v >> 4 } else { v & 0xFFF } }
            16 => u16at(b, o + c * 2),
            _ => u32at(b, o + c * 4) & 0x0FFF_FFFF,
        }
    }
    fn fat_set(b: &mut [u8], g: &Geo, c: usize, v: usize) {
        for n in 0..g.nfats {
            let o = g.fat_start + n * g.fat_sz;
            match g.kind {
                12 => {
                    let i = o + c + c / 2;
                    let cur = u16at(b, i);
                    let new = if c & 1 == 1 { (cur & 0x000F) | (v << 4) } else { (cur & 0xF000) | v };
                    b[i..i + 2].copy_from_slice(&(new as u16).to_le_bytes());
                }
                16 => b[o + c * 2..o + c * 2 + 2].copy_from_slice(&(v as u16).to_le_bytes()),
                _ => {
                    let cur = u32at(b, o + c * 4) & 0xF000_0000;
                    b[o + c * 4..o + c * 4 + 4].copy_from_slice(&((cur | v) as u32).to_le_bytes());
                }
            }
        }
    }

    fn name83(name: &str) -> ([u8; 11], u8) {
        let (base, ext) = name.split_once('.').unwrap_or((name, ""));
        let mut n = [b' '; 11];
        for (i, c) in base.bytes().take(8).enumerate() { n[i] = c.to_ascii_uppercase(); }
        for (i, c) in ext.bytes().take(3).enumerate() { n[8 + i] = c.to_ascii_uppercase(); }
        // NT flags: 0x08 lowercase base, 0x10 lowercase extension.
        (n, 0x08 | if ext.is_empty() { 0 } else { 0x10 })
    }

    /// Write `data` (must fit in ONE cluster) as `name` in the root dir.
    pub fn write_root_file(img: &mut [u8], name: &str, data: &[u8]) -> Result<(), String> {
        let g = geo(img)?;
        if data.len() > g.spc * g.bps { return Err("file larger than one cluster".into()); }
        let c = (2..g.clusters + 2).find(|&c| fat_get(img, &g, c) == 0)
            .ok_or("no free cluster")?;
        let eof = match g.kind { 12 => 0xFFF, 16 => 0xFFFF, _ => 0x0FFF_FFFF };
        fat_set(img, &g, c, eof);
        let off = g.data_off + (c - 2) * g.spc * g.bps;
        img[off..off + data.len()].copy_from_slice(data);
        let slot = (0..g.root_len / 32).map(|i| g.root_off + i * 32)
            .find(|&o| img[o] == 0x00 || img[o] == 0xE5).ok_or("root directory full")?;
        let (n, nt) = name83(name);
        let e = &mut img[slot..slot + 32];
        e.fill(0);
        e[..11].copy_from_slice(&n);
        e[11] = 0x20; // archive
        e[12] = nt;
        e[20..22].copy_from_slice(&((c >> 16) as u16).to_le_bytes());
        e[26..28].copy_from_slice(&(c as u16).to_le_bytes());
        e[28..32].copy_from_slice(&(data.len() as u32).to_le_bytes());
        // FAT32 also keeps a free-cluster count, in the FSInfo sector.
        if g.kind == 32 {
            let fsinfo = u16at(img, 48) * g.bps;
            if img.get(fsinfo..fsinfo + 4) == Some(b"RRaA".as_slice()) {
                let free = u32at(img, fsinfo + 488);
                if (1..=g.clusters).contains(&free) {
                    img[fsinfo + 488..fsinfo + 492].copy_from_slice(&(free as u32 - 1).to_le_bytes());
                }
            }
        }
        Ok(())
    }

    /// Read a root-dir file back (cluster chain followed). Test oracle and
    /// the reason the writer is verified without any external tool.
    #[cfg(test)]
    pub fn read_root_file(img: &[u8], name: &str) -> Option<Vec<u8>> {
        let g = geo(img).ok()?;
        let (n, _) = name83(name);
        let o = (0..g.root_len / 32).map(|i| g.root_off + i * 32).find(|&o| img[o..o + 11] == n)?;
        let c = u16at(img, o + 26) | (u16at(img, o + 20) << 16);
        let size = u32at(img, o + 28);
        let off = g.data_off + (c - 2) * g.spc * g.bps;
        Some(img[off..off + size].to_vec())
    }
}

// ----------------------------------------------------------------- release

/// Xen vbd devid for an `xvdX` name. xvda..xvdp (disk 0-15) use the
/// classic 202<<8 | disk<<4 encoding (xvda = 51712); disks past xvdp
/// (including the default xvdz) use the extended 1<<28 | disk<<8 form —
/// the plain formula would overflow into another major and name a
/// backend that does not exist.
pub fn vbd_devid(vdev: &str) -> Option<u32> {
    let name = vdev.strip_prefix("/dev/").unwrap_or(vdev);
    let l = name.strip_prefix("xvd")?;
    let mut ch = l.chars();
    let c = ch.next()?;
    if ch.next().is_some() || !c.is_ascii_lowercase() { return None; }
    let disk = (c as u8 - b'a') as u32;
    Some(if disk < 16 { 202 * 256 + disk * 16 } else { (1 << 28) | (disk << 8) })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase { Waiting, Touched, Consumed, TimedOut }

/// Pure touched -> consumed -> timeout machine, fed (time, key-disk reads,
/// root-disk writes) samples. Key disk read at all = touched; the guest's
/// ROOT disk written = consumed. `timeout_ms` caps everything; terminal
/// phases stick.
///
/// WHY root writes and not "key disk quiet for N seconds": the first metal
/// boot (2026-11-16) detached the key in the guest kernel's own partition
/// scan -- that read touched the disk, five quiet seconds passed, and the
/// key was zeroed before the initramfs ever looked for LABEL=RAKEY. Nothing
/// writes the root disk until it has been unlocked (unlocking itself does
/// not write), and once the guest switches root, journald and friends
/// write at once. So the first root write means "unlocked" -- by our key
/// or by a typed passphrase -- with no timing guess.
pub struct ConsumeWatch {
    timeout_ms: u64,
    phase: Phase,
}

impl ConsumeWatch {
    pub fn new(timeout_ms: u64) -> Self {
        ConsumeWatch { timeout_ms, phase: Phase::Waiting }
    }
    pub fn step(&mut self, now_ms: u64, key_reads: Option<u64>, root_writes: Option<u64>) -> Phase {
        if matches!(self.phase, Phase::Consumed | Phase::TimedOut) { return self.phase; }
        if self.phase == Phase::Waiting && key_reads.unwrap_or(0) > 0 {
            self.phase = Phase::Touched;
        }
        if self.phase == Phase::Touched && root_writes.unwrap_or(0) > 0 {
            self.phase = Phase::Consumed;
        }
        if self.phase != Phase::Consumed && now_ms >= self.timeout_ms { self.phase = Phase::TimedOut; }
        self.phase
    }
}

fn read_counter(path: &Path) -> Option<u64> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// Overwrite with zeros, same length, and sync.
fn zero_file(path: &Path) -> Result<(), String> {
    let len = fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?.len();
    let mut f = OpenOptions::new().write(true).open(path).map_err(|e| e.to_string())?;
    let chunk = vec![0u8; 64 * 1024];
    let mut left = len;
    while left > 0 {
        let n = left.min(chunk.len() as u64) as usize;
        f.write_all(&chunk[..n]).map_err(|e| e.to_string())?;
        left -= n as u64;
    }
    f.sync_all().map_err(|e| e.to_string())
}

/// Run a command with a wall-clock cap; kill it on expiry.
fn run_timeout(mut c: Command, limit: Duration) -> Result<(), String> {
    let mut child = c.stdout(Stdio::null()).stderr(Stdio::piped()).spawn().map_err(|e| e.to_string())?;
    let start = Instant::now();
    loop {
        match child.try_wait().map_err(|e| e.to_string())? {
            Some(s) if s.success() => return Ok(()),
            Some(s) => {
                let mut err = String::new();
                if let Some(mut e) = child.stderr.take() { let _ = e.read_to_string(&mut err); }
                return Err(format!("exit {s}: {}", err.trim()));
            }
            None if start.elapsed() >= limit => {
                let _ = child.kill(); let _ = child.wait();
                return Err(format!("timed out after {}s", limit.as_secs()));
            }
            None => std::thread::sleep(Duration::from_millis(100)),
        }
    }
}

fn run_release(key_stat: &Path, root_stat: &Path, domid: u32, vdev: &str, img: &Path,
               loop_dev: &str, timeout: Duration, status: &Path) -> String {
    let mut w = ConsumeWatch::new(timeout.as_millis() as u64);
    let t0 = Instant::now();
    let phase = loop {
        let ph = w.step(t0.elapsed().as_millis() as u64,
                        read_counter(key_stat), read_counter(root_stat));
        if matches!(ph, Phase::Consumed | Phase::TimedOut) { break ph; }
        std::thread::sleep(Duration::from_millis(250));
    };
    release_now(phase, domid, vdev, img, loop_dev, status)
}

/// The security-relevant tail: zero FIRST (so a failed detach still leaves
/// no key in the file), then detach, then free the loop device.
fn release_now(phase: Phase, domid: u32, vdev: &str, img: &Path, loop_dev: &str,
               status: &Path) -> String {
    let mut fail: Vec<String> = Vec::new();
    if let Err(e) = zero_file(img) { fail.push(format!("zeroing image: {e}")); }
    let mut xl = Command::new("xl");
    xl.args(["block-detach", &domid.to_string(), vdev]);
    if let Err(e) = run_timeout(xl, Duration::from_secs(10)) { fail.push(format!("xl block-detach: {e}")); }
    let mut lo = Command::new("losetup");
    lo.args(["-d", loop_dev]);
    if let Err(e) = run_timeout(lo, Duration::from_secs(10)) { fail.push(format!("losetup -d: {e}")); }
    let line = if fail.is_empty() {
        match phase { Phase::TimedOut => "timeout+detached", _ => "consumed+detached" }.to_string()
    } else {
        format!("DETACH FAILED: {}", fail.join("; "))
    };
    write_status(status, &line);
    line
}

// ------------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::process::Child;

    fn have(tool: &str) -> bool {
        Command::new("sh").arg("-c").arg(format!("command -v {tool}"))
            .stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false)
    }
    fn have_tpm_tools() -> bool {
        ["swtpm", "tpm2_createprimary", "tpm2_create", "tpm2_load", "tpm2_unseal",
         "tpm2_createpolicy", "tpm2_pcrextend", "tpm2_flushcontext"].iter().all(|t| have(t))
    }
    fn have_fat_tools() -> bool { have("mkfs.vfat") || have("mkdosfs") }
    fn have_luks_tools() -> bool { have("cryptsetup") }

    fn free_port() -> u16 {
        TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    /// A software TPM in a temp dir on random TCP ports; killed on drop.
    struct Swtpm { child: Child, _dir: TmpDir, tpm: Tpm }
    impl Swtpm {
        fn start() -> Swtpm {
            let dir = TmpDir::new().unwrap();
            for _ in 0..5 {
                // The swtpm TCTI talks to the control channel on port+1.
                let port = free_port();
                let ctrl = port + 1;
                let mut child = Command::new("swtpm").args(["socket", "--tpm2", "--tpmstate"])
                    .arg(format!("dir={}", dir.path().display()))
                    .arg("--server").arg(format!("type=tcp,bindaddr=127.0.0.1,port={port}"))
                    .arg("--ctrl").arg(format!("type=tcp,bindaddr=127.0.0.1,port={ctrl}"))
                    .args(["--flags", "startup-clear"])
                    .stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
                let tpm = Tpm::with_tcti(format!("swtpm:host=127.0.0.1,port={port}"));
                for _ in 0..50 {
                    match tpm.run("tpm2_getcap", &["properties-fixed"], None) {
                        Ok(_) => return Swtpm { child, _dir: dir, tpm },
                        Err(_) => {}
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                let _ = child.kill();
                let _ = child.wait();
            }
            panic!("swtpm would not start");
        }
    }
    impl Drop for Swtpm {
        fn drop(&mut self) { let _ = self.child.kill(); let _ = self.child.wait(); }
    }

    macro_rules! need { ($($c:expr),*) => { if !($($c)&&*) { eprintln!("SKIP: tool missing"); return; } } }

    const KEY: &[u8] = b"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AbCdEfGhIjKlMnOpQrStUvWx==";

    #[test]
    fn the_cause_of_a_tpm_error_is_kept() {
        assert_eq!(last_line(b"WARNING:esys: noise\nERROR: Esys_CreatePrimary(0x922) - retry\nERROR: Unable to run tpm2_createprimary\n"),
                   "ERROR: Esys_CreatePrimary(0x922) - retry");
        assert_eq!(last_line(b"ERROR: Unable to run tpm2_load\n"), "ERROR: Unable to run tpm2_load");
        assert_eq!(last_line(b""), "");
    }

    #[test]
    fn base64_and_key_shape() {
        assert_eq!(base64(b"Man"), b"TWFu");
        assert_eq!(base64(b"Ma"), b"TWE=");
        let k = generate_key().unwrap();
        assert_eq!(k.len(), 64);
        assert!(!k.contains(&b'\n') && !k.contains(&b'='));
        let mut k2 = k.clone(); zeroize(&mut k2); assert!(k2.is_empty());
    }

    #[test]
    fn devid_function() {
        assert_eq!(vbd_devid("xvda"), Some(51712));
        assert_eq!(vbd_devid("xvdb"), Some(51728));
        assert_eq!(vbd_devid("/dev/xvdp"), Some(51712 + 15 * 16));
        assert_eq!(vbd_devid("xvdz"), Some((1 << 28) | (25 << 8)));
        assert_eq!(vbd_devid("sda"), None);
        assert_eq!(vbd_devid("xvdaa"), None);
        assert_eq!(vbd_devid("xvdA"), None);
    }

    #[test]
    fn release_state_machine() {
        // Never touched -> times out.
        let mut w = ConsumeWatch::new(20_000);
        assert_eq!(w.step(0, Some(0), Some(0)), Phase::Waiting);
        assert_eq!(w.step(10_000, None, None), Phase::Waiting);
        assert_eq!(w.step(20_000, Some(0), Some(0)), Phase::TimedOut);
        assert_eq!(w.step(21_000, Some(9), Some(9)), Phase::TimedOut); // sticky

        // THE METAL REGRESSION (2026-11-16): the kernel's partition scan
        // touches the key disk, then nothing reads it for a while. Quiet is
        // NOT consumed -- no root write yet, so the key stays attached.
        let mut w = ConsumeWatch::new(600_000);
        assert_eq!(w.step(0, Some(0), Some(0)), Phase::Waiting);
        assert_eq!(w.step(500, Some(2), Some(0)), Phase::Touched);   // partition scan
        assert_eq!(w.step(8_000, Some(2), Some(0)), Phase::Touched); // 7.5 s quiet
        assert_eq!(w.step(9_000, Some(6), Some(0)), Phase::Touched); // initramfs reads key
        assert_eq!(w.step(12_000, Some(6), Some(1)), Phase::Consumed); // root written
        assert_eq!(w.step(13_000, Some(6), Some(50)), Phase::Consumed); // sticky

        // Root writes before the key disk was ever read do not count:
        // consumed requires touched first.
        let mut w = ConsumeWatch::new(600_000);
        assert_eq!(w.step(0, Some(0), Some(3)), Phase::Waiting);

        // Passphrase typed slowly: touched, root written only after minutes.
        let mut w = ConsumeWatch::new(600_000);
        assert_eq!(w.step(1_000, Some(4), Some(0)), Phase::Touched);
        assert_eq!(w.step(240_000, Some(4), Some(0)), Phase::Touched);
        assert_eq!(w.step(241_000, Some(4), Some(2)), Phase::Consumed);

        // Unlock never happens -> the absolute cap wins.
        let mut w = ConsumeWatch::new(12_000);
        assert_eq!(w.step(1_000, Some(1), Some(0)), Phase::Touched);
        assert_eq!(w.step(12_000, Some(1), Some(0)), Phase::TimedOut);
    }

    #[test]
    fn zero_file_keeps_length() {
        let t = TmpDir::new().unwrap();
        let f = t.path().join("img");
        fs::write(&f, vec![0xAAu8; 100_000]).unwrap();
        zero_file(&f).unwrap();
        let b = fs::read(&f).unwrap();
        assert_eq!(b.len(), 100_000);
        assert!(b.iter().all(|&x| x == 0));
    }

    #[test]
    fn seal_unseal_roundtrip_no_pcr() {
        need!(have_tpm_tools());
        let sw = Swtpm::start();
        let (t, dir) = (TmpDir::new().unwrap(), TmpDir::new().unwrap());
        seal(&sw.tpm, t.path(), KEY, Kind::Install, dir.path()).unwrap();
        let got = unseal(&sw.tpm, t.path(), dir.path(), Kind::Install).ok().unwrap();
        assert_eq!(got, KEY);
    }

    #[test]
    fn pcr7_seal_fails_after_extend() {
        need!(have_tpm_tools());
        let sw = Swtpm::start();
        let (t, dir) = (TmpDir::new().unwrap(), TmpDir::new().unwrap());
        seal(&sw.tpm, t.path(), KEY, Kind::Pcr7, dir.path()).unwrap();
        assert_eq!(unseal(&sw.tpm, t.path(), dir.path(), Kind::Pcr7).ok().unwrap(), KEY);
        sw.tpm.run("tpm2_pcrextend", &[&format!("7:sha256={}", "0".repeat(64))], None).unwrap();
        assert!(matches!(unseal(&sw.tpm, t.path(), dir.path(), Kind::Pcr7),
                         Err(UnsealErr::Failed(_))));
    }

    fn esp_with_install(sw: &Swtpm) -> TmpDir {
        let esp = TmpDir::new().unwrap();
        let t = TmpDir::new().unwrap();
        seal(&sw.tpm, t.path(), KEY, Kind::Install, &blob_dir(esp.path())).unwrap();
        esp
    }

    #[test]
    fn prepare_reseals_then_uses_pcr7() {
        need!(have_tpm_tools());
        let sw = Swtpm::start();
        let esp = esp_with_install(&sw);
        let (k, s) = prepare_core(&sw.tpm, esp.path());
        assert_eq!(s, "ready resealed-from-install");
        assert_eq!(k.unwrap(), KEY);
        assert!(!blobs_exist(esp.path(), Kind::Install), "install blob must be deleted");
        assert!(blobs_exist(esp.path(), Kind::Pcr7));
        let (k, s) = prepare_core(&sw.tpm, esp.path());
        assert_eq!(s, "ready pcr7");
        assert_eq!(k.unwrap(), KEY);
    }

    #[test]
    fn prepare_after_pcr7_change_is_unavailable_with_empty_image() {
        need!(have_tpm_tools(), have_fat_tools());
        let sw = Swtpm::start();
        let esp = esp_with_install(&sw);
        prepare_core(&sw.tpm, esp.path());
        sw.tpm.run("tpm2_pcrextend", &[&format!("7:sha256={}", "1".repeat(64))], None).unwrap();
        let w = TmpDir::new().unwrap();
        let (img, st) = (w.path().join("rakey.img"), w.path().join("status"));
        let line = run_prepare(&sw.tpm, esp.path(), &img, &st, None);
        assert!(line.starts_with("unavailable: unseal failed: PCR7 changed"), "{line}");
        assert_eq!(fs::read_to_string(&st).unwrap().trim(), line);
        let b = fs::read(&img).unwrap();
        assert_eq!(b.len() as u64, IMG_SIZE);
        assert!(fat::read_root_file(&b, "luks.key").is_none());
    }

    #[test]
    fn prepare_without_blobs_or_tpm_never_fails() {
        need!(have_fat_tools());
        let esp = TmpDir::new().unwrap();
        let w = TmpDir::new().unwrap();
        let (img, st) = (w.path().join("r.img"), w.path().join("s"));
        let line = run_prepare(&Tpm::from_env(), esp.path(), &img, &st, None);
        assert_eq!(line, "unavailable: no blobs");
        assert!(img.exists());
    }

    /// dom0 formats with busybox, not dosfstools. Its small FAT32 is what
    /// left the guest without a key on metal, 2026-12-05.
    #[test]
    fn rakey_image_built_by_dom0s_busybox_holds_the_key() {
        need!(have("busybox"));
        let w = TmpDir::new().unwrap();
        let img = w.path().join("rakey.img");
        build_rakey_image_with(&[&["busybox", "mkdosfs"]], &img, Some(KEY)).unwrap();
        let b = fs::read(&img).unwrap();
        assert_eq!(&b[82..87], b"FAT32", "busybox changed format; this test no longer covers it");
        assert_eq!(fat::read_root_file(&b, "luks.key").unwrap(), KEY);
        // Readers that share no code with the writer.
        if have("mtype") {
            let o = Command::new("mtype").arg("-i").arg(&img).arg("::luks.key").output().unwrap();
            assert_eq!(o.stdout, KEY, "{}", String::from_utf8_lossy(&o.stderr));
        }
        if have("fsck.vfat") {
            let o = Command::new("fsck.vfat").arg("-n").arg(&img).output().unwrap();
            assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stdout));
        }
        if have("blkid") {
            let o = Command::new("blkid").args(["-p", "-o", "value", "-s", "LABEL"]).arg(&img).output().unwrap();
            assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "RAKEY");
        }
    }

    #[test]
    fn rakey_image_holds_exact_key_bytes() {
        need!(have_fat_tools());
        let w = TmpDir::new().unwrap();
        let img = w.path().join("rakey.img");
        build_rakey_image(&img, Some(KEY)).unwrap();
        let b = fs::read(&img).unwrap();
        assert_eq!(fat::read_root_file(&b, "luks.key").unwrap(), KEY);
        // Cross-check with an independent reader when mtools exists.
        if have("mtype") {
            let o = Command::new("mtype").arg("-i").arg(&img).arg("::luks.key").output().unwrap();
            assert!(o.status.success());
            assert_eq!(o.stdout, KEY);
        }
        // Label survives.
        assert!(b[..512].windows(5).any(|w| w == b"RAKEY"));
    }

    /// Test double for systemd-cryptenroll (which refuses regular files).
    struct LuksAddKey { existing: PathBuf }
    impl KeySlotAdder for LuksAddKey {
        fn add(&self, device: &Path, key: &[u8]) -> Result<(), String> {
            let t = TmpDir::new()?;
            let kf = t.path().join("newkey");
            fs::write(&kf, key).map_err(|e| e.to_string())?;
            let o = Command::new("cryptsetup")
                .args(["luksAddKey", "--batch-mode", "--pbkdf", "pbkdf2",
                       "--pbkdf-force-iterations", "1000", "--key-file"])
                .arg(&self.existing).arg(device).arg(&kf).output().map_err(|e| e.to_string())?;
            let _ = zero_file(&kf);
            if o.status.success() { Ok(()) } else { Err(last_line(&o.stderr)) }
        }
    }

    fn luks_image(dir: &Path) -> (PathBuf, PathBuf) {
        let (img, pass) = (dir.join("disk.img"), dir.join("pass"));
        File::create(&img).unwrap().set_len(20 * 1024 * 1024).unwrap();
        fs::write(&pass, b"install-time-passphrase").unwrap();
        let o = Command::new("cryptsetup")
            .args(["luksFormat", "--batch-mode", "--type", "luks2", "--pbkdf", "pbkdf2",
                   "--pbkdf-force-iterations", "1000", "--key-file"])
            .arg(&pass).arg(&img).output().unwrap();
        assert!(o.status.success(), "luksFormat: {}", String::from_utf8_lossy(&o.stderr));
        (img, pass)
    }

    #[test]
    fn enroll_adds_keyslot_and_seals() {
        need!(have_tpm_tools(), have_luks_tools());
        let sw = Swtpm::start();
        let w = TmpDir::new().unwrap();
        let (img, pass) = luks_image(w.path());
        let esp = TmpDir::new().unwrap();
        let adder = LuksAddKey { existing: pass };
        enroll_core(&sw.tpm, &adder, &img, esp.path(), false).unwrap();

        // The sealed K opens the disk, with external tokens disabled.
        let t = TmpDir::new().unwrap();
        let k = unseal(&sw.tpm, t.path(), &blob_dir(esp.path()), Kind::Install).ok().unwrap();
        assert_eq!(k.len(), 64);
        verify_slot(&img, &k).unwrap();
        let mut wrong = k.clone(); wrong[0] ^= 1;
        assert!(verify_slot(&img, &wrong).is_err());

        // Second enroll refuses; --replace proceeds and drops stale pcr7.
        let e = enroll_core(&sw.tpm, &adder, &img, esp.path(), false).unwrap_err();
        assert!(e.contains("already exist") && e.contains("--replace"), "{e}");
        prepare_core(&sw.tpm, esp.path());
        assert!(blobs_exist(esp.path(), Kind::Pcr7));
        enroll_core(&sw.tpm, &adder, &img, esp.path(), true).unwrap();
        assert!(!blobs_exist(esp.path(), Kind::Pcr7));
        assert!(blobs_exist(esp.path(), Kind::Install));
    }

    #[test]
    fn enroll_dry_run_changes_nothing() {
        let esp = TmpDir::new().unwrap();
        enroll_dry_run(Path::new("/dev/null"), esp.path(), false).unwrap();
        assert!(!blob_dir(esp.path()).exists());
    }
}
