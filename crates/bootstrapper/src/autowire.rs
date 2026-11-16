//! Auto-wire optional adjuncts at install time.
//!
//! When `rotten-apple install` finds the daemon (`rotten-apple-orchestratord`)
//! or the MCP stdio server (`rotten-apple-mcp`) sitting next to the cli
//! binary, install them too — and glue them into systemd / Claude Code so
//! the user doesn't have to think about the lifecycle. Anything missing
//! is skipped with a log line; the cli install never fails on adjunct
//! absence.
//!
//! Idempotent: running install twice produces the same end state. The
//! Claude Code config merge preserves any other `mcpServers` entries the
//! user has set up.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::LiftError;

/// Public API: glue everything that's available next to `cli_binary`.
/// Returns the list of components actually installed (for the install
/// summary line). Errors here are non-fatal — a single broken adjunct
/// shouldn't block the rest.
///
/// Order matters:
///   1. Cleanup legacy units (so the new daemon doesn't fight an old one)
///   2. Stop the daemon if running (so binary swap is atomic)
///   3. Copy fresh binaries
///   4. Write/refresh systemd unit
///   5. daemon-reload + restart (picks up the fresh binary AND any unit edits)
pub fn install_adjuncts(cli_binary: &Path, dry_run: bool)
    -> Result<Vec<&'static str>, LiftError>
{
    let mut installed = Vec::new();
    let dir = cli_binary.parent().unwrap_or(Path::new("/usr/local/bin"));

    // Always run, even when no daemon binary is present — the legacy
    // --check service should be removed regardless of the new install
    // path, since we don't ship that mode anymore.
    cleanup_legacy_units(dry_run)?;

    let orchestratord = dir.join("rotten-apple-orchestratord");
    if orchestratord.exists() {
        // Stop first so the binary file isn't being executed while we copy
        // over it. systemd will return success even if the unit isn't
        // currently active.
        stop_daemon_if_running(dry_run);
        install_orchestratord_binary(&orchestratord, dry_run)?;
        write_daemon_systemd_unit(dry_run)?;
        // restart-not-just-start so an already-running instance picks up
        // the fresh binary; first install will simply start it.
        enable_and_restart_daemon(dry_run)?;
        installed.push("orchestratord (systemd unit enabled, restarted)");
    } else {
        eprintln!("    [autowire] orchestratord binary not found at {} — skipping",
                  orchestratord.display());
    }

    // The key-bridge watcher (ruling 3f874cdb) is a SUBCOMMAND of the cli
    // binary itself, not a separate adjunct binary — no existence gate,
    // it's always available once cli_binary is. Unconditional
    // enable+restart on every install matches orchestratord's own
    // precedent above (not a new escalation of automatic behavior).
    match write_key_bridge_systemd_unit(cli_binary, dry_run)
        .and_then(|()| write_key_gate_systemd_unit(cli_binary, dry_run))
    {
        Ok(()) => {
            enable_and_restart_key_bridge(dry_run)?;
            installed.push("key-bridge (systemd unit enabled, restarted)");
            installed.push("key-gate (holds the greeter until the key is bridged)");
        }
        Err(e) => eprintln!("    [autowire key-bridge] skipped: {e}"),
    }

    // Guest-side evdev cloning client (evclone). Enabled, NOT started:
    // ConditionVirtualization=xen keeps it inert on bare metal, and the
    // subcommand itself no-ops in dom0.
    match write_input_clone_systemd_unit(cli_binary, dry_run)
        .and_then(|()| enable_input_clone(dry_run))
    {
        Ok(()) => installed.push(
            "input-clone (evdev cloning from dom0 for the guest's libinput; xen-only unit enabled)"),
        Err(e) => eprintln!("    [autowire input-clone] skipped: {e}"),
    }

    // Firmware-drift check: read-only, once per boot, never blocks boot.
    // EFI-only; non-fatal in every way.
    if Path::new(EFI_SYSFS).exists() {
        match write_firmware_drift_unit(cli_binary, dry_run)
            .and_then(|()| enable_firmware_drift(dry_run))
        {
            Ok(()) => {
                record_baseline_if_absent(cli_binary, dry_run);
                installed.push("firmware-drift (once-per-boot firmware/shim check, never blocks boot)");
            }
            Err(e) => eprintln!("    [autowire firmware-drift] skipped: {e}"),
        }
    } else {
        eprintln!("    [autowire firmware-drift] {EFI_SYSFS} absent (not EFI) — skipping");
    }

    // Units that probe hardware dom0 owns must stay quiet in the guest.
    // Same install, two lives: bare metal keeps them, Xen skips them.
    let quieted = quiet_dom0_hardware_units(dry_run);
    if !quieted.is_empty() {
        installed.push("NVIDIA units skip when no NVIDIA GPU is present (guest without passthrough)");
    }

    let mcp = dir.join("rotten-apple-mcp");
    if mcp.exists() {
        install_mcp_binary(&mcp, dry_run)?;
        match register_mcp_with_claude(dry_run) {
            Ok(true)  => installed.push("MCP server (registered with Claude Code)"),
            Ok(false) => installed.push("MCP server (binary only — no Claude config found)"),
            Err(e)    => eprintln!("    [autowire mcp] registration skipped: {e}"),
        }
    } else {
        eprintln!("    [autowire] mcp binary not found at {} — skipping",
                  mcp.display());
    }

    Ok(installed)
}

// ---------------------------------------------------------------------------
// Guest: units that probe hardware dom0 owns

/// Services that probe the NVIDIA dGPU. nvidia-cdi-refresh.service ships
/// `Restart=on-failure RestartSec=1s`: on the first guest boot with no dGPU
/// (2026-11-16) it failed, reloaded the 14 MB nvidia module and logged "NVRM:
/// No NVIDIA GPU found" 154 times in six minutes, spamming the console and
/// stealing CPU from an already software-blitted desktop.
///
/// The condition is the DEVICE, not the hypervisor: bare metal has the dGPU,
/// and so does a guest the dGPU is passed through to -- both must keep the
/// driver stack. Only a guest WITHOUT it skips. ExecCondition (not
/// Condition*) because a failed ExecCondition skips the start cleanly and
/// never triggers Restart=. Service units only; the .path unit merely
/// starts the service, which then skips.
const DOM0_HARDWARE_UNITS: [&str; 3] = [
    "nvidia-cdi-refresh.service",
    "nvidia-powerd.service",
    "nvidia-persistenced.service",
];

const XEN_QUIET_DROPIN: &str = "rotten-apple-needs-nvidia-gpu.conf";

fn render_xen_quiet_dropin() -> String {
    "# Written by rotten-apple install. Skip this unit unless an NVIDIA display\n\
     # device (PCI vendor 0x10de, class 0x03xxxx) is actually present: true on\n\
     # bare metal and in a guest the dGPU is passed through to, false in a\n\
     # guest without it, where the unit can only fail and retry.\n\
     [Service]\n\
     ExecCondition=/bin/sh -c 'for d in /sys/bus/pci/devices/*; do \
     [ \"$(cat $d/vendor 2>/dev/null)\" = 0x10de ] || continue; \
     case \"$(cat $d/class 2>/dev/null)\" in 0x03*) exit 0;; esac; done; exit 1'\n"
        .to_string()
}

/// The subset of `DOM0_HARDWARE_UNITS` this system actually ships, given
/// the unit names present in its unit directories. Pure, so it is testable
/// without a real /usr/lib/systemd.
fn present_hardware_units(available: &[String]) -> Vec<&'static str> {
    DOM0_HARDWARE_UNITS.iter().copied()
        .filter(|u| available.iter().any(|a| a == u))
        .collect()
}

/// Write the skip-under-Xen drop-in for every hardware unit present.
/// Never fatal: a failure here costs console noise, not a boot.
fn quiet_dom0_hardware_units(dry_run: bool) -> Vec<&'static str> {
    let mut available = Vec::new();
    for d in ["/usr/lib/systemd/system", "/lib/systemd/system", "/etc/systemd/system"] {
        if let Ok(rd) = std::fs::read_dir(d) {
            available.extend(rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()));
        }
    }
    let units = present_hardware_units(&available);
    let mut done = Vec::new();
    for unit in units {
        let dir = Path::new("/etc/systemd/system").join(format!("{unit}.d"));
        let path = dir.join(XEN_QUIET_DROPIN);
        if dry_run {
            eprintln!("    [autowire xen-quiet] would write {}", path.display());
            done.push(unit);
            continue;
        }
        match std::fs::create_dir_all(&dir)
            .and_then(|()| std::fs::write(&path, render_xen_quiet_dropin()))
        {
            Ok(()) => { eprintln!("    [autowire xen-quiet] → {}", path.display()); done.push(unit); }
            Err(e) => eprintln!("    [autowire xen-quiet] {unit}: {e} — skipped"),
        }
    }
    if !done.is_empty() && !dry_run {
        let _ = std::process::Command::new("systemctl").arg("daemon-reload").status();
    }
    done
}

// ---------------------------------------------------------------------------
// Daemon binary + systemd

fn install_orchestratord_binary(src: &Path, dry_run: bool) -> Result<(), LiftError> {
    let dst = Path::new("/usr/local/bin/rotten-apple-orchestratord");
    if dry_run {
        eprintln!("    [autowire daemon] would copy {} -> {} (chmod 755)",
                  src.display(), dst.display());
        return Ok(());
    }
    if crate::same_inode(src, dst) {
        eprintln!("    [autowire daemon] {} (already current — skipping copy)",
                  dst.display());
        return Ok(());
    }
    crate::atomic_swap(src, dst, "install orchestratord binary")?;
    eprintln!("    [autowire daemon] → {}", dst.display());
    Ok(())
}

/// systemd unit for the long-running daemon. Replaces the old `--check`
/// orchestrator unit semantics: this one is the actual libxl owner that
/// cockpit/MCP-server/CLI talk to. Restart=always so a libxl crash brings
/// the daemon back; cockpit's auto-detect re-attaches to the new socket.
fn write_daemon_systemd_unit(dry_run: bool) -> Result<(), LiftError> {
    let unit = r#"[Unit]
Description=rotten-apple orchestratord — single libxl owner, JSON-RPC over unix socket + vsock
After=xen.service xen-init-dom0.service xenstored.service xenconsoled.service network-online.target
Wants=xen.service xen-init-dom0.service

[Service]
Type=simple
ExecStart=/usr/local/bin/rotten-apple-orchestratord --socket /run/rotten-apple.sock
Restart=always
RestartSec=3
StandardOutput=journal
StandardError=journal
# Socket is at /run, owned root:root mode 0660. A `rotten-apple` group can
# be added later so cockpit can run un-sudo'd; for v0.0.2 root-only is fine.

[Install]
WantedBy=multi-user.target
"#;
    let path = Path::new("/etc/systemd/system/rotten-apple-orchestratord.service");
    if dry_run {
        eprintln!("    [autowire daemon] would write {} ({} bytes)",
                  path.display(), unit.len());
        return Ok(());
    }
    std::fs::write(path, unit).map_err(|e|
        LiftError::Command {
            step: "install orchestratord systemd unit",
            detail: format!("write {}: {e}", path.display()),
        })?;
    eprintln!("    [autowire daemon] → {}", path.display());
    Ok(())
}

fn enable_and_restart_daemon(dry_run: bool) -> Result<(), LiftError> {
    if dry_run {
        eprintln!("    [autowire daemon] would daemon-reload + enable + restart");
        return Ok(());
    }
    // daemon-reload picks up unit edits. `enable` is idempotent. `restart`
    // (rather than `start`) ensures any already-running instance picks up
    // the fresh binary we just copied — this was a real bug pre-v0.0.3
    // where install left the old binary running.
    run("systemctl daemon-reload",       &["daemon-reload"])?;
    run("systemctl enable daemon",       &["enable",
        "rotten-apple-orchestratord.service"])?;
    run("systemctl restart daemon",      &["restart",
        "rotten-apple-orchestratord.service"])?;
    eprintln!("    [autowire daemon] enabled + restarted");
    Ok(())
}

/// Stop the daemon if it's currently running. Idempotent — `stop` on an
/// inactive unit is a no-op. We pre-stop before binary copy so we never
/// rewrite an executable that's actively running (Linux allows it but
/// it's ugly and on some filesystems the running process pins the inode).
fn stop_daemon_if_running(dry_run: bool) {
    if dry_run {
        eprintln!("    [autowire daemon] would stop daemon (if running)");
        return;
    }
    // Best-effort: if the unit doesn't exist yet (first install), this
    // exits non-zero and we ignore it.
    let _ = Command::new("systemctl")
        .args(["stop", "rotten-apple-orchestratord.service"])
        .output();
}

/// Pre-v0.0.3 installs wrote `rotten-apple-orchestrator.service` (the
/// `--check` one-shot). v0.0.3 renamed it to `rotten-apple-orchestratord.service`
/// (the long-running daemon). If the legacy unit is still on disk it'll
/// keep running on boot and either fight the new daemon for libxl or just
/// noisy-fail every 10s. Detect + remove cleanly.
///
/// Idempotent: no-op when the legacy file isn't present.
fn cleanup_legacy_units(dry_run: bool) -> Result<(), LiftError> {
    let legacy = Path::new("/etc/systemd/system/rotten-apple-orchestrator.service");
    if !legacy.exists() {
        return Ok(());
    }
    if dry_run {
        eprintln!("    [autowire] would remove legacy unit {}", legacy.display());
        return Ok(());
    }
    // Best-effort stop + disable, then unlink. systemctl returns non-zero
    // when the unit was never enabled or already inactive — treat as ok.
    let _ = Command::new("systemctl")
        .args(["stop", "rotten-apple-orchestrator.service"]).output();
    let _ = Command::new("systemctl")
        .args(["disable", "rotten-apple-orchestrator.service"]).output();
    std::fs::remove_file(legacy).map_err(|e|
        LiftError::Command {
            step: "remove legacy systemd unit",
            detail: format!("unlink {}: {e}", legacy.display()),
        })?;
    eprintln!("    [autowire] removed legacy unit (renamed to ...orchestratord.service)");
    Ok(())
}

fn run(label: &'static str, args: &[&str]) -> Result<(), LiftError> {
    let out = Command::new("systemctl").args(args).output().map_err(|e|
        LiftError::Command { step: label, detail: format!("spawn: {e}") })?;
    if !out.status.success() {
        return Err(LiftError::Command {
            step: label,
            detail: format!("exit={}; stderr: {}", out.status,
                            String::from_utf8_lossy(&out.stderr)),
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Guest-side key-bridge watcher (ruling 3f874cdb, decision 560d310b)

/// systemd unit for `rotten-apple key-bridge --watch`. Root (the watcher
/// modprobes vhci-hcd, runs usbip attach, and ACLs fresh hidraw nodes —
/// all things a desktop session can't do). `--user` is baked in at
/// install time: a daemon started by systemd has no SUDO_USER to read,
/// which is exactly the dead path this replaces (thread 560d310b).
/// StandardOutput/Error=journal — journald is already size-capped, so
/// this doesn't need a bespoke capped writer of its own; that machinery
/// (state-log-cap.sh) exists for dom0's constrained state volume, not the
/// guest's own disk.
fn write_key_bridge_systemd_unit(cli_binary: &Path, dry_run: bool) -> Result<(), LiftError> {
    let user = target_user()
        .map_err(|e| LiftError::Command { step: "key-bridge target user", detail: e })?;
    let unit = render_key_bridge_unit(cli_binary, &user);
    let path = Path::new("/etc/systemd/system/rotten-apple-key-bridge.service");
    if dry_run {
        eprintln!("    [autowire key-bridge] would write {} ({} bytes, user={user})",
                  path.display(), unit.len());
        return Ok(());
    }
    std::fs::write(path, unit).map_err(|e|
        LiftError::Command {
            step: "install key-bridge systemd unit",
            detail: format!("write {}: {e}", path.display()),
        })?;
    eprintln!("    [autowire key-bridge] → {} (user={user})", path.display());
    Ok(())
}

/// Pure unit-text rendering, split out from the write step so the shape
/// (ExecStart's args, User=root, journal routing) is testable without
/// touching the filesystem.
fn render_key_bridge_unit(cli_binary: &Path, user: &str) -> String {
    format!(
        r#"[Unit]
Description=rotten-apple key-bridge — keeps dom0's exported YubiKey attached in this guest
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
ExecStart={} key-bridge --watch --user {user}
Restart=always
RestartSec=3
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
"#,
        cli_binary.display()
    )
}

/// The login gate (ruling eb9e6e03). A SEPARATE unit from the watcher on
/// purpose: the watcher is a `Type=simple` daemon that must never block
/// anything, and this is a `Type=oneshot` barrier that must block exactly
/// one thing — the greeter.
///
/// `Before=display-manager.service` is the entire point. This machine's
/// graphical login is hardware-key-only (`/etc/pam.d/gdm-password` is
/// `pam_u2f` then `pam_deny`, with `@include common-auth` removed), and
/// under ThinDom0 the key only arrives over usbip from dom0 some seconds
/// into boot. Without this barrier the greeter can appear first and refuse
/// the operator with no password to fall back on.
///
/// `TimeoutStartSec` must exceed the gate's own `--timeout-secs`, or
/// systemd kills the gate before it can say why it gave up.
fn render_key_gate_unit(cli_binary: &Path, user: &str, timeout_secs: u64) -> String {
    format!(
        r#"[Unit]
Description=rotten-apple: hold the login screen until dom0's YubiKey is bridged in
After=rotten-apple-key-bridge.service network-online.target
Wants=rotten-apple-key-bridge.service
Before=display-manager.service

[Service]
Type=oneshot
RemainAfterExit=yes
User=root
ExecStart={} key-bridge --gate --timeout-secs {timeout_secs} --user {user}
TimeoutStartSec={}
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=graphical.target
"#,
        cli_binary.display(),
        timeout_secs + 45,
    )
}

fn write_key_gate_systemd_unit(cli_binary: &Path, dry_run: bool) -> Result<(), LiftError> {
    let user = target_user()
        .map_err(|e| LiftError::Command { step: "key-gate target user", detail: e })?;
    let unit = render_key_gate_unit(cli_binary, &user, 45);
    let path = Path::new("/etc/systemd/system/rotten-apple-key-gate.service");
    if dry_run {
        eprintln!("    [autowire key-gate] would write {} ({} bytes, user={user})",
                  path.display(), unit.len());
        return Ok(());
    }
    std::fs::write(path, unit).map_err(|e|
        LiftError::Command {
            step: "install key-gate systemd unit",
            detail: format!("write {}: {e}", path.display()),
        })?;
    eprintln!("    [autowire key-gate] → {} (user={user})", path.display());
    Ok(())
}

fn enable_and_restart_key_bridge(dry_run: bool) -> Result<(), LiftError> {
    if dry_run {
        eprintln!("    [autowire key-bridge] would daemon-reload + enable + restart");
        eprintln!("    [autowire key-gate] would enable (NOT start — it is a boot barrier)");
        return Ok(());
    }
    run("systemctl daemon-reload",  &["daemon-reload"])?;
    run("systemctl enable key-bridge",  &["enable",
        "rotten-apple-key-bridge.service"])?;
    run("systemctl restart key-bridge", &["restart",
        "rotten-apple-key-bridge.service"])?;
    // The gate is ENABLED but deliberately NOT started: it is a boot
    // barrier, and starting it mid-session would either no-op or sit out
    // its whole timeout for nothing. It does its job at the next boot.
    run("systemctl enable key-gate", &["enable",
        "rotten-apple-key-gate.service"])?;
    eprintln!("    [autowire key-bridge] enabled + restarted; key-gate enabled for next boot");
    Ok(())
}

// ---------------------------------------------------------------------------
// Guest-side evdev cloning client (`rotten-apple input-clone`)

/// Pure unit rendering. `ConditionVirtualization=xen` makes the unit a
/// no-op on bare metal (same rootfs boots both ways); the subcommand
/// additionally refuses dom0.
fn render_input_clone_unit(cli_binary: &Path) -> String {
    format!(
        r#"[Unit]
Description=rotten-apple input-clone — dom0's touchpad, touchscreen and mice, cloned into this guest
ConditionVirtualization=xen
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
ExecStart={} input-clone --connect 10.42.0.1:7845
Restart=always
RestartSec=2
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
"#,
        cli_binary.display()
    )
}

fn write_input_clone_systemd_unit(cli_binary: &Path, dry_run: bool) -> Result<(), LiftError> {
    let unit = render_input_clone_unit(cli_binary);
    let path = Path::new("/etc/systemd/system/rotten-apple-input-clone.service");
    if dry_run {
        eprintln!("    [autowire input-clone] would write {} ({} bytes)",
                  path.display(), unit.len());
        return Ok(());
    }
    std::fs::write(path, unit).map_err(|e|
        LiftError::Command {
            step: "install input-clone systemd unit",
            detail: format!("write {}: {e}", path.display()),
        })?;
    eprintln!("    [autowire input-clone] → {}", path.display());
    Ok(())
}

/// Enable only; never start (the Condition handles bare metal, and a
/// domU picks it up at next boot).
fn enable_input_clone(dry_run: bool) -> Result<(), LiftError> {
    if dry_run {
        eprintln!("    [autowire input-clone] would daemon-reload + enable");
        return Ok(());
    }
    run("systemctl daemon-reload", &["daemon-reload"])?;
    run("systemctl enable input-clone", &["enable", "rotten-apple-input-clone.service"])?;
    Ok(())
}

const EFI_SYSFS: &str = "/sys/firmware/efi";
const FIRMWARE_BASELINE: &str = "/var/lib/rotten-apple/firmware-baseline.tsv";

/// Once-per-boot firmware/shim drift report. It only reads, so it must
/// never gate boot: nothing Requires it, and exit 1 (drift) / 2 (could not
/// read) are reports, not failures, hence `SuccessExitStatus=0 1 2`.
fn render_firmware_drift_unit(cli_binary: &Path) -> String {
    format!(
        r#"[Unit]
Description=rotten-apple: report firmware/shim drift against the recorded baseline
ConditionPathExists=/sys/firmware/efi
After=local-fs.target

[Service]
Type=oneshot
User=root
ExecStart={} firmware-drift
SuccessExitStatus=0 1 2
TimeoutStartSec=30
StandardOutput=journal
StandardError=journal
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
"#,
        cli_binary.display()
    )
}

/// Record a baseline only when none exists. Never overwrite: doing so
/// automatically would silently bless drift.
fn should_record_baseline(baseline_exists: bool) -> bool {
    !baseline_exists
}

fn write_firmware_drift_unit(cli_binary: &Path, dry_run: bool) -> Result<(), LiftError> {
    let unit = render_firmware_drift_unit(cli_binary);
    let path = Path::new("/etc/systemd/system/rotten-apple-firmware-drift.service");
    if dry_run {
        eprintln!("    [autowire firmware-drift] would write {} ({} bytes)",
                  path.display(), unit.len());
        return Ok(());
    }
    std::fs::write(path, unit).map_err(|e|
        LiftError::Command {
            step: "install firmware-drift systemd unit",
            detail: format!("write {}: {e}", path.display()),
        })?;
    eprintln!("    [autowire firmware-drift] → {}", path.display());
    Ok(())
}

/// Enable only (not start): it runs at the next boot.
fn enable_firmware_drift(dry_run: bool) -> Result<(), LiftError> {
    if dry_run {
        eprintln!("    [autowire firmware-drift] would daemon-reload + enable");
        return Ok(());
    }
    run("systemctl daemon-reload", &["daemon-reload"])?;
    run("systemctl enable firmware-drift", &["enable",
        "rotten-apple-firmware-drift.service"])?;
    Ok(())
}

fn record_baseline_if_absent(cli_binary: &Path, dry_run: bool) {
    if !should_record_baseline(Path::new(FIRMWARE_BASELINE).exists()) {
        eprintln!("    [autowire firmware-drift] baseline present — left untouched");
        return;
    }
    if dry_run {
        eprintln!("    [autowire firmware-drift] no baseline; would run `firmware-drift --record`");
        return;
    }
    match Command::new(cli_binary).args(["firmware-drift", "--record"]).status() {
        Ok(st) if st.success() =>
            eprintln!("    [autowire firmware-drift] baseline recorded at {FIRMWARE_BASELINE}"),
        Ok(st) => eprintln!("    [autowire firmware-drift] --record exited {st}; no baseline written"),
        Err(e) => eprintln!("    [autowire firmware-drift] --record failed to run: {e}"),
    }
}

/// The desktop user to run guest-side adjuncts as/for. `SUDO_USER` when
/// install ran under sudo (the common case); `USER` otherwise. Shared
/// with the MCP registration below rather than re-derived.
fn target_user() -> Result<String, String> {
    std::env::var("SUDO_USER")
        .or_else(|_| std::env::var("USER"))
        .map_err(|_| "no SUDO_USER or USER in env".to_string())
}

// ---------------------------------------------------------------------------
// MCP binary + Claude Code registration

fn install_mcp_binary(src: &Path, dry_run: bool) -> Result<(), LiftError> {
    let dst = Path::new("/usr/local/bin/rotten-apple-mcp");
    if dry_run {
        eprintln!("    [autowire mcp] would copy {} -> {} (chmod 755)",
                  src.display(), dst.display());
        return Ok(());
    }
    if crate::same_inode(src, dst) {
        eprintln!("    [autowire mcp] {} (already current — skipping copy)",
                  dst.display());
        return Ok(());
    }
    crate::atomic_swap(src, dst, "install mcp binary")?;
    eprintln!("    [autowire mcp] → {}", dst.display());
    Ok(())
}

/// Merge `mcpServers.rotten-apple` into the SUDO_USER's `~/.claude.json`.
/// Returns Ok(true) if registration happened, Ok(false) if the user has
/// no Claude config dir yet (we don't proactively create one — only edit
/// what exists, since dropping a `.claude.json` into a home that doesn't
/// use Claude Code is noise).
fn register_mcp_with_claude(dry_run: bool) -> Result<bool, String> {
    let target_user = target_user()?;
    let home = home_for_user(&target_user)
        .ok_or_else(|| format!("no home dir for user {target_user}"))?;
    let path = home.join(".claude.json");
    if dry_run {
        eprintln!("    [autowire mcp] would ensure {} contains mcpServers.rotten-apple",
                  path.display());
        return Ok(true);
    }
    // Pre-v0.0.3 we skipped registration when ~/.claude.json was absent.
    // That made install order-dependent: if the user installed Claude
    // Code AFTER rotten-apple, the MCP entry was missing and they had
    // to re-run our install. Now we create the file with `{}` if absent;
    // Claude Code reads it tolerantly, will merge its own settings on
    // first launch, and our entry is already there.
    let raw = if path.exists() {
        std::fs::read_to_string(&path)
            .map_err(|e| format!("read {}: {e}", path.display()))?
    } else {
        std::fs::write(&path, "{}\n")
            .map_err(|e| format!("create {}: {e}", path.display()))?;
        chown_to_user(&path, &target_user)?;
        eprintln!("    [autowire mcp] created {} (Claude Code can be installed later)",
                  path.display());
        "{}\n".to_string()
    };
    let merged = merge_mcp_into_claude_config(&raw)
        .map_err(|e| format!("merge {}: {e}", path.display()))?;
    if raw == merged {
        eprintln!("    [autowire mcp] {} already up to date", path.display());
        return Ok(true);
    }
    std::fs::write(&path, &merged)
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    chown_to_user(&path, &target_user)?;
    eprintln!("    [autowire mcp] → merged into {}", path.display());
    Ok(true)
}

/// Read /etc/passwd and pluck the home dir for `user`. Avoids pulling in
/// nss-style libs; getpwnam_r in libc would be nicer but linking it
/// portably across glibc/musl is more trouble than the parse.
fn home_for_user(user: &str) -> Option<PathBuf> {
    let s = std::fs::read_to_string("/etc/passwd").ok()?;
    for line in s.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        // user:x:uid:gid:gecos:home:shell
        if fields.first().copied() == Some(user) {
            return fields.get(5).map(PathBuf::from);
        }
    }
    None
}

fn chown_to_user(path: &Path, user: &str) -> Result<(), String> {
    // We changed the file owned by `user` while running as root; chown
    // it back so future Claude Code launches (running as user) can write
    // their own session state without permission errors.
    let s = std::fs::read_to_string("/etc/passwd")
        .map_err(|e| format!("read /etc/passwd: {e}"))?;
    for line in s.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.first().copied() == Some(user) {
            let uid: u32 = fields.get(2).and_then(|s| s.parse().ok())
                .ok_or_else(|| format!("bad uid for {user}"))?;
            let gid: u32 = fields.get(3).and_then(|s| s.parse().ok())
                .ok_or_else(|| format!("bad gid for {user}"))?;
            let cstr = std::ffi::CString::new(path.to_string_lossy().as_bytes())
                .map_err(|e| format!("path nul: {e}"))?;
            // SAFETY: standard libc chown with valid c-string + uid/gid.
            unsafe { libc::chown(cstr.as_ptr(), uid, gid); }
            return Ok(());
        }
    }
    Err(format!("user {user} not in /etc/passwd"))
}

/// Pure JSON merge — the only piece worth unit-testing. Takes the
/// existing `~/.claude.json` content (or an empty string) and returns
/// the merged JSON as a pretty-printed string. Idempotent: feeding the
/// output back in produces byte-identical output.
pub(crate) fn merge_mcp_into_claude_config(existing: &str)
    -> Result<String, serde_json::Error>
{
    let mut config: serde_json::Value = if existing.trim().is_empty() {
        serde_json::json!({})
    } else {
        serde_json::from_str(existing)?
    };
    // If the root isn't an object, replace it. This handles the case
    // where a user has corrupted or hand-trimmed the file.
    if !config.is_object() {
        config = serde_json::json!({});
    }
    let entry = serde_json::json!({
        "command": "/usr/local/bin/rotten-apple-mcp",
        "args": []
    });
    let obj = config.as_object_mut().expect("just-replaced root is an object");
    let servers = obj.entry("mcpServers".to_string())
        .or_insert_with(|| serde_json::json!({}));
    if !servers.is_object() {
        *servers = serde_json::json!({});
    }
    servers.as_object_mut().expect("just-replaced servers is an object")
        .insert("rotten-apple".to_string(), entry);
    let mut out = serde_json::to_string_pretty(&config)?;
    out.push('\n');
    Ok(out)
}

// ---------------------------------------------------------------------------
// Tests

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_into_empty_string_creates_full_structure() {
        let merged = merge_mcp_into_claude_config("").unwrap();
        let v: serde_json::Value = serde_json::from_str(&merged).unwrap();
        assert!(v.get("mcpServers")
                 .and_then(|s| s.get("rotten-apple"))
                 .is_some());
    }

    #[test]
    fn merge_into_empty_object_adds_mcp_servers() {
        let merged = merge_mcp_into_claude_config("{}").unwrap();
        let v: serde_json::Value = serde_json::from_str(&merged).unwrap();
        assert_eq!(v["mcpServers"]["rotten-apple"]["command"],
                   "/usr/local/bin/rotten-apple-mcp");
        assert!(v["mcpServers"]["rotten-apple"]["args"]
            .as_array().is_some_and(|a| a.is_empty()));
    }

    #[test]
    fn merge_preserves_other_mcp_servers() {
        let existing = r#"{
            "mcpServers": {
                "filesystem": { "command": "/usr/local/bin/mcp-filesystem" }
            }
        }"#;
        let merged = merge_mcp_into_claude_config(existing).unwrap();
        let v: serde_json::Value = serde_json::from_str(&merged).unwrap();
        assert!(v["mcpServers"].get("filesystem").is_some(),
                "filesystem entry should be preserved");
        assert!(v["mcpServers"].get("rotten-apple").is_some(),
                "rotten-apple entry should be added");
    }

    #[test]
    fn merge_preserves_unrelated_top_level_keys() {
        let existing = r#"{ "theme": "dark", "fontSize": 13 }"#;
        let merged = merge_mcp_into_claude_config(existing).unwrap();
        let v: serde_json::Value = serde_json::from_str(&merged).unwrap();
        assert_eq!(v["theme"], "dark");
        assert_eq!(v["fontSize"], 13);
        assert!(v["mcpServers"]["rotten-apple"].is_object());
    }

    #[test]
    fn merge_overwrites_stale_rotten_apple_entry() {
        // Older versions might have written a different command path;
        // re-running install must replace, not duplicate.
        let existing = r#"{
            "mcpServers": {
                "rotten-apple": { "command": "/old/path/rotten-apple-mcp" }
            }
        }"#;
        let merged = merge_mcp_into_claude_config(existing).unwrap();
        let v: serde_json::Value = serde_json::from_str(&merged).unwrap();
        assert_eq!(v["mcpServers"]["rotten-apple"]["command"],
                   "/usr/local/bin/rotten-apple-mcp");
    }

    #[test]
    fn merge_is_idempotent() {
        let once  = merge_mcp_into_claude_config("{}").unwrap();
        let twice = merge_mcp_into_claude_config(&once).unwrap();
        assert_eq!(once, twice, "merging an already-merged config should be a no-op");
    }

    #[test]
    fn merge_recovers_from_non_object_root() {
        // Pathological case: someone wrote `[]` or a string. We don't
        // want to crash; we replace with a fresh object.
        let merged = merge_mcp_into_claude_config(r#"["not an object"]"#).unwrap();
        let v: serde_json::Value = serde_json::from_str(&merged).unwrap();
        assert!(v["mcpServers"]["rotten-apple"].is_object());
    }

    #[test]
    fn merge_recovers_from_non_object_mcpservers() {
        let merged = merge_mcp_into_claude_config(r#"{"mcpServers": "broken"}"#).unwrap();
        let v: serde_json::Value = serde_json::from_str(&merged).unwrap();
        assert!(v["mcpServers"]["rotten-apple"].is_object());
    }

    #[test]
    fn home_for_unknown_user_returns_none() {
        // Unlikely a user named this exists in /etc/passwd on any host.
        assert!(home_for_user("definitely-not-a-real-user-zzz9999").is_none());
    }

    #[test]
    fn key_bridge_unit_runs_as_root_but_names_the_desktop_user() {
        // The whole point of baking --user into the unit: a root daemon
        // started by systemd has no SUDO_USER to fall back on (thread
        // 560d310b — reading it was the dead path this replaces).
        let unit = render_key_bridge_unit(Path::new("/usr/local/bin/rotten-apple"), "asuramaya");
        assert!(unit.contains("User=root"), "the daemon itself must run as root: {unit}");
        assert!(
            unit.contains("ExecStart=/usr/local/bin/rotten-apple key-bridge --watch --user asuramaya"),
            "the target user must be baked into ExecStart, not read from the environment: {unit}"
        );
        assert!(unit.contains("StandardOutput=journal") && unit.contains("StandardError=journal"),
                "must route through the already-capped journal, not a bespoke log file: {unit}");
        assert!(unit.contains("Restart=always"), "a crashed watcher must come back: {unit}");
    }

    #[test]
    fn input_clone_unit_is_xen_only_and_restarts() {
        let u = render_input_clone_unit(Path::new("/usr/local/bin/rotten-apple"));
        assert!(u.contains("ConditionVirtualization=xen"), "{u}");
        assert!(u.contains("Type=simple") && u.contains("Restart=always")
                && u.contains("RestartSec=2"), "{u}");
        assert!(u.contains("After=network-online.target")
                && u.contains("Wants=network-online.target"), "{u}");
        assert!(u.contains("WantedBy=multi-user.target"), "{u}");
        assert!(u.contains("ExecStart=/usr/local/bin/rotten-apple input-clone --connect 10.42.0.1:7845\n"), "{u}");
    }

    #[test]
    fn firmware_drift_unit_never_blocks_boot_and_is_efi_gated() {
        let unit = render_firmware_drift_unit(Path::new("/usr/local/bin/rotten-apple"));
        assert!(unit.contains("Type=oneshot"), "{unit}");
        assert!(unit.contains("ExecStart=/usr/local/bin/rotten-apple firmware-drift\n"), "{unit}");
        assert!(unit.contains("SuccessExitStatus=0 1 2"), "{unit}");
        // oneshot has no start timeout by default; "never delays boot" must
        // not rest on the check always terminating (Ptah XI, b84226a4).
        assert!(unit.contains("TimeoutStartSec=30"), "{unit}");
        assert!(unit.contains("ConditionPathExists=/sys/firmware/efi"), "{unit}");
        assert!(unit.contains("WantedBy=multi-user.target"), "{unit}");
        assert!(!unit.contains("Before="), "must not order ahead of anything: {unit}");
        assert!(!unit.contains("Requires="), "{unit}");
    }

    #[test]
    fn nvidia_units_skip_only_without_an_nvidia_display_device() {
        let d = render_xen_quiet_dropin();
        assert!(d.contains("[Service]\nExecCondition=/bin/sh -c"), "{d}");
        assert!(d.contains("0x10de") && d.contains("0x03*"), "conditioned on the device: {d}");
        assert!(!d.contains("ConditionVirtualization"),
                "never on the hypervisor: a passed-through dGPU needs the stack: {d}");
        let avail: Vec<String> = ["nvidia-cdi-refresh.service", "nvidia-cdi-refresh.path",
                                  "gdm.service"].iter().map(|s| s.to_string()).collect();
        assert_eq!(present_hardware_units(&avail), vec!["nvidia-cdi-refresh.service"]);
        assert!(present_hardware_units(&[]).is_empty(), "no NVIDIA stack: nothing written");
    }

    #[test]
    fn baseline_recorded_only_when_absent() {
        assert!(should_record_baseline(false));
        assert!(!should_record_baseline(true), "never overwrite an existing baseline");
    }
}
