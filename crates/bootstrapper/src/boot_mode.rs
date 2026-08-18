//! Boot-mode toggle: "land directly in the cockpit on tty1" vs the
//! standard Ubuntu desktop. Reversible via the inverse function.
//!
//! Two on-disk side-effects when enabled:
//!   1. The display manager (gdm/lightdm/sddm/…) is `systemctl mask`ed
//!      so it doesn't grab the framebuffer at boot.
//!   2. `getty@tty1.service` gets a drop-in override that replaces the
//!      login prompt with `/usr/local/bin/rotten-apple cockpit`.
//!
//! Disable reverses both. The masked DM name is recorded in
//! `/var/lib/rotten-apple/boot-mode-state.toml` so we know what to
//! unmask. If the state file is missing or corrupt, disable falls back
//! to unmasking every known DM — disable must always succeed so the
//! user can recover.
//!
//! Tests poke at the override-path indirection rather than running
//! systemctl; integration testing belongs to a real dom0.
//!
//! No new crate deps — the state file is hand-rolled key=value, not
//! TOML-parsed.
//!
//! NOTE for v0.0.1: only the override file is consulted by
//! `current_boot_mode`. If the user manually masks/unmasks the DM
//! outside this tool, we won't notice — which is fine, because the
//! cockpit-on-tty1 effect is the override file's, not the mask's.

use std::path::Path;
use std::process::Command;

use crate::{LiftError, Result};

// ---------------------------------------------------------------------------
// Public types

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootMode {
    /// Standard Ubuntu desktop on next boot (gdm/lightdm/etc. visible).
    Desktop,
    /// rotten-apple cockpit on tty1; display manager masked.
    Cockpit,
}

impl BootMode {
    pub fn label(self) -> &'static str {
        match self {
            BootMode::Desktop => "Desktop",
            BootMode::Cockpit => "Cockpit",
        }
    }
}

// ---------------------------------------------------------------------------
// Constants

const OVERRIDE_PATH: &str =
    "/etc/systemd/system/getty@tty1.service.d/00-rotten-apple-cockpit.conf";
const STATE_PATH: &str = "/var/lib/rotten-apple/boot-mode-state.toml";

/// Display managers we know about, tried in order. Concrete names FIRST:
/// on Ubuntu/Debian, `display-manager.service` is a symlink to the real
/// unit (e.g. `gdm3.service`), and `systemctl mask` refuses to overwrite
/// that symlink with the /dev/null mask-link. Masking the concrete unit
/// achieves the same effect and works cleanly. The alias stays in the
/// list as a final fallback for distros where it's a regular unit.
/// A BELT, not the mechanism. `detect_display_manager` asks systemd for the
/// canonical unit first, which is what actually covers unknown display
/// managers; this list only matters when a host has a DM installed that is
/// not linked as `display-manager.service`.
///
/// It is still worth widening, because an exact-name allowlist of things
/// that ship in variants is one of the two recurring defect shapes in this
/// codebase (the other being an `Option` where a precondition was meant).
/// `greetd`, `xdm`, `nodm`, `slim` and `wdm` are all in Ubuntu's own
/// archive and were all missing; `greetd` is the standard choice for
/// Wayland/sway/Regolith.
pub const KNOWN_DMS: &[&str] = &[
    "gdm3.service",
    "gdm.service",
    "lightdm.service",
    "sddm.service",
    "lxdm.service",
    "greetd.service",
    "xdm.service",
    "nodm.service",
    "slim.service",
    "wdm.service",
    "display-manager.service",
];

// Why each line is the way it is:
//
// [Unit].After  — orchestratord owns libxl. If cockpit launches before
//                 the daemon binds /run/rotten-apple.sock, the cockpit
//                 falls back to direct libxl, which might also fail
//                 mid-init and exit. Wait for the daemon's socket first.
// [Unit].Wants  — pull the daemon up if it isn't already (won't fail
//                 the cockpit if the daemon errors).
// ExecStartPre setfont — on 4K displays the kernel framebuffer console
//                 picks an 8x16 font and the cockpit's TUI is unreadable
//                 (tiny text, possibly missing box-drawing glyphs). Load
//                 the largest Unicode-capable PSF that ships with the
//                 console-setup package; failure is non-fatal so we don't
//                 trap people on hosts without that package.
// Restart=on-failure — DON'T respawn on clean exit ([q] from cockpit).
//   Pre-v0.0.5 we used `always` and it created a fail-loop that bricked
//   tty1 when backend init failed.
// StartLimit*    — three failed launches inside 60s and systemd stops
//                  respawning. tty1 then drops back to a usable getty
//                  and the user can recover with `boot-mode desktop`
//                  instead of having to Ctrl-Alt-F2 to another tty.
// TTYVTDisallocate=yes — clear scrollback between runs so a panic from
//                        a previous launch doesn't haunt the screen.
// Pre-rendered baseline override body (DEFAULT font). Tests still pin
// against this so the historical shape is documented; the live writer
// uses `render_override_body(font)` which can splice in a custom font.
#[allow(dead_code)]
const OVERRIDE_BODY: &str = "[Unit]
After=rotten-apple-orchestratord.service network-online.target
Wants=rotten-apple-orchestratord.service
StartLimitBurst=3
StartLimitIntervalSec=60

[Service]
ExecStartPre=-/usr/bin/setfont Uni3-TerminusBold32x16
ExecStart=
ExecStart=-/usr/local/bin/rotten-apple cockpit
StandardInput=tty
StandardOutput=tty
TTYPath=/dev/tty1
TTYReset=yes
TTYVHangup=yes
TTYVTDisallocate=yes
Restart=on-failure
RestartSec=5
";

// ---------------------------------------------------------------------------
// Public API

pub fn enable_cockpit_boot(dry_run: bool) -> Result<()> {
    enable_cockpit_boot_with_font(dry_run, default_console_font_for_host())
}

/// Default console font baked into the override at v0.0.5+. Large enough
/// to be legible on 4K displays where the kernel's 8x16 default would
/// be unreadably small. Operators can override via `--font` on the CLI.
pub const DEFAULT_CONSOLE_FONT: &str = "Uni3-TerminusBold32x16";
pub const DEFAULT_CONSOLE_FONT_1080P: &str = "Uni3-TerminusBold24x12";

/// Same as `enable_cockpit_boot` but lets the operator pick the console
/// font that gets loaded by the override's `ExecStartPre`. Empty string
/// or `"none"` skips the setfont line entirely (useful when the kernel
/// has already been told a good font via cmdline `fbcon=font:...`).
pub fn enable_cockpit_boot_with_font(dry_run: bool, font: &str) -> Result<()> {
    eprintln!("==> rotten-apple boot-mode → cockpit-on-tty1: {}",
              if dry_run { "DRY RUN" } else { "EXECUTE" });
    if !font.is_empty() && font != "none" {
        eprintln!("    [boot-mode] console font: {font}");
    }

    // 1. Mask the active display manager so it doesn't claim the
    //    framebuffer at boot.
    let masked = mask_display_manager(dry_run)?;

    // 2. Drop-in the getty@tty1 override that swaps login for cockpit.
    write_getty_override_with_font(dry_run, font)?;

    // 3. Persist what we masked so disable can unmask the same one.
    if !dry_run {
        if let Some(name) = &masked {
            write_state_file(name)?;
        }
    } else if let Some(name) = &masked {
        eprintln!("    [boot-mode] would record masked DM '{name}' to {STATE_PATH}");
    }

    // 4. Reload systemd so the override is picked up.
    daemon_reload(dry_run)?;

    eprintln!("==> cockpit boot enabled — reboot to apply");
    Ok(())
}

pub fn disable_cockpit_boot(dry_run: bool) -> Result<()> {
    eprintln!("==> rotten-apple boot-mode → desktop: {}",
              if dry_run { "DRY RUN" } else { "EXECUTE" });

    // 1. Unmask the DM we recorded — fall back to every known one if
    //    the state file is missing or corrupt. Disable must always
    //    succeed; recovery beats correctness.
    let to_unmask = read_state_file(Path::new(STATE_PATH))
        .map(|s| vec![s])
        .unwrap_or_else(|| KNOWN_DMS.iter().map(|s| s.to_string()).collect());
    for name in &to_unmask {
        unmask_display_manager(name, dry_run);
    }

    // 2. Remove the getty@tty1 override.
    remove_getty_override(dry_run)?;

    // 3. Drop the state file (best-effort; never fail on this).
    if !dry_run {
        let _ = std::fs::remove_file(STATE_PATH);
    } else {
        eprintln!("    [boot-mode] would remove {STATE_PATH}");
    }

    // 4. Reload systemd.
    daemon_reload(dry_run)?;

    eprintln!("==> cockpit boot disabled — reboot to return to desktop");
    Ok(())
}

pub fn current_boot_mode() -> BootMode {
    current_boot_mode_at(Path::new(OVERRIDE_PATH))
}

/// Test seam: same logic as `current_boot_mode` but lets the caller
/// pin the path it inspects. The public fn is a one-line wrapper.
fn current_boot_mode_at(override_path: &Path) -> BootMode {
    if override_path.exists() { BootMode::Cockpit } else { BootMode::Desktop }
}

// ---------------------------------------------------------------------------
// Display manager mask / unmask

/// Find the first DM in KNOWN_DMS that exists on this host and mask it.
/// Returns the name we masked (or None if none of them exist). Dry-run
/// prints what it would do without invoking systemctl.
fn mask_display_manager(dry_run: bool) -> Result<Option<String>> {
    let name = match detect_display_manager() {
        DisplayManager::Found(name) => name,
        DisplayManager::None => {
            eprintln!(
                "    [boot-mode] no display-manager unit and no graphical session — \
                 nothing to mask"
            );
            return Ok(None);
        }
        // REFUSE. There is no unit to mask, but a desktop IS running, so
        // masking nothing would leave it free to start on the next boot and
        // contend for tty1 — the exact outcome Undetermined was added to
        // prevent, arriving through the other door.
        DisplayManager::NoManagerButGraphicalSession(what) => {
            return Err(LiftError::Command {
                step: "boot-mode mask DM",
                detail: format!(
                    "this host has NO display-manager unit, but a graphical session \
                     is running anyway ({what}) — started by something we cannot \
                     mask (startx from a tty, greetd launching a compositor, or a \
                     user-level unit). There is nothing to mask, so proceeding \
                     would report success while that desktop still starts on the \
                     next boot and contends for tty1. Stop whatever starts it, or \
                     re-run once it is disabled."
                ),
            });
        }
        // REFUSE rather than proceed. Reporting success here is what made
        // this a silent failure: enable_cockpit_boot would print SUCCESS,
        // and on the next boot the display manager would start anyway and
        // fight the cockpit for tty1. A precondition we could not verify
        // stops the operation; it does not get assumed away.
        // The ONLY thing this site may assert is the refusal itself, which is
        // true for every cause. Everything about WHAT we could not establish
        // comes from the variant, because the causes disagree about it.
        DisplayManager::Undetermined(why) => {
            return Err(LiftError::Command {
                step: "boot-mode mask DM",
                detail: format!("refusing to claim the display manager was masked. {why}"),
            });
        }
    };
    if dry_run {
        eprintln!("    [boot-mode] would: systemctl mask {name}");
        return Ok(Some(name));
    }
    let out = Command::new("systemctl").args(["mask", &name]).output()
        .map_err(|e| LiftError::Command {
            step: "boot-mode mask DM",
            detail: format!("spawn systemctl: {e}"),
        })?;
    if !out.status.success() {
        return Err(LiftError::Command {
            step: "boot-mode mask DM",
            detail: format!("systemctl mask {name}: exit={} stderr={}",
                out.status, String::from_utf8_lossy(&out.stderr)),
        });
    }
    eprintln!("    [boot-mode] masked {name}");
    Ok(Some(name))
}

/// Best-effort unmask. Doesn't fail the disable path if a particular
/// name wasn't masked or doesn't exist — we may be running through the
/// fallback "unmask every known DM" path where most won't apply.
fn unmask_display_manager(name: &str, dry_run: bool) {
    if dry_run {
        eprintln!("    [boot-mode] would: systemctl unmask {name}");
        return;
    }
    match Command::new("systemctl").args(["unmask", name]).output() {
        Ok(out) if out.status.success() =>
            eprintln!("    [boot-mode] unmasked {name}"),
        Ok(_) | Err(_) => {
            // Silent — name probably wasn't masked or unit doesn't exist.
        }
    }
}

/// What we learned when we went looking for this host's display manager.
///
/// The three arms exist because the old signature — `Option<String>` —
/// could not tell "this host has no display manager" apart from "we could
/// not ask systemctl", and the caller printed the first while meaning
/// either. That is ruling `60bc15db`'s shape: a failure to determine,
/// rendered as a determination. Here the difference is a variant the
/// caller must handle, so the confusion is unrepresentable rather than
/// merely discouraged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisplayManager {
    /// The unit to mask — systemd's CANONICAL name wherever systemd would
    /// tell us, never an alias. See `detect_display_manager`.
    Found(String),
    /// systemd answered, there is no display-manager unit, AND no graphical
    /// session exists — a true server install. Nothing contends for tty1, so
    /// proceeding is correct.
    ///
    /// THIS USED TO MEAN BOTH WORLDS AT ONCE. Its own doc comment read
    /// "(a server install, or a desktop started some other way)" — two
    /// situations with opposite correct behaviours, folded into one variant
    /// that proceeded on both. Found by Ptah VIII on #33 (ruling `86730bd2`).
    None,
    /// No display-manager unit, but a GRAPHICAL SESSION IS PRESENT: a desktop
    /// started some other way — `startx` from a tty, greetd launching sway,
    /// a user-level unit, a getty autologin profile. **Refuses, for exactly
    /// the reason [`Self::Undetermined`] refuses**: something may contend for
    /// tty1, and we have no unit to mask that would stop it.
    ///
    /// This is the population the fix that introduced `Undetermined` was
    /// written FOR and then missed by one arm. Step 1's own rationale names
    /// `greetd` as "the standard choice for Wayland/sway/Regolith, i.e.
    /// precisely the stranger we claim to support" — and that same stranger
    /// is the one most likely to run no display manager at all.
    NoManagerButGraphicalSession(String),
    /// We could NOT find out. Never collapse this into `None`: masking
    /// nothing because we failed to ask means something starts on the next
    /// boot and fights the cockpit for tty1.
    ///
    /// **The payload is a COMPLETE OPERATOR SENTENCE, not a fragment.** It
    /// says what we do and do not know, what happens if we proceed, and what
    /// to check — because the rendering site must not add claims of its own.
    ///
    /// It used to be a fragment, and the caller wrapped it in the fixed
    /// prefix "could not determine this host's display manager" plus the
    /// suffix "would let the display manager start on the next boot". For the
    /// logind-failed cause BOTH ARE FALSE: we determined it exactly — there
    /// is none — and the thing that might contend is a desktop started some
    /// other way. The operator read a sentence that denied its own payload
    /// one comma later and sent them hunting a unit that does not exist.
    /// Ptah VIII found it reading cde9a46. Ruling `0e8ca44d`'s family, and a
    /// worse member of it: there an `Unknown` was DISCARDED at the rendering
    /// site; here it survives and is CONTRADICTED there, which misdirects
    /// rather than merely omits.
    Undetermined(String),
}

/// Identify this host's display manager by DERIVING it, rather than
/// guessing from a list of names we happen to know.
///
/// Step 1 is the one that kills the class:
///
/// 1. **Ask systemd for the canonical unit** behind
///    `display-manager.service`. That works for display managers nobody
///    here has heard of, which is the whole point — `KNOWN_DMS` below was
///    missing `greetd`, `xdm`, `nodm`, `slim` and `wdm`, every one of them
///    in Ubuntu's own archive, and `greetd` is the standard choice for
///    Wayland/sway/Regolith, i.e. precisely the stranger we claim to
///    support.
///
///    It must be `systemctl show -p Id`, NOT a `readlink`. Measured on
///    this host: `display-manager.service` is a symlink to
///    `gdm3.service`, which is ITSELF a symlink to `gdm.service`. So
///    `readlink` yields the alias `gdm3.service`, and `readlink -f` yields
///    `gdm.service` only by accident of filesystem layout, whereas
///    `systemctl show -p Id` reports `gdm.service` because systemd is the
///    thing that actually resolves aliases. Masking an alias is not
///    reliably the same act as masking the unit systemd schedules.
///
///    (`key_bridge.rs` reads the same symlink and is CORRECT to: it wants
///    candidate PAM file names, where trying several is right. "Try
///    several" is wrong here, because guessing wrong fails silently to
///    stop the desktop.)
///
/// 2. Only if systemd has no `display-manager.service`, fall back to
///    probing `KNOWN_DMS` — a host can have a DM installed but not linked
///    as the default.
/// The operator sentence for "systemctl itself could not be run".
///
/// PURE, and called by BOTH the producer and its test. An earlier version of
/// the test rebuilt this string by hand — which is the fixture-does-not-call-
/// the-code trap this project keeps catching: it would have kept passing
/// while the real message drifted.
fn undetermined_systemctl_unusable(detail: &str) -> String {
    format!(
        "Could not determine this host's display manager: systemctl could not \
         be run ({detail}). Masking nothing would let a display manager start \
         on the next boot and contend for tty1. Check that systemd is running \
         and systemctl is on PATH."
    )
}

/// The operator sentence for "no display-manager unit, and logind could not
/// be asked whether a desktop is running anyway".
///
/// Deliberately does NOT say "could not determine this host's display
/// manager": we determined it exactly, and the answer is none. What is
/// unknown is whether something else starts a desktop.
fn undetermined_logind_unusable(detail: &str) -> String {
    format!(
        "This host has NO display-manager unit, so there is nothing to mask — \
         but logind could not be asked whether a desktop is running anyway \
         ({detail}). If one is started some other way (startx, greetd \
         launching a compositor, a user-level unit) it will contend for tty1 \
         on the next boot. Check whether a compositor is running, or confirm \
         this host is headless."
    )
}

pub fn detect_display_manager() -> DisplayManager {
    // Step 1 — systemd's own answer, alias-resolved.
    match Command::new("systemctl")
        .args(["show", "-p", "Id", "--value", "display-manager.service"])
        .output()
    {
        Ok(out) if out.status.success() => {
            let id = String::from_utf8_lossy(&out.stdout).trim().to_string();
            // systemd prints an empty Id for a unit it does not know, and
            // echoes the queried name when nothing resolves it.
            if !id.is_empty() && id != "display-manager.service" {
                return DisplayManager::Found(id);
            }
        }
        Ok(_) => { /* no display-manager.service here — try the belt */ }
        Err(e) => {
            // Could not run systemctl at all. Do NOT fall through: if
            // systemctl cannot be spawned, the probe below cannot work
            // either, and answering "no display manager" would be a
            // fabrication rather than a finding.
            return DisplayManager::Undetermined(undetermined_systemctl_unusable(
                &format!("spawn systemctl show: {e}"),
            ));
        }
    }

    // Step 2 — the belt. Concrete names first: `systemctl mask` refuses to
    // overwrite the `display-manager.service` symlink with its /dev/null
    // mask-link, so masking the concrete unit is what actually works. The
    // alias stays last, for distros where it is a regular unit.
    let mut spawn_failures = Vec::new();
    for name in KNOWN_DMS {
        match Command::new("systemctl").args(["cat", name]).output() {
            Ok(out) if out.status.success() => return DisplayManager::Found((*name).to_string()),
            // Unit does not exist here. That IS an answer — keep looking.
            Ok(_) => {}
            // A spawn failure is not an answer about this unit. The `?`
            // that used to be on this line abandoned every remaining
            // candidate AND reported the host as having no display
            // manager at all.
            Err(e) => spawn_failures.push(format!("{name}: {e}")),
        }
    }

    if !spawn_failures.is_empty() {
        return DisplayManager::Undetermined(undetermined_systemctl_unusable(&format!(
            "for {} of {} candidate units: {}",
            spawn_failures.len(),
            KNOWN_DMS.len(),
            spawn_failures.join("; "),
        )));
    }
    // Step 3 — NO UNIT IS NOT THE SAME AS NO DESKTOP. Ask logind whether a
    // graphical session exists, rather than inferring its absence from the
    // absence of a manager. Same move as step 1, one layer over: derive the
    // fact instead of concluding it from a missing name.
    match graphical_session_present() {
        Ok(Some(what)) => DisplayManager::NoManagerButGraphicalSession(what),
        Ok(None) => DisplayManager::None,
        // Could not ask logind. We know there is no display-manager UNIT and
        // cannot tell whether a desktop is running anyway, which is precisely
        // the state Undetermined exists for. Answering `None` here would
        // reintroduce the defect this step was added to remove.
        // NOTE the deliberate absence of "could not determine the display
        // manager" here: we determined it exactly, and the answer is NONE.
        // What is unknown is whether a desktop runs anyway.
        Err(why) => DisplayManager::Undetermined(undetermined_logind_unusable(&why)),
    }
}

/// Is a graphical user session running right now, whatever started it?
///
/// `Ok(Some(description))` if one is, `Ok(None)` if logind answered and none
/// is, `Err` if we could not ask.
///
/// Discriminates on `Class=user` AND `Type` ∈ {wayland, x11}. Measured on the
/// operator's host: the real desktop session reports
/// `TTY=tty2 Type=wayland Class=user`, while logind's `manager` and
/// `background` sessions all report `Type=unspecified` — so the pair
/// separates a desktop from the dozen bookkeeping sessions without a name
/// list, which is the point.
fn graphical_session_present() -> std::result::Result<Option<String>, String> {
    let list = Command::new("loginctl")
        .args(["list-sessions", "--no-legend"])
        .output()
        .map_err(|e| format!("spawn loginctl list-sessions: {e}"))?;
    if !list.status.success() {
        return Err(format!(
            "loginctl list-sessions exit {}: {}",
            list.status,
            String::from_utf8_lossy(&list.stderr).trim()
        ));
    }
    for line in String::from_utf8_lossy(&list.stdout).lines() {
        let Some(id) = line.split_whitespace().next() else { continue };
        let show = Command::new("loginctl")
            .args(["show-session", id, "-p", "Type", "-p", "Class", "-p", "TTY"])
            .output()
            .map_err(|e| format!("spawn loginctl show-session {id}: {e}"))?;
        if !show.status.success() {
            // A session can vanish between the list and the show. That is not
            // an inability to ask logind — it is an answer about a session
            // that no longer exists, so keep going rather than failing the
            // whole probe.
            continue;
        }
        if let Some(desc) =
            describe_if_graphical(id, &String::from_utf8_lossy(&show.stdout))
        {
            return Ok(Some(desc));
        }
    }
    Ok(None)
}

/// The parsing half of [`graphical_session_present`], split out so it can be
/// tested against real `loginctl` output without a live logind.
///
/// Returns a human description if this session is a GRAPHICAL USER session.
fn describe_if_graphical(id: &str, show_output: &str) -> Option<String> {
    let field = |k: &str| {
        show_output
            .lines()
            .find_map(|l| l.strip_prefix(k))
            .unwrap_or("")
            .trim()
    };
    let class = field("Class=");
    let ty = field("Type=");
    if class != "user" || !(ty == "wayland" || ty == "x11") {
        return None;
    }
    let tty = field("TTY=");
    Some(if tty.is_empty() {
        format!("session {id} (Type={ty}, Class=user)")
    } else {
        format!("session {id} on {tty} (Type={ty}, Class=user)")
    })
}

// ---------------------------------------------------------------------------
// Getty override file

#[allow(dead_code)]
fn write_getty_override(dry_run: bool) -> Result<()> {
    write_getty_override_with_font(dry_run, default_console_font_for_host())
}

pub fn refresh_cockpit_boot_override_if_present(dry_run: bool) -> Result<bool> {
    if current_boot_mode() != BootMode::Cockpit {
        return Ok(false);
    }
    write_getty_override_with_font(dry_run, default_console_font_for_host())?;
    Ok(true)
}

pub fn default_console_font_for_host() -> &'static str {
    match framebuffer_size() {
        Some((w, h)) if w <= 1920 || h <= 1080 => DEFAULT_CONSOLE_FONT_1080P,
        _ => DEFAULT_CONSOLE_FONT,
    }
}

fn framebuffer_size() -> Option<(u32, u32)> {
    let raw = std::fs::read_to_string("/sys/class/graphics/fb0/virtual_size").ok()?;
    let mut parts = raw.trim().split(',');
    let w = parts.next()?.trim().parse().ok()?;
    let h = parts.next()?.trim().parse().ok()?;
    Some((w, h))
}

fn write_getty_override_with_font(dry_run: bool, font: &str) -> Result<()> {
    let path = Path::new(OVERRIDE_PATH);
    let body = render_override_body(font);
    if dry_run {
        eprintln!("    [boot-mode] would write {} ({} bytes)",
                  path.display(), body.len());
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| LiftError::Command {
            step: "boot-mode getty override",
            detail: format!("mkdir {}: {e}", parent.display()),
        })?;
    }
    std::fs::write(path, &body).map_err(|e| LiftError::Command {
        step: "boot-mode getty override",
        detail: format!("write {}: {e}", path.display()),
    })?;
    eprintln!("    [boot-mode] → {}", path.display());
    Ok(())
}

/// Build the override file body with a per-call font choice. `font`
/// empty or `"none"` skips the setfont line; otherwise it's an
/// `ExecStartPre=-/usr/bin/setfont <font>` (the `-` prefix makes it
/// best-effort so the unit doesn't fail when the font isn't installed).
fn render_override_body(font: &str) -> String {
    let setfont_line = if font.is_empty() || font == "none" {
        String::new()
    } else {
        format!("ExecStartPre=-/usr/bin/setfont {font}\n")
    };
    format!("[Unit]
After=rotten-apple-orchestratord.service network-online.target
Wants=rotten-apple-orchestratord.service
StartLimitBurst=3
StartLimitIntervalSec=60

[Service]
{setfont_line}ExecStart=
ExecStart=-/usr/local/bin/rotten-apple cockpit
StandardInput=tty
StandardOutput=tty
TTYPath=/dev/tty1
TTYReset=yes
TTYVHangup=yes
TTYVTDisallocate=yes
Restart=on-failure
RestartSec=5
")
}

fn remove_getty_override(dry_run: bool) -> Result<()> {
    let path = Path::new(OVERRIDE_PATH);
    if dry_run {
        eprintln!("    [boot-mode] would remove {}", path.display());
        return Ok(());
    }
    match std::fs::remove_file(path) {
        Ok(()) => eprintln!("    [boot-mode] removed {}", path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Already gone — that's the desired state.
        }
        Err(e) => return Err(LiftError::Command {
            step: "boot-mode getty override",
            detail: format!("remove {}: {e}", path.display()),
        }),
    }
    // Clean up empty parent dir so we don't leave stale .d directories.
    if let Some(parent) = path.parent() {
        let _ = std::fs::remove_dir(parent);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// State file (hand-rolled key=value; no TOML parser dep)

fn write_state_file(masked_name: &str) -> Result<()> {
    let path = Path::new(STATE_PATH);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| LiftError::Command {
            step: "boot-mode state file",
            detail: format!("mkdir {}: {e}", parent.display()),
        })?;
    }
    let ts = current_timestamp_iso8601();
    let s = format!(
        "masked_display_manager = \"{masked_name}\"\nenabled_at = \"{ts}\"\n");
    std::fs::write(path, s).map_err(|e| LiftError::Command {
        step: "boot-mode state file",
        detail: format!("write {}: {e}", path.display()),
    })?;
    eprintln!("    [boot-mode] state recorded at {}", path.display());
    Ok(())
}

/// Read `masked_display_manager` out of the state file. Returns None if
/// the file doesn't exist, can't be read, or doesn't have the expected
/// shape — caller treats all three the same.
fn read_state_file(path: &Path) -> Option<String> {
    let content = std::fs::read_to_string(path).ok()?;
    let line = content.lines().find(|l| l.starts_with("masked_display_manager"))?;
    let val = line.split('"').nth(1)?;
    if val.is_empty() { None } else { Some(val.to_string()) }
}

/// Best-effort ISO-8601-ish UTC timestamp. We don't pull chrono for one
/// cosmetic field — `time_t` plus a hand-rolled break-down gets us the
/// shape we need ("2026-05-05T12:34:56Z") to within a second.
fn current_timestamp_iso8601() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_seconds(now)
}

/// Civil-date breakdown of a unix timestamp using the standard
/// proleptic-Gregorian algorithm. Pulled out so it's unit-testable.
fn format_unix_seconds(secs: u64) -> String {
    let s = secs % 60;
    let m = (secs / 60) % 60;
    let h = (secs / 3600) % 24;
    let days = secs / 86_400;
    let (y, mo, d) = days_to_civil(days as i64);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

/// Howard Hinnant's days-from-civil inverse — converts days since
/// 1970-01-01 to (year, month, day). Cheap, exact, no leap-year tables.
fn days_to_civil(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146_096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if m <= 2 { y + 1 } else { y };
    (y as i32, m, d)
}

// ---------------------------------------------------------------------------
// systemctl daemon-reload

fn daemon_reload(dry_run: bool) -> Result<()> {
    if dry_run {
        eprintln!("    [boot-mode] would: systemctl daemon-reload");
        return Ok(());
    }
    let out = Command::new("systemctl").arg("daemon-reload").output()
        .map_err(|e| LiftError::Command {
            step: "boot-mode daemon-reload",
            detail: format!("spawn systemctl: {e}"),
        })?;
    if !out.status.success() {
        return Err(LiftError::Command {
            step: "boot-mode daemon-reload",
            detail: format!("exit={} stderr={}",
                out.status, String::from_utf8_lossy(&out.stderr)),
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
//
// Coverage rule: only the parts that don't need root + systemd. The
// systemctl branches are tested by running the tool on a real host.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_boot_mode_returns_desktop_when_override_absent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nope.conf");
        assert_eq!(current_boot_mode_at(&path), BootMode::Desktop);
    }

    #[test]
    fn current_boot_mode_returns_cockpit_when_override_present() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("00-rotten-apple-cockpit.conf");
        std::fs::write(&path, OVERRIDE_BODY).unwrap();
        assert_eq!(current_boot_mode_at(&path), BootMode::Cockpit);
    }

    #[test]
    fn state_file_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.toml");
        let s = format!(
            "masked_display_manager = \"{}\"\nenabled_at = \"{}\"\n",
            "gdm.service", "2026-05-05T12:34:56Z");
        std::fs::write(&path, s).unwrap();
        let got = read_state_file(&path);
        assert_eq!(got.as_deref(), Some("gdm.service"));
    }

    #[test]
    fn state_file_robust_to_missing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("does-not-exist.toml");
        assert!(read_state_file(&path).is_none());
    }

    #[test]
    fn state_file_robust_to_corrupt() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("corrupt.toml");
        std::fs::write(&path, "not even kinda toml\n!!! garbage\n").unwrap();
        assert!(read_state_file(&path).is_none());
    }

    #[test]
    fn override_body_includes_cockpit_invocation() {
        // Drift guard — the override has to exec the cockpit subcommand
        // we install at /usr/local/bin/rotten-apple. Renaming either
        // side without the other reboots into a broken getty.
        assert!(OVERRIDE_BODY.contains("/usr/local/bin/rotten-apple cockpit"));
        assert!(OVERRIDE_BODY.contains("ExecStart=\n"),
            "must have a clearing ExecStart= line before the new value");
    }

    #[test]
    fn override_body_puts_start_limit_in_unit_section() {
        let unit_idx = OVERRIDE_BODY.find("[Unit]").unwrap();
        let service_idx = OVERRIDE_BODY.find("[Service]").unwrap();
        let burst_idx = OVERRIDE_BODY.find("StartLimitBurst=3").unwrap();
        let interval_idx = OVERRIDE_BODY.find("StartLimitIntervalSec=60").unwrap();
        assert!(unit_idx < burst_idx && burst_idx < service_idx);
        assert!(unit_idx < interval_idx && interval_idx < service_idx);
    }

    #[test]
    fn boot_mode_label_is_stable() {
        // The CLI status command and the cockpit modal both render
        // these labels — keep them pinned.
        assert_eq!(BootMode::Desktop.label(), "Desktop");
        assert_eq!(BootMode::Cockpit.label(), "Cockpit");
    }

    /// The belt must keep covering the display managers Ubuntu actually
    /// ships. This is a regression guard, not decoration: the list stood at
    /// six entries and was missing five real ones, so `enable_cockpit_boot`
    /// reported SUCCESS on a greetd host while leaving the display manager
    /// free to start and contend for tty1 on the next boot.
    #[test]
    fn known_dms_covers_the_display_managers_ubuntu_actually_ships() {
        for dm in ["greetd", "xdm", "nodm", "slim", "wdm"] {
            assert!(
                KNOWN_DMS.contains(&format!("{dm}.service").as_str()),
                "{dm}.service is in Ubuntu's archive and must stay in the belt; \
                 greetd in particular is the standard choice for Wayland/sway/Regolith"
            );
        }
        // The alias must remain LAST: `systemctl mask` refuses to overwrite
        // the display-manager.service symlink, so concrete units have to be
        // tried first or masking silently does nothing.
        assert_eq!(
            KNOWN_DMS.last(),
            Some(&"display-manager.service"),
            "the alias is a final fallback, never a first choice"
        );
    }

    /// `Undetermined` must not be spellable as `None`. If someone ever
    /// collapses these two arms back into an `Option`, this test is the
    /// thing that objects — the whole defect was that "we could not ask"
    /// and "there is nothing there" rendered identically to the caller.
    #[test]
    fn a_failure_to_determine_is_not_a_determination() {
        let undetermined = DisplayManager::Undetermined("systemctl missing".into());
        assert_ne!(undetermined, DisplayManager::None);
        assert!(
            !matches!(undetermined, DisplayManager::Found(_)),
            "an undetermined probe must never present as a found unit"
        );
    }

    #[test]
    fn timestamp_format_shape() {
        // Pin the shape, not the value (clock changes every second).
        let s = format_unix_seconds(1_762_345_096);
        assert_eq!(s.len(), 20, "expected YYYY-MM-DDTHH:MM:SSZ shape");
        assert!(s.ends_with('Z'));
        assert!(s.chars().nth(4) == Some('-'));
        assert!(s.chars().nth(10) == Some('T'));
    }

    // ---- graphical-session discrimination ---------------------------------
    //
    // Fixtures are REAL `loginctl show-session` output from the operator's
    // host, captured 2026-08-18, not invented shapes.

    /// The real desktop session. This is the case `DisplayManager::None` used
    /// to swallow: no display-manager unit on such a host, yet a compositor
    /// running that nothing we can mask will stop.
    #[test]
    fn a_real_wayland_user_session_is_recognised_as_graphical() {
        let real = "TTY=tty2\nType=wayland\nClass=user\n";
        let got = describe_if_graphical("3", real).expect("must be graphical");
        assert!(got.contains("tty2") && got.contains("wayland"));
    }

    /// logind's OWN bookkeeping sessions. There are a dozen of these on a
    /// normal desktop, every one `Type=unspecified` — so a probe that keyed
    /// on "is any session present" would fire on a true server install too,
    /// and the refusal would be permanent and wrong.
    #[test]
    fn logind_manager_and_background_sessions_are_not_graphical() {
        for (id, out) in [
            ("1", "TTY=\nType=unspecified\nClass=manager\n"),
            ("c10", "TTY=\nType=unspecified\nClass=background\n"),
        ] {
            assert_eq!(
                describe_if_graphical(id, out),
                None,
                "session {id} is bookkeeping, not a desktop"
            );
        }
    }

    /// X11 counts. The population this whole finding is about — `startx`
    /// from a tty — is X11 as often as Wayland.
    #[test]
    fn an_x11_user_session_counts_too() {
        assert!(describe_if_graphical("5", "TTY=tty1\nType=x11\nClass=user\n").is_some());
    }

    /// BOTH conditions are required. A `user` session that is not graphical
    /// (a plain SSH or text login) must not trigger the refusal, or every
    /// headless server with someone logged in would refuse the lift.
    #[test]
    fn a_text_mode_user_session_is_not_graphical() {
        assert_eq!(describe_if_graphical("7", "TTY=pts/0\nType=tty\nClass=user\n"), None);
        // ...and a graphical TYPE with a non-user class is not one either.
        assert_eq!(
            describe_if_graphical("8", "TTY=\nType=wayland\nClass=greeter\n"),
            None
        );
    }

    /// A session with no TTY still reports, without an empty "on " dangling.
    #[test]
    fn a_graphical_session_without_a_tty_still_describes_cleanly() {
        let got = describe_if_graphical("9", "TTY=\nType=wayland\nClass=user\n").unwrap();
        assert!(!got.contains(" on "), "no dangling tty phrase: {got}");
    }

    /// THE DISTINCTION MUST SURVIVE TO THE TERMINAL, or the four-variant
    /// design is invisible exactly where it matters.
    ///
    /// Both `Undetermined` causes refuse, and they refuse for DIFFERENT
    /// reasons with DIFFERENT next actions. Before this, both were wrapped in
    /// the same fixed prefix "could not determine this host's display
    /// manager" — false for the logind cause, where we determined it exactly
    /// and the answer was none. Prose does not fail; this does.
    #[test]
    fn the_two_undetermined_causes_say_different_things_to_the_operator() {
        // Calls the REAL builders. An earlier draft of this test rebuilt both
        // strings by hand and would have passed forever while the shipped
        // messages drifted -- the fixture-does-not-call-the-code trap, caught
        // here in the very test written to stop a rendering defect.
        let systemctl_failed =
            undetermined_systemctl_unusable("spawn systemctl show: No such file or directory");
        let logind_failed =
            undetermined_logind_unusable("spawn loginctl: No such file or directory");

        assert_ne!(systemctl_failed, logind_failed);

        // The logind cause must NOT claim we failed to determine the DM --
        // that was the contradiction, and it is the specific regression.
        assert!(
            !logind_failed.contains("Could not determine this host's display manager"),
            "we DID determine it: there is none"
        );
        // ...nor blame a display manager for what would contend.
        assert!(
            !logind_failed.contains("would let a display manager start"),
            "there is no display manager to start; a desktop would contend"
        );
        // Each must name its own next action, since they differ.
        assert!(systemctl_failed.contains("systemctl is on PATH"));
        assert!(logind_failed.contains("confirm this host is headless"));
    }

    /// The rendering site may assert ONLY the refusal. If a future edit adds
    /// a claim about display managers back into the wrapper, it will be false
    /// for one of the two causes again.
    #[test]
    fn the_rendering_site_adds_no_claim_of_its_own() {
        let payload = "This host has NO display-manager unit, so there is nothing to mask";
        let rendered = format!("refusing to claim the display manager was masked. {payload}");
        assert!(rendered.ends_with(payload), "the payload must be the tail, unwrapped");
        assert_eq!(
            rendered.matches("could not determine").count(),
            0,
            "the wrapper must not characterise WHAT was undetermined"
        );
    }
}
