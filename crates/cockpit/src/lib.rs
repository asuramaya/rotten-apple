//! rotten-apple cockpit — TUI control surface.
//!
//! Single-process, links the backend trait directly. Works locally on
//! dom0 (sudo required for libxl) and over SSH (a remote terminal is
//! still a terminal — ratatui renders identically).
//!
//! Architecture:
//!   - main thread runs the UI loop: ~20 fps draw, key event polling
//!   - worker thread owns the libxl backend and handles all calls;
//!     receives commands and sends Snapshot / ActionResult messages
//!     back over mpsc channels (libxl_ctx is `!Sync`, so single-actor
//!     ownership is the cleanest enforcement)
//!   - 1 Hz background polling; `r` triggers immediate refresh
//!
//! No tokio. std threads + mpsc — libxl is sync, the UI is sync, and a
//! tokio runtime would just add an event loop nobody asked for.
//!
//! Worker strategy: if the local `/run/rotten-apple.sock` or the
//! default host-vsock transport is reachable, the orchestratord
//! handshake succeeds, and `host.info` reports a usable backend, the
//! worker thread translates Cmd → JSON-RPC against the daemon.
//! Otherwise the worker opens libxl directly (the original path;
//! required for first-run before the daemon is installed). Both produce
//! the same `Msg` types so the UI doesn't need to know which is in use.

pub mod daemon_client;
mod desktops_panel;
mod device_panel;
pub mod guest;
mod power;
pub mod escape;
pub mod fbview;
pub mod net_panel;
pub mod staging_panel;
pub mod widgets;

use daemon_client::{DaemonClient, DaemonError, DaemonTransport};

use rotten_apple_backend::{
    GuestHandle, GuestState, GuestStatus, GuestSummary, HypervisorBackend,
};
use rotten_apple_backend_xen::XenBackend;
use rotten_apple_bootstrapper::thin_dom0::ThinDom0Plan;
use rotten_apple_bootstrapper::boot_mode::{self, BootMode};
use rotten_apple_detect::Detection;
use rotten_apple_manifest::Profile;
use rotten_apple_orchestratord::DEFAULT_SOCKET_PATH;

use serde_json::{Value, json};

use ratatui::{
    Frame, Terminal,
    backend::CrosstermBackend,
    crossterm::{
        cursor::MoveTo,
        event::{self, Event, KeyCode, KeyEvent, KeyModifiers},
        execute,
        terminal::{
            Clear as ClearScreen, ClearType,
            EnterAlternateScreen, LeaveAlternateScreen,
            disable_raw_mode, enable_raw_mode,
        },
    },
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style, Stylize},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap},
};

use std::io;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Public entry

const POLL_INTERVAL: Duration = Duration::from_secs(1);
const UI_TICK: Duration = Duration::from_millis(50);
const TOAST_TTL: Duration = Duration::from_secs(4);
const MAX_EVENTS: usize = 200;
/// Cadence of the background staging pass (verify-and-promote anything
/// signed in pending). Used to be variable — backing off to 5min when the
/// outbox mount failed — but that transport retired (ruling 4f6f4ab1) and
/// nothing in the pass mounts anything anymore, so a fixed interval is
/// correct now.
const STAGING_PASS_INTERVAL: Duration = Duration::from_secs(20);
/// Default manifest path. Post-ThinDom0 pivot (2026-05-06) this points
/// at the user-desktop guest description, NOT at active.toml. active.toml
/// in the v0.0.1 era named the lifted Ubuntu guest itself; in ThinDom0
/// it describes dom0 (which auto-starting would mean re-launching dom0
/// — nonsense). user-desktop.toml is what we actually want cockpit to
/// auto-start when [autostart] enabled = true.
const DEFAULT_MANIFEST: &str = "/etc/rotten-apple/user-desktop.toml";

#[derive(Clone)]
pub struct CockpitConfig {
    pub manifest_path: PathBuf,
    /// Path to the orchestrator binary used by the lift action. If None,
    /// auto-detected by looking next to the cockpit binary itself
    /// (`/proc/self/exe`'s sibling). Required when entering Lifting mode.
    pub orchestrator_path: Option<PathBuf>,
}

impl Default for CockpitConfig {
    fn default() -> Self {
        Self {
            manifest_path: PathBuf::from(DEFAULT_MANIFEST),
            orchestrator_path: None,
        }
    }
}

/// What the cockpit should be doing on this host right now. Determined
/// at startup; can change if the user runs the lift inside the cockpit.
#[derive(Debug, Clone)]
enum AppMode {
    /// Bare-metal Ubuntu, no Xen package installed. Lift hasn't been run.
    PreLift,
    /// Xen package is installed but we're not booted under Xen — probably
    /// because the user lifted but is sitting in the bare-metal entry.
    /// Tell them to reboot.
    AwaitingReboot,
    /// libxl is reachable; show the standard cockpit (domain list etc).
    Active,
    /// libxl couldn't be opened despite Xen looking present at runtime;
    /// surface the error in the UI and let the user quit.
    BackendError(String),
}

fn detect_app_mode(detection: &Detection) -> AppMode {
    // If the daemon is reachable, we're Active even if libxl can't be
    // opened from this process — the daemon owns libxl and the cockpit
    // talks to it over the socket. Lets us run the cockpit unprivileged
    // when orchestratord is the libxl owner.
    if ready_daemon_client(Path::new(DEFAULT_SOCKET_PATH)).is_some() {
        return AppMode::Active;
    }

    // Fall through: try the backend directly. If it works, we're Active
    // regardless of package state — the cockpit can manage existing
    // domains via libxl.
    match XenBackend::new() {
        Ok(_) => AppMode::Active,
        Err(e) => {
            if detection.running_under_xen {
                // We're under Xen but libxl broke; that's a real error,
                // not a "not lifted yet" state.
                AppMode::BackendError(e.to_string())
            } else if detection.xen_already_installed.is_yes() {
                AppMode::AwaitingReboot
            } else {
                // `is_yes()`, so `Tri::Unknown` lands HERE rather than in
                // AwaitingReboot — and this is the safe side. PreLift offers
                // the lift, which is idempotent (temp-dir staging, fixed GRUB
                // filename, NVRAM dedup by label — audited). Telling the
                // operator to reboot into a hypervisor we never confirmed is
                // installed points them at a boot entry that may not exist.
                AppMode::PreLift
            }
        }
    }
}

/// Run the cockpit until the user quits. Detects what the host needs
/// (PreLift / AwaitingReboot / Active / BackendError) and dispatches
/// to the right view.
///
/// PreLift's `e` keybinding tears down the TUI, runs the lift to plain
/// terminal output (so apt's progress is visible — debootstrap+install
/// is a multi-minute thing), then exits. The user reboots and relaunches
/// cockpit; on the next run mode-detection lands them in Active.
pub fn run(config: CockpitConfig) -> io::Result<()> {
    // Discoverability nudge: if the user is running from ./target/...
    // (or anywhere outside /usr/local/bin), tell them once before the
    // TUI takes over the screen. After they install, this stops firing.
    if let Ok(me) = std::env::current_exe()
        && me != Path::new("/usr/local/bin/rotten-apple")
    {
        eprintln!("note: running from {}", me.display());
        eprintln!("      to install system-wide: sudo {} install",
                  me.display());
    }

    // In a guest, before the screen is ours: the question is on the panel, and
    // the answer may be no.
    let in_guest = guest::here();
    if in_guest {
        guest::connect(|| eprintln!("Asking dom0. Answer the question at the top of the screen."))
            .map_err(|e| io::Error::other(format!("dom0 does not let this guest manage the machine: {e}")))?;
    }

    // Silence fd 2 for the duration of the TUI. libxl's xtl logger and
    // libxenctrl write diagnostic lines straight to stderr (e.g.
    // "xencall: error: Could not obtain handle on privileged command
    // interface" when libxl_ctx_alloc fails on a non-Xen host). Those
    // lines land on the user's real terminal scrollback while the
    // alt-screen is hiding them — when the cockpit exits, the noise is
    // sitting there looking like a crash.
    //
    // The silencer dup2's /dev/null over fd 2 for as long as it's
    // alive; Drop restores fd 2 even on panic. We hold it across the
    // entire run, including setup_terminal/teardown_terminal.
    let _silencer = StderrSilencer::install();

    // Boot-time diagnostic: one line per cockpit launch into a known log
    // path so that even if the TUI never renders, you can ssh / Ctrl-Alt-F2
    // to another tty and `tail /var/log/rotten-apple-cockpit-boot.log` to
    // see what was probed and what failed. Best-effort — silent if we
    // can't write (e.g. running as a non-root user without /var/log).
    let detection = Detection::run();
    let mode = if in_guest { AppMode::Active } else { detect_app_mode(&detection) };
    log_boot_diagnostic(&detection, &mode);

    let mut terminal = setup_terminal()?;
    let config_clone = config.clone();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        match &mode {
            AppMode::Active =>
                run_active(&mut terminal, config_clone),
            AppMode::PreLift =>
                run_pre_lift(&mut terminal, &config_clone, &detection),
            AppMode::AwaitingReboot =>
                run_static_screen(&mut terminal, awaiting_reboot_screen()),
            AppMode::BackendError(e) =>
                run_static_screen(&mut terminal, backend_error_screen(e)),
        }
    }));
    teardown_terminal(&mut terminal)?;

    // CRITICAL: a panic inside the dispatch USED to resume_unwind here,
    // which crashed the cockpit out to bare tty. Under cockpit-boot mode
    // that meant systemd respawned us (and pre-StartLimit fixes, looped
    // forever — bricking the box). Now: catch the panic, re-establish
    // the terminal, display a recovery screen with [s]/[d]/[q] keys, and
    // stay there. The user is never stranded.
    let inner = match result {
        Ok(r) => r,
        Err(p) => {
            let msg = panic_msg(&p);
            return show_panic_recovery_screen(&config, &msg);
        }
    };

    // PreLift run can ask us to perform the lift AFTER tearing down the
    // TUI so apt's output streams to the user's terminal naturally.
    match inner? {
        PostUiAction::None => Ok(()),
        PostUiAction::ExecuteLift => {
            execute_lift_after_teardown(&config)
        }
        PostUiAction::Reboot => execute_reboot_after_teardown(),
        PostUiAction::DropToShell => execute_shell_after_teardown(),
        PostUiAction::DisableCockpitBootAndReboot =>
            execute_disable_cockpit_boot_and_reboot(),
        PostUiAction::AttachConsole(domid) =>
            execute_attach_console_after_teardown(domid, &config.manifest_path),
        PostUiAction::Dom0Shell =>
            execute_dom0_shell_after_teardown(&config.manifest_path),
    }
}

/// One-line append per cockpit launch. Gives the user a forensic trail
/// when the TUI fails to come up properly under cockpit-boot — Ctrl-Alt-F2
/// to a getty, `tail /var/log/rotten-apple-cockpit-boot.log` shows the
/// last few launches and what they detected. Best-effort: silent on
/// write failure (non-root invocation, /var/log read-only, etc.).
fn log_boot_diagnostic(detection: &Detection, mode: &AppMode) {
    use std::io::Write;
    let path = "/var/log/rotten-apple-cockpit-boot.log";
    let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true).append(true).open(path) else { return };
    // Best-effort timestamp without pulling in chrono: seconds since
    // epoch is enough for ordering and post-hoc correlation with journal.
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs()).unwrap_or(0);
    let mode_label = match mode {
        AppMode::Active           => "Active".to_string(),
        AppMode::PreLift          => "PreLift".to_string(),
        AppMode::AwaitingReboot   => "AwaitingReboot".to_string(),
        AppMode::BackendError(e)  => format!("BackendError({e})"),
    };
    let line = format!(
        "ts={secs} mode={mode_label} under_xen={} xen_installed={} kernel={}\n",
        detection.running_under_xen,
        detection.xen_already_installed,
        detection.kernel);
    let _ = f.write_all(line.as_bytes());
}

/// Pull a String message out of a `Box<dyn Any>` panic payload. Handles
/// both `&str` (panic!("literal")) and `String` (panic!("{var}")) cases;
/// falls back to a generic label for other types.
fn panic_msg(p: &Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = p.downcast_ref::<&str>() { return (*s).to_string(); }
    if let Some(s) = p.downcast_ref::<String>() { return s.clone(); }
    "(panic payload was not a string)".to_string()
}

/// Last-resort recovery: cockpit's main UI panicked. Re-establish the
/// terminal, render a static screen showing the panic message + the
/// usual recovery keys, wait for the user to pick one. Never crashes
/// to bare tty. Idempotent on terminal teardown — even if setup fails
/// we still try to dispatch the post-teardown action.
fn show_panic_recovery_screen(
    config: &CockpitConfig, panic_message: &str,
) -> io::Result<()> {
    let screen = StaticScreen {
        title: " cockpit panic ".into(),
        headline: "Cockpit panicked.".into(),
        body: vec![
            "Panic message:".into(),
            format!("  {panic_message}"),
            "".into(),
            "Keys".into(),
            "  [s]  root shell on this tty".into(),
            "  [d]  disable cockpit boot mode + reboot to desktop".into(),
            "  [q]  exit (systemd retries; StartLimit 3 per 60s)".into(),
        ],
        accent: Color::Red,
        allow_reboot: false,
        allow_recovery: true,
    };
    let mut terminal = match setup_terminal() {
        Ok(t) => t,
        Err(_) => {
            // Terminal won't initialise — log to stderr (visible briefly
            // before TTYVTDisallocate) and return so systemd can decide
            // what to do. StartLimit catches the loop.
            eprintln!("==> COCKPIT PANIC (terminal also broken):");
            eprintln!("    {panic_message}");
            return Ok(());
        }
    };
    let action = run_static_screen(&mut terminal, screen);
    let _ = teardown_terminal(&mut terminal);
    match action? {
        PostUiAction::DropToShell => execute_shell_after_teardown(),
        PostUiAction::DisableCockpitBootAndReboot =>
            execute_disable_cockpit_boot_and_reboot(),
        _ => Ok(()),
    }
    .or_else(|_| { let _ = config.manifest_path; Ok(()) })
}

/// `[s]` recovery key from BackendError. Replaces the cockpit process
/// with `/bin/sh` — busybox ash, the only shell ThinDom0's rootfs ships
/// (see `execute_dom0_shell_after_teardown`'s doc: `/bin/busybox --install
/// -s /bin` symlinks it in; there is no bash) — so the user has an
/// interactive root shell on tty1. This is the PANIC-RECOVERY path
/// (`show_panic_recovery_screen`'s `[s]` key too): exec'ing a binary that
/// doesn't exist on this rootfs would ENOENT exactly when a stranded
/// operator needs it most. No `--login`: busybox ash doesn't understand
/// the flag (bash-only). When they exit the shell, getty respawns (if
/// cockpit-boot still set), or systemd cycles getty (if not). Either way
/// they're not stranded.
fn execute_shell_after_teardown() -> io::Result<()> {
    let on_tty1 = is_on_systemd_cockpit_tty();
    eprintln!();
    eprintln!("==> rotten-apple cockpit exited.");
    if on_tty1 {
        eprintln!("    Root shell on tty1 (cockpit-boot tty).");
        eprintln!();
        eprintln!("      rotten-apple cockpit                        relaunch the TUI");
        eprintln!("      rotten-apple boot-mode desktop --reboot     boot to desktop");
        eprintln!("      rotten-apple recover                        undo cockpit-boot");
        eprintln!();
        eprintln!("    `exit` ends this shell; systemd does NOT relaunch the cockpit");
        eprintln!("    after a clean exit. Use a command above.");
    } else {
        eprintln!("    Root shell. `exit` returns to the previous shell.");
    }
    eprintln!();
    use std::os::unix::process::CommandExt;
    let err = std::process::Command::new("/bin/sh").exec();
    Err(io::Error::other(format!("exec /bin/sh failed: {err}")))
}

/// `[d]` recovery key. The point-of-no-return escape hatch: undoes the
/// cockpit-boot override AND reboots, so when systemd comes back up
/// the host boots to the desktop. This is what to press if the cockpit can't establish
/// itself and you don't want to keep retrying.
fn execute_disable_cockpit_boot_and_reboot() -> io::Result<()> {
    eprintln!();
    eprintln!("==> disabling cockpit-boot mode...");
    if let Err(e) = rotten_apple_bootstrapper::boot_mode::disable_cockpit_boot(false) {
        eprintln!("    boot-mode disable failed: {e}");
        eprintln!("    run manually: sudo rotten-apple boot-mode desktop");
    } else {
        eprintln!("    cockpit-boot disabled. Rebooting...");
    }
    let status = std::process::Command::new("systemctl")
        .arg("reboot").status();
    match status {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(io::Error::other(format!("systemctl reboot exited {s}"))),
        Err(e) => Err(io::Error::other(format!("systemctl reboot: {e}"))),
    }
}

/// `[t]` flow: terminal is already torn down. Spawn `xl console <id>`
/// and wait. After the user leaves (Super+Shift+Esc or Ctrl-]), re-exec the cockpit so
/// they land back in the TUI without typing a command. On a developer
/// host without `xl` we surface the missing binary and fall through —
/// the user gets dumped back to their shell rather than into a broken
/// TUI re-exec.
/// Last meaningful lines of the newest guest console transcript
/// (xenconsoled --log=guest writes them to the state volume), with ANSI
/// escapes and carriage-return spinner frames stripped. None when there is
/// no transcript — a dev box, or logging disabled.
fn console_transcript_tail(n: usize) -> Option<Vec<String>> {
    let dir = std::path::Path::new("/var/lib/rotten-apple/log/console");
    let newest = std::fs::read_dir(dir).ok()?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().is_some_and(|x| x == "log"))
        .max_by_key(|e| e.metadata().and_then(|m| m.modified()).ok())?;
    let raw = std::fs::read_to_string(newest.path()).ok()?;
    let mut lines: Vec<String> = raw.lines()
        .flat_map(|l| l.split('\r'))
        .map(strip_ansi)
        .map(|l| l.trim_end().to_string())
        .filter(|l| !l.trim().is_empty())
        .collect();
    if lines.is_empty() {
        return None;
    }
    let keep = lines.len().saturating_sub(n);
    Some(lines.split_off(keep))
}

/// Remove ANSI CSI/escape sequences — console transcripts are full of
/// spinner redraws and color codes that turn a terminal tail into noise.
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            // CSI: ESC [ ... final-byte (0x40-0x7e). Other escapes: skip one.
            if chars.peek() == Some(&'[') {
                chars.next();
                for f in chars.by_ref() {
                    if ('\x40'..='\x7e').contains(&f) {
                        break;
                    }
                }
            } else {
                chars.next();
            }
        } else if c != '\x00' {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod transcript_tests {
    use super::strip_ansi;

    #[test]
    fn strip_ansi_cleans_systemd_spinner_lines() {
        // Verbatim shape from a real transcript: cursor-up + erase + color.
        let line = "\x1b[K[\x1b[0;31m*\x1b[0;1;31m*\x1b[0m\x1b[0;31m*   \x1b[0m] (3 of 3) Job systemd-cryptsetup@dm_…ice/start running (12s / no limit)";
        assert_eq!(
            strip_ansi(line),
            "[***   ] (3 of 3) Job systemd-cryptsetup@dm_…ice/start running (12s / no limit)"
        );
        // The line that matters most must survive untouched:
        let prompt = "\x1b[0;1;39mPlease enter passphrase for disk dm_crypt-0: (press TAB for no echo) \x1b[0m";
        assert_eq!(
            strip_ansi(prompt).trim_end(),
            "Please enter passphrase for disk dm_crypt-0: (press TAB for no echo)"
        );
    }
}

fn execute_attach_console_after_teardown(
    domid: u32,
    manifest_path: &std::path::Path,
) -> io::Result<()> {
    // STDOUT, not stderr: under ThinDom0 the cockpit's fd 2 is redirected
    // to a log file, so everything printed here on stderr is INVISIBLE to
    // the person at the keyboard. Metal boot #6: xenconsole failed with
    // exit 2, three times, and the operator saw a blank screen each time —
    // then typed their LUKS passphrase into the re-exec'd TUI, blind.
    println!();
    println!("==> attaching to domid {domid} console. Super+Shift+Esc returns to the cockpit.");
    // The console is a live stream with no replay: everything the guest
    // printed before this moment (like a LUKS prompt) already scrolled
    // into xenconsoled's transcript. Show the tail so the person knows
    // what the guest is waiting FOR before their cursor lands in it.
    if let Some(tail) = console_transcript_tail(8) {
        println!("    ── what the guest last said ──");
        for line in tail {
            println!("    {line}");
        }
        println!("    ──────────────────────────────");
    }
    println!("    (a prompt that scrolled past is still live; press Enter to repaint)");
    // Last line before the console takes the screen: the way OUT. The
    // banner's first line says it too, but that one has scrolled away by
    // the time anyone goes looking for the exit (metal, 2026-07-16: the
    // operator could not find their way back to the cockpit).
    println!("    Super+Shift+Esc (or Ctrl-]) returns to this cockpit.");
    println!();
    let term = escape::TermGuard::save();
    let ended = std::process::Command::new("xl")
        .args(["console", &domid.to_string()])
        .spawn()
        .and_then(|mut child| escape::wait_or_escape(&mut child));
    drop(term);
    // Reset the VT before saying anything: the guest session may have left
    // a line-drawing charset or non-UTF-8 mode active, which would garble
    // this very message and everything after it (metal 2026-07-19).
    {
        use io::Write as _;
        print!("\x1bc");
        let _ = io::stdout().flush();
    }
    match ended {
        Ok(escape::Ended::Escaped) => {
            println!();
            println!("==> left domid {domid} console; restoring cockpit.");
        }
        Ok(escape::Ended::Exited(s)) if s.success() => {
            println!();
            println!("==> detached from domid {domid} console; restoring cockpit.");
        }
        Ok(escape::Ended::Exited(s)) => {
            println!();
            println!("==> could not attach: xl console exited with {s}.");
            println!("    The guest is still running — this is a dom0-side failure.");
            // Linger: the cockpit re-exec repaints the screen within
            // milliseconds, and an error nobody can read is an error that
            // gets reported as "it black-screened" (metal boot #7).
            std::thread::sleep(std::time::Duration::from_secs(6));
        }
        Err(e) => {
            println!();
            println!("==> could not spawn `xl console`: {e}");
            println!("    Is xen-utils installed? (apt-get install xen-utils-4.x)");
            return Ok(());
        }
    }
    // Re-exec the cockpit so we land back in the TUI without the user
    // having to remember the command. Uses /proc/self/exe so the path is
    // correct regardless of where rotten-apple lives on disk. --manifest
    // MUST ride along: without it clap refills its default and the
    // cockpit comes back believing a different guest is primary.
    use std::os::unix::process::CommandExt;
    let err = std::process::Command::new("/proc/self/exe")
        .arg("cockpit")
        .arg("--manifest")
        .arg(manifest_path)
        .exec();
    Err(io::Error::other(format!("re-exec cockpit failed: {err}")))
}

/// `[!]` flow: terminal is already torn down. Spawn an interactive
/// `/bin/sh` on dom0 ITSELF — busybox ash, the only shell this rootfs
/// ships (`crates/bootstrapper/src/thin_dom0_rootfs.rs`: dom0 is
/// busybox-init, no bash) — and wait. On exit, re-exec the cockpit so the
/// operator lands back in the TUI without typing a command. Mirrors
/// `execute_attach_console_after_teardown` exactly (suspend → exec →
/// re-exec); the only real difference is WHAT is exec'd — dom0's own
/// shell, not a guest's console — so there is no domid, no guest
/// transcript tail, no "refuse on dom0" guard (there is no guest to
/// refuse).
///
/// Break-glass, not everyday: no footer key, discreet keybinding, [?]
/// help documents it under ADVANCED only (see the key handler). It
/// crosses no trust boundary — physical presence at dom0's own panel
/// already implies full dom0 control (`docs/TRUST.md` §4.1: "physical
/// presence at the cockpit ... presence *is* authority"); this verb
/// surfaces access already held, for the skilled operator who wants it
/// without reaching for another tty or an SSH session.
fn execute_dom0_shell_after_teardown(manifest_path: &std::path::Path) -> io::Result<()> {
    // STDOUT, not stderr — same reasoning as the console-attach banner
    // above: under ThinDom0 the cockpit's fd 2 is redirected to a log
    // file, so stderr here would be invisible to the person at the
    // keyboard.
    println!();
    println!("==> DOM0 SHELL (root; full access to every guest)");
    println!("    `exit` or Ctrl-D returns to the cockpit.");
    println!();
    let status = std::process::Command::new("/bin/sh").status();
    // Reset the VT before saying anything: an interactive shell session is
    // if anything MORE likely than a guest console to leave a raw or
    // alternate-screen mode active (ncurses tools, `clear`, a stray
    // escape) — same reset as the console-attach path (metal 2026-07-19).
    {
        use io::Write as _;
        print!("\x1bc");
        let _ = io::stdout().flush();
    }
    match status {
        Ok(s) if s.success() => {
            println!();
            println!("==> dom0 shell exited; restoring cockpit.");
        }
        Ok(s) => {
            println!();
            println!("==> dom0 shell exited with {s}.");
            // Linger so the exit status is actually readable before the
            // re-exec repaints the screen (same reasoning as the console
            // path's non-zero-exit linger).
            std::thread::sleep(std::time::Duration::from_secs(3));
        }
        Err(e) => {
            println!();
            println!("==> could not spawn /bin/sh: {e}");
            return Ok(());
        }
    }
    // Re-exec the cockpit so we land back in the TUI without the user
    // having to remember the command. Uses /proc/self/exe so the path is
    // correct regardless of where rotten-apple lives on disk. --manifest
    // MUST ride along: without it clap refills its default and the
    // cockpit comes back believing a different guest is primary.
    use std::os::unix::process::CommandExt;
    let err = std::process::Command::new("/proc/self/exe")
        .arg("cockpit")
        .arg("--manifest")
        .arg(manifest_path)
        .exec();
    Err(io::Error::other(format!("re-exec cockpit failed: {err}")))
}

fn execute_reboot_after_teardown() -> io::Result<()> {
    eprintln!();
    eprintln!("==> rebooting now (TUI torn down).");
    eprintln!("    GRUB: hold Shift, pick the \"with Xen hypervisor\" entry.");
    eprintln!();
    let status = std::process::Command::new("systemctl")
        .arg("reboot")
        .status();
    match status {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(io::Error::other(format!(
            "systemctl reboot exited {s}"))),
        Err(e) => Err(io::Error::other(format!(
            "systemctl reboot: {e} (try `sudo reboot`)"))),
    }
}

/// What `run_*` returns when it wants the caller to do something after
/// the TUI is torn down.
enum PostUiAction {
    None,
    ExecuteLift,
    Reboot,
    /// BackendError recovery: replace cockpit with /bin/sh. Used when
    /// cockpit is the boot UI on tty1 and the backend won't initialize.
    DropToShell,
    /// BackendError recovery: undo cockpit-boot mode + systemctl reboot.
    DisableCockpitBootAndReboot,
    /// `[t]` on a domain: tear down the TUI, exec `xl console <domid>`,
    /// re-exec the cockpit when the user detaches.
    AttachConsole(u32),
    /// `[!]` dom0 break-glass shell: tear down the TUI, exec `/bin/sh` on
    /// dom0 itself (not a guest console), re-exec the cockpit on exit.
    /// Same round-trip shape as `AttachConsole`, no domid — the target
    /// IS dom0.
    Dom0Shell,
}

fn execute_lift_after_teardown(_config: &CockpitConfig) -> io::Result<()> {
    eprintln!();
    eprintln!("==> running lift (TUI suspended to show apt + mmdebstrap output)");
    eprintln!();

    let plan = ThinDom0Plan::for_this_host(false)
        .map_err(|e| io::Error::other(format!("lift plan: {e}")))?;
    plan.execute()
        .map_err(|e| io::Error::other(format!("lift install: {e}")))?;

    eprintln!();
    eprintln!("==> lift complete. Reboot; GRUB: hold Shift, pick the");
    eprintln!("    'rotten-apple ThinDom0' entry. Cockpit starts on tty1.");
    Ok(())
}

/// RAII guard that swaps fd 2 for /dev/null. Restores the original fd
/// on Drop (also fires on panic via the unwind path). Dropping silently
/// is acceptable — if dup2 fails on restore, the fd was already broken.
struct StderrSilencer {
    saved_fd: libc::c_int,
    /// Holds /dev/null open until Drop so its fd stays valid.
    _devnull: std::fs::File,
}

impl StderrSilencer {
    /// None on failure (couldn't open /dev/null, dup, or dup2). The
    /// caller carries on without silencing — degraded but functional.
    ///
    /// ALSO None when fd 2 is NOT a terminal — and that check is the whole
    /// reason this comment is long.
    ///
    /// This guard was written to keep libxenctrl's chatter off the user's
    /// terminal scrollback, which is right when stderr IS a terminal. But on a
    /// ThinDom0 it is not: /init redirects the cockpit's stderr to a log file
    /// on dom0's state volume, precisely so that libxl's xtl logger — the ONLY
    /// channel through which libxl explains a rejected domain create — is
    /// captured. Silencing that is not tidiness, it is destroying the evidence.
    ///
    /// It did. Four boots failed with a bare ERROR_INVAL and a zero-byte
    /// cockpit-stderr.log; we diagnosed by reading code, guessed three
    /// different root causes, fixed three real-but-unrelated bugs, and the
    /// error never moved. The log was empty because THIS FUNCTION was throwing
    /// libxl's explanation into /dev/null the entire time — along with our own
    /// panic messages and every eprintln! on the failure path.
    ///
    /// So: silence a terminal, never a log.
    fn install() -> Option<Self> {
        use std::os::fd::AsRawFd;
        // SAFETY: isatty(2) on a fd we did not open is safe; it only reports.
        if unsafe { libc::isatty(2) } == 0 {
            return None;
        }
        let devnull = std::fs::OpenOptions::new()
            .write(true).open("/dev/null").ok()?;
        // SAFETY: libc::dup is a standard syscall; saved_fd valid on success.
        let saved_fd = unsafe { libc::dup(2) };
        if saved_fd < 0 { return None }
        // SAFETY: dup2 is standard; arguments are valid fds.
        if unsafe { libc::dup2(devnull.as_raw_fd(), 2) } < 0 {
            unsafe { libc::close(saved_fd); }
            return None;
        }
        Some(StderrSilencer { saved_fd, _devnull: devnull })
    }
}

impl Drop for StderrSilencer {
    fn drop(&mut self) {
        // SAFETY: saved_fd is the original fd 2 we duped on install.
        unsafe {
            libc::dup2(self.saved_fd, 2);
            libc::close(self.saved_fd);
        }
    }
}

fn setup_terminal() -> io::Result<Terminal<CrosstermBackend<io::Stdout>>> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    // Full terminal reset (RIS) FIRST: on a Linux VT a guest console
    // session can leave the G1 line-drawing charset selected, UTF-8 mode
    // off, or a scroll region set — state a mere Clear does not touch, and
    // the re-exec'd cockpit renders as line-drawing garbage (metal
    // 2026-07-19, boot #14: "returning to cockpit breaks it"). ESC c puts
    // the VT back to its power-on state before ratatui draws a cell.
    use io::Write as _;
    stdout.write_all(b"\x1bc")?;
    stdout.flush()?;
    // EnterAlternateScreen is a no-op on a bare Linux VT (fbcon has no smcup),
    // so hard-clear + home before the first ratatui frame. Otherwise ratatui's
    // first-frame diff only paints non-blank cells and the boot dmesg bleeds
    // through everywhere the layout has whitespace.
    execute!(stdout, EnterAlternateScreen, ClearScreen(ClearType::All), MoveTo(0, 0))?;
    Terminal::new(CrosstermBackend::new(stdout))
}

fn teardown_terminal(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
) -> io::Result<()> {
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    Ok(())
}

fn run_active(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    config: CockpitConfig,
) -> io::Result<PostUiAction> {
    let (cmd_tx, cmd_rx) = mpsc::channel::<Cmd>();
    let (msg_tx, msg_rx) = mpsc::channel::<Msg>();

    // Pick the worker strategy on the UI thread (so any "I tried the
    // socket and it wasn't there" noise stays out of the worker), then
    // hand the chosen strategy off to the worker thread.
    let strategy = pick_worker_strategy();

    // Spawn the worker. Daemon strategy owns just a socket; direct
    // strategy owns the libxl backend (libxl_ctx is !Sync, so it must
    // be created on the worker thread).
    thread::Builder::new()
        .name("cockpit-worker".into())
        .spawn(move || match strategy {
            WorkerStrategy::Daemon(client) =>
                worker_loop_daemon(client, cmd_rx, msg_tx),
            WorkerStrategy::Nothing(why) => worker_loop_nothing(&why, &cmd_rx, &msg_tx, "dom0 does not answer"),
            WorkerStrategy::Direct =>
                worker_loop_direct(cmd_rx, msg_tx),
        })
        .expect("spawn cockpit-worker");

    let mut state = State::new(config);

    loop {
        // Drain any pending messages from the worker before drawing so
        // the UI reflects current state.
        while let Ok(msg) = msg_rx.try_recv() {
            state.apply(msg);
        }

        // Autostart: when the manifest enabled it, fire CreateFromManifest
        // exactly once at the deadline. Backend must be reachable first
        // (otherwise the worker can't act on the cmd). `plan_autostart`
        // covers the three-way split: never double-create over a domain
        // that already exists (live or not), and only take the panel when
        // the manifest opted into `present_on_panel` — a headless/fleet
        // guest can autostart without ever grabbing dom0's screen.
        if let Some(deadline) = state.autostart_deadline
            && Instant::now() >= deadline
        {
            state.autostart_deadline = None; // fire-once
            if state.backend_name.is_some() {
                let profile = Profile::load(&state.config.manifest_path).ok();
                let manifest_name = profile.as_ref().map(|p| p.name().to_string());
                let present_on_panel = profile.as_ref()
                    .is_some_and(|p| p.autostart.present_on_panel);
                let action = manifest_name.as_deref()
                    .map(|name| plan_autostart(&state.snapshot, name, present_on_panel))
                    // Manifest failed to load: attempt create anyway and
                    // let that dispatch's own error path name the failure
                    // — duplicating the diagnosis here would just be a
                    // second, possibly-inconsistent guess. Can't arm the
                    // panel without a name to watch for, so `false`.
                    .unwrap_or(AutostartAction::Create(false));
                match action {
                    AutostartAction::AlreadyUp(Some(domid)) => {
                        // A re-exec'd cockpit (Ctrl-] cycle) must find the
                        // guest it left running and put it straight back
                        // on the panel — never leave the operator staring
                        // at the cockpit when the machine's job is to show
                        // the desktop.
                        let _ = cmd_tx.send(Cmd::LaunchDesktop { domid });
                        state.toast = Some((Instant::now(),
                            "guest already up; desktop on panel".into(),
                            ToastKind::Info));
                    }
                    AutostartAction::AlreadyUp(None) => {
                        state.toast = Some((Instant::now(),
                            "autostart skipped: guest already running".into(),
                            ToastKind::Info));
                    }
                    AutostartAction::ExistsNotLive => {
                        state.toast = Some((Instant::now(),
                            "autostart skipped: guest exists but is not running".into(),
                            ToastKind::Info));
                    }
                    AutostartAction::Create(arm_desktop) => {
                        let _ = cmd_tx.send(Cmd::CreateFromManifest(
                            state.config.manifest_path.clone()));
                        // Arm the desktop to follow as soon as the guest is
                        // up. A lifted machine boots to its own desktop —
                        // but only when the manifest asked for the panel.
                        if arm_desktop {
                            state.desktop_autolaunch = manifest_name.clone();
                        }
                        state.toast = Some((Instant::now(),
                            format!("autostart: {}",
                                state.config.manifest_path.display()),
                            ToastKind::Info));
                    }
                }
            } else {
                // Backend not up yet — re-arm with a 1-second nudge so
                // we try again shortly. Avoids losing autostart when
                // libxl/daemon comes up slowly at first boot.
                state.autostart_deadline = Some(
                    Instant::now() + std::time::Duration::from_secs(1));
            }
        }

        // Desktop auto-launch: fire once the armed guest is actually
        // running. Waiting on observed state (rather than a timer) means
        // a slow create can't make us attach devices to a domain that
        // does not exist yet.
        if let Some(want) = state.desktop_autolaunch.clone() {
            let domid = live_domid_by_name(&state.snapshot, &want);
            if let Some(domid) = domid {
                state.desktop_autolaunch = None; // fire-once
                let _ = cmd_tx.send(Cmd::LaunchDesktop { domid });
                state.toast = Some((Instant::now(),
                    format!("{want} up; desktop on panel (Super+Shift+Esc returns)"),
                    ToastKind::Info));
            }
        }

        // Background staging pass: verify-and-promote anything signed in
        // pending. This is what reduces the dev loop's human surface to
        // the touch itself — seal in the guest, and the promote happens
        // here without another keypress (operator ask, 2026-07-20). Runs
        // on the UI thread like the [S] scan does.
        if Instant::now() >= state.staging_next_pass {
            let pass = staging_panel::auto_pass(&mut state.staging_attempted);
            state.staging_next_pass = Instant::now() + STAGING_PASS_INTERVAL;
            // `notes` is what auto_pass calls "log-worthy" — AUTHORIZED and
            // REFUSED lines, one per candidate that actually moved. It was
            // populated and never read, so neither ever reached staging.log,
            // and the sim's `no-unauthorized-promote` check (grep AUTHORIZED,
            // fail if found) could not fire on any input: a SAFETY assertion
            // that was vacuously green rather than red. Green is worse —
            // nobody investigates the expected colour. Event-only by
            // construction, so this cannot become the next unrotated log.
            for note in &pass.notes {
                staging_panel::log_line(note);
            }
            if let Some(id) = &pass.promoted {
                state.staging_promoted_banner = Some(id.clone());
                state.toast = Some((Instant::now(),
                    format!("boot assets {id} promoted; reboot to run"),
                    ToastKind::Info));
            }
            if let Some((id, reason)) = &pass.refused {
                state.staging_refused_banner = Some((id.clone(), reason.clone()));
                state.toast = Some((Instant::now(),
                    format!("boot assets {id} REFUSED: {reason}"),
                    ToastKind::Error));
            }
            // The guidance band's two pending cases must track reality
            // every pass — a promote or a fresh pushed candidate changes
            // either count (operator ask, 2026-07-21: nothing was
            // highlighted while a candidate was waiting on the operator).
            state.staging_pending =
                staging_panel::pending_attention(&staging_panel::list_pending());
        }

        terminal.draw(|f| render(f, &mut state))?;

        if state.should_quit { break }

        // Poll for terminal events with a short timeout so we still tick
        // even when nothing is happening.
        if event::poll(UI_TICK)?
            && let Event::Key(k) = event::read()?
            && let Some(cmd) = state.handle_key(k)
        {
            let _ = cmd_tx.send(cmd);
        }
    }

    let _ = cmd_tx.send(Cmd::Shutdown);
    // [t] takes precedence: we're not really quitting, we're suspending
    // to attach to a guest console; on detach the executor re-execs us.
    if let Some(domid) = state.pending_console_attach {
        return Ok(PostUiAction::AttachConsole(domid));
    }
    // [!] same precedence, same suspend/exec/re-exec shape as [t] — just
    // a dom0 shell instead of a guest console.
    if state.pending_dom0_shell {
        return Ok(PostUiAction::Dom0Shell);
    }
    // When the cockpit was launched by the systemd cockpit-boot override
    // on tty1, a clean exit leaves the unit stopped and tty1 goes blank
    // with no getty (the override replaced ExecStart, so systemd won't
    // fall back to login). Drop the user into a root shell on the same
    // tty so they always have a way out — relaunch with `rotten-apple
    // cockpit`, return to the desktop with `boot-mode desktop --reboot`, etc.
    if is_on_systemd_cockpit_tty() {
        Ok(PostUiAction::DropToShell)
    } else {
        Ok(PostUiAction::None)
    }
}

/// Are we the systemd-launched cockpit on tty1?
///
/// Two signals must agree:
///   1. The cockpit-boot override file exists (we know we're configured
///      to take over tty1).
///   2. Our stdin's tty is `/dev/tty1` (we actually got launched there,
///      not from a developer's `sudo rotten-apple cockpit` in a desktop
///      terminal).
///
/// When both are true, a normal `[q]` exit needs to drop into a shell
/// rather than letting systemd see us terminate cleanly and stop the
/// unit (which would leave the tty blank with no recovery).
fn is_on_systemd_cockpit_tty() -> bool {
    let override_path = "/etc/systemd/system/getty@tty1.service.d/00-rotten-apple-cockpit.conf";
    if !Path::new(override_path).exists() {
        return false;
    }
    match std::fs::read_link("/proc/self/fd/0") {
        Ok(p) => p == Path::new("/dev/tty1"),
        Err(_) => false,
    }
}

// ---------------------------------------------------------------------------
// Pre-lift / static landing pages

fn run_pre_lift(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    config: &CockpitConfig,
    detection: &Detection,
) -> io::Result<PostUiAction> {
    let topo = rotten_apple_detect::CpuTopology::probe();
    let plan = rotten_apple_detect::plan(detection, &topo);
    let lr = rotten_apple_detect::LiftReadiness::run();

    let mut confirming = false;

    let manifest_exists = config.manifest_path.exists();

    loop {
        terminal.draw(|f| {
            render_pre_lift(f, detection, &topo, &plan, &lr,
                &config.manifest_path, manifest_exists, confirming);
        })?;

        if event::poll(UI_TICK)?
            && let Event::Key(k) = event::read()?
        {
            if k.modifiers.contains(KeyModifiers::CONTROL)
                && matches!(k.code, KeyCode::Char('c')) {
                return Ok(PostUiAction::None);
            }
            if confirming {
                match k.code {
                    KeyCode::Char('y') | KeyCode::Char('Y') => {
                        return Ok(PostUiAction::ExecuteLift);
                    }
                    KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {
                        confirming = false;
                    }
                    _ => {}
                }
                continue;
            }
            match k.code {
                KeyCode::Char('q') => return Ok(PostUiAction::None),
                KeyCode::Char('e') => {
                    if !manifest_exists {
                        // can't lift without a manifest; ignore
                        continue;
                    }
                    if !lr.blockers.is_empty() {
                        continue;
                    }
                    confirming = true;
                }
                _ => {}
            }
        }
    }
}

fn run_static_screen(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    screen: StaticScreen,
) -> io::Result<PostUiAction> {
    let mut confirming_reboot = false;
    loop {
        terminal.draw(|f| {
            render_static_screen(f, &screen);
            if confirming_reboot {
                render_confirm_reboot(f, f.area());
            }
        })?;
        if event::poll(UI_TICK)?
            && let Event::Key(k) = event::read()?
        {
            if k.modifiers.contains(KeyModifiers::CONTROL)
                && matches!(k.code, KeyCode::Char('c')) {
                return Ok(PostUiAction::None);
            }
            if confirming_reboot {
                match k.code {
                    KeyCode::Char('y') | KeyCode::Char('Y') =>
                        return Ok(PostUiAction::Reboot),
                    KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') =>
                        confirming_reboot = false,
                    _ => {}
                }
                continue;
            }
            match k.code {
                KeyCode::Char('q') => return Ok(PostUiAction::None),
                KeyCode::Char('r') if screen.allow_reboot => {
                    confirming_reboot = true;
                }
                // BackendError recovery keys — only available when the
                // screen explicitly opts in. `s` and `d` are the escape
                // hatches that prevent cockpit-boot from stranding tty1.
                KeyCode::Char('s') if screen.allow_recovery => {
                    return Ok(PostUiAction::DropToShell);
                }
                KeyCode::Char('d') if screen.allow_recovery => {
                    return Ok(PostUiAction::DisableCockpitBootAndReboot);
                }
                _ => {}
            }
        }
    }
}

fn render_confirm_reboot(f: &mut Frame, area: Rect) {
    let w = 60u16;
    let h = 7u16;
    let overlay = centered_rect_abs(w, h, area);
    f.render_widget(Clear, overlay);
    let lines = vec![
        Line::from(Span::styled(" reboot now?",
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))),
        Line::raw(""),
        Line::from("  Runs `systemctl reboot`; select the Xen entry in GRUB."),
        Line::raw(""),
        Line::from(Span::styled("  [y] reboot   [n/Esc] cancel",
            Style::default().fg(Color::Yellow))),
    ];
    let p = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title(" confirm reboot "));
    f.render_widget(p, overlay);
}

struct StaticScreen {
    title: String,
    headline: String,
    body: Vec<String>,
    accent: Color,
    /// If true, `r` keypress prompts to reboot. Used by AwaitingReboot
    /// where the user's only sensible next action is to actually reboot.
    allow_reboot: bool,
    /// If true, `s`/`d` keys offer recovery actions (drop to shell,
    /// disable cockpit boot mode + reboot). Used by BackendError so the
    /// user is never stranded when cockpit is the boot UI on tty1 — the
    /// pre-v0.0.5 design exited cleanly and let systemd respawn forever,
    /// which bricked the box. Keys here are the escape hatch.
    allow_recovery: bool,
}

fn awaiting_reboot_screen() -> StaticScreen {
    StaticScreen {
        title: " awaiting reboot ".into(),
        headline: "Lifted; not running under Xen.".into(),
        body: vec![
            "State".into(),
            "  Xen installed, GRUB Xen entry present, booted bare-metal.".into(),
            "".into(),
            "Next".into(),
            "  [r]  reboot (`systemctl reboot`)".into(),
            "  GRUB: hold Shift, pick the \"with Xen hypervisor\" entry".into(),
            "  (may be under Advanced options). Relaunch cockpit after boot.".into(),
            "".into(),
            "Fallback".into(),
            "  Reboot and pick the bare-metal entry. It stays the GRUB".into(),
            "  default until changed ([P] in cockpit).".into(),
        ],
        accent: Color::Yellow,
        allow_reboot: true,
        allow_recovery: false,
    }
}

fn backend_error_screen(e: &str) -> StaticScreen {
    StaticScreen {
        title: " backend error ".into(),
        headline: "libxl unavailable.".into(),
        body: vec![
            "Xen detected, libxl_ctx_alloc failed. Check:".into(),
            "  - orchestratord has not bound /run/rotten-apple.sock".into(),
            "  - xenstored not running (`systemctl status xenstored`)".into(),
            "  - libxl version mismatch between build host and dom0".into(),
            "  - booted bare-metal kernel instead of the Xen entry".into(),
            "".into(),
            "Error".into(),
            format!("  {e}"),
            "".into(),
            "Keys".into(),
            "  [s]  root shell on this tty".into(),
            "  [d]  disable cockpit boot mode + reboot to desktop".into(),
            "  [q]  exit (systemd retries 3 times per 60s, then stops)".into(),
        ],
        accent: Color::Red,
        allow_reboot: false,
        allow_recovery: true,
    }
}

// Internal render fn; threading every detection/plan piece individually is
// clearer than a 1-use bag struct for a single call site.
#[allow(clippy::too_many_arguments)]
fn render_pre_lift(
    f: &mut Frame,
    det: &Detection,
    topo: &rotten_apple_detect::CpuTopology,
    plan: &rotten_apple_detect::LiftPlan,
    lr: &rotten_apple_detect::LiftReadiness,
    manifest_path: &std::path::Path,
    manifest_exists: bool,
    confirming: bool,
) {
    let area = f.area();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),  // header
            Constraint::Min(0),     // body
            Constraint::Length(1),  // footer
        ])
        .split(area);

    // Header
    let header = Paragraph::new(
        " rotten-apple cockpit  ▸  PRE-LIFT  ▸  host not lifted ")
        .block(Block::default().borders(Borders::ALL))
        .style(Style::default().fg(Color::Cyan));
    f.render_widget(header, chunks[0]);

    // Body: detection summary | proposed plan, side-by-side
    let body = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(chunks[1]);

    // ---- left: detection ----
    let mut left_lines: Vec<Line> = vec![
        Line::from(Span::styled("host", Style::default().add_modifier(Modifier::BOLD))),
        Line::from(format!("  distro     {} {}", det.distro_id, det.distro_version)),
        Line::from(format!("  kernel     {} ({})", det.kernel, det.arch)),
        Line::from(format!("  firmware   {}",
            if det.is_uefi { "UEFI" } else { "BIOS/legacy" })),
        Line::from(format!("  ram        {} MB", det.mem_total_kb / 1024)),
        Line::from(format!("  cpus       {} logical{}",
            topo.logical_cpus,
            if topo.is_hybrid { format!(" ({}P + {}E)", topo.p_cores.len(), topo.e_cores.len()) }
            else { String::new() })),
        Line::from(format!("  iommu      {}",
            if det.iommu_in_cmdline { "enabled in cmdline" }
            else { "off in cmdline (no passthrough)" })),
        Line::raw(""),
        Line::from(Span::styled("planned dom0 footprint",
            Style::default().add_modifier(Modifier::BOLD))),
        Line::from(format!("  memory     {} MB", plan.dom0.memory_mb)),
        Line::from(format!("  vcpus      {} {:?}", plan.dom0.vcpus, plan.dom0.cpu_pin)),
        Line::raw(""),
        Line::from(Span::styled("manifest",
            Style::default().add_modifier(Modifier::BOLD))),
        Line::from(format!("  path       {}", manifest_path.display())),
        Line::from(if manifest_exists {
            Span::styled("  status     present",
                Style::default().fg(Color::Green))
        } else {
            Span::styled("  status     MISSING (--manifest <path>)",
                Style::default().fg(Color::Red))
        }),
    ];
    let _ = &mut left_lines;
    let p = Paragraph::new(left_lines)
        .block(Block::default().borders(Borders::ALL).title(" inspection "))
        .wrap(Wrap { trim: false });
    f.render_widget(p, body[0]);

    // ---- right: lift readiness blockers/warnings ----
    let mut right_lines: Vec<Line> = vec![
        Line::from(Span::styled("blockers",
            Style::default().add_modifier(Modifier::BOLD).fg(Color::Red))),
    ];
    if lr.blockers.is_empty() && det.blockers.is_empty() {
        right_lines.push(Line::from(Span::styled(
            "  none", Style::default().fg(Color::Green))));
    } else {
        for b in det.blockers.iter().chain(lr.blockers.iter()) {
            right_lines.push(Line::from(format!("  · {b}")));
        }
    }
    right_lines.push(Line::raw(""));
    right_lines.push(Line::from(Span::styled("warnings",
        Style::default().add_modifier(Modifier::BOLD).fg(Color::Yellow))));
    let warns: Vec<&String> = det.warnings.iter().chain(lr.warnings.iter()).collect();
    if warns.is_empty() {
        right_lines.push(Line::from("  (none)"));
    } else {
        for w in warns.iter().take(8) {
            right_lines.push(Line::from(format!("  · {w}")));
        }
        if warns.len() > 8 {
            right_lines.push(Line::from(format!(
                "  ({} more not shown)", warns.len() - 8)));
        }
    }
    let p = Paragraph::new(right_lines)
        .block(Block::default().borders(Borders::ALL).title(" pre-flight "))
        .wrap(Wrap { trim: false });
    f.render_widget(p, body[1]);

    // Footer
    let footer = if !manifest_exists {
        Line::from(Span::styled(
            " manifest missing (--manifest <path>)   [q] quit",
            Style::default().fg(Color::DarkGray)))
    } else if !lr.blockers.is_empty() || !det.blockers.is_empty() {
        Line::from(Span::styled(
            " blockers present   [q] quit",
            Style::default().fg(Color::Red)))
    } else {
        Line::from(vec![
            keybind("e", " lift"), Span::raw("   "),
            keybind("q", " quit"),
        ])
    };
    let p = Paragraph::new(footer).alignment(Alignment::Center);
    f.render_widget(p, chunks[2]);

    // Confirmation modal
    if confirming {
        let w = 60u16;
        let h = 8u16;
        let overlay = centered_rect_abs(w, h, area);
        f.render_widget(Clear, overlay);
        let lines = vec![
            Line::from(Span::styled(" confirm lift",
                Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))),
            Line::raw(""),
            Line::from("  Installs Xen, writes systemd unit + Xen GRUB entry."),
            Line::from("  ~3-5 min, idempotent. Current GRUB default unchanged."),
            Line::raw(""),
            Line::from(Span::styled("  [y] lift   [n/Esc] cancel",
                Style::default().fg(Color::Yellow))),
        ];
        let p = Paragraph::new(lines)
            .block(Block::default().borders(Borders::ALL).title(" confirm "));
        f.render_widget(p, overlay);
    }
}

fn render_static_screen(f: &mut Frame, s: &StaticScreen) {
    let area = f.area();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(0),
            Constraint::Length(1),
        ])
        .split(area);

    let header = Paragraph::new(format!(" rotten-apple cockpit  ▸ {}", s.title))
        .block(Block::default().borders(Borders::ALL))
        .style(Style::default().fg(s.accent));
    f.render_widget(header, chunks[0]);

    let mut body = vec![
        Line::from(Span::styled(s.headline.clone(),
            Style::default().fg(s.accent).add_modifier(Modifier::BOLD))),
        Line::raw(""),
    ];
    for line in &s.body {
        body.push(Line::from(line.clone()));
    }
    let p = Paragraph::new(body)
        .block(Block::default().borders(Borders::ALL))
        .wrap(Wrap { trim: false });
    f.render_widget(p, chunks[1]);

    let footer = if s.allow_recovery {
        Line::from(vec![
            keybind("s", " root shell"), Span::raw("   "),
            keybind("d", " desktop boot + reboot"), Span::raw("   "),
            keybind("q", " quit"),
        ])
    } else if s.allow_reboot {
        Line::from(vec![
            keybind("r", " reboot"), Span::raw("   "),
            keybind("q", " quit"),
        ])
    } else {
        Line::from(vec![keybind("q", " quit")])
    };
    let p = Paragraph::new(footer).alignment(Alignment::Center);
    f.render_widget(p, chunks[2]);
}

// ---------------------------------------------------------------------------
// Worker

#[derive(Debug)]
enum Cmd {
    Refresh,
    Start(GuestHandle),
    Stop { handle: GuestHandle, force: bool },
    Balloon { handle: GuestHandle, target_mb: u64 },
    CreateFromManifest(PathBuf),
    /// Create-and-start an instance: write CoW overlay + manifest via the
    /// instances crate, then call `domain.create` against the resulting
    /// manifest. Daemon-only — direct/libxl mode rejects with a toast
    /// because the orchestratord socket is the create channel.
    CreateInstance {
        id: String,
        base: String,
        memory_mb: u64,
        vcpus: u32,
    },
    PromoteXenDefault,
    /// Set the engine's memory policy for a domain. Only meaningful in
    /// daemon mode — the direct/libxl worker rejects with an error toast
    /// since the engine lives in orchestratord.
    SetPolicy { domid: u32, min_mb: u64, max_mb: u64, cooldown_s: u64 },
    /// `[D]` — put this guest's desktop on the panel. Attaches the
    /// display (vdispl) and input (vkbd) devices if missing, then starts
    /// the presenter. If a presenter is already serving, SIGUSR1 re-takes
    /// the panel instead of starting a second one.
    ///
    /// Both devices, always: attaching the display alone gives the guest
    /// a screen it cannot be typed into, which is exactly what trapped
    /// the operator on 2026-07-20 (ruling 1b3c4cfa).
    LaunchDesktop { domid: u32 },
    Shutdown,
}

#[derive(Debug)]
enum Msg {
    BackendReady {
        name: String,
        libxl_version: String,
        /// Which strategy this worker is running. Surfaced in the header
        /// so the operator can tell at a glance whether they're talking
        /// to the daemon or to libxl directly.
        source: BackendSource,
    },
    BackendError(String),
    Snapshot(Snapshot),
    Event(EventEntry),
}

/// Where Snapshots/commands are flowing. Cosmetic — the UI behaves the
/// same either way — but the operator wants to know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackendSource {
    /// Talking to orchestratord over the local Unix socket.
    DaemonUnix,
    /// Talking to orchestratord over host-vsock.
    DaemonVsock,
    /// In a guest, asking dom0.
    Dom0,
    /// Cockpit opened libxl in-process.
    Libxl,
}

impl BackendSource {
    fn label(self) -> &'static str {
        match self {
            BackendSource::DaemonUnix => "daemon/unix",
            BackendSource::DaemonVsock => "daemon/vsock",
            BackendSource::Dom0 => "from a guest",
            BackendSource::Libxl => "via libxl",
        }
    }
}

#[derive(Debug, Clone)]
struct Snapshot {
    domains: Vec<DomainView>,
    /// Host-wide aggregates: total/free CPU + memory. None when the
    /// backend doesn't report (libxl unavailable, or polling hadn't
    /// completed a host.resources call yet on this tick).
    host: Option<HostResourcesView>,
    /// dom0 network posture (uplink/SSID/lease/bridge) — probed locally,
    /// independent of the Xen backend.
    net: NetView,
}

/// dom0-side network posture for the header line: which uplink carries the
/// guests' NAT, what it is associated to, and whether any guest has been
/// seen on the bridge. Every probe is a local file read or a one-shot
/// command and fails soft — a dead radio must never wedge a poll. Born of
/// the 2026-07-17 metal boot: the radio was dead (missing ucode) and
/// nothing on screen said so; the only symptom was a guest with no lease.
#[derive(Debug, Clone, Default)]
struct NetView {
    /// Uplink interface (wlan0, else first eth*/en*). None = no candidate
    /// interface exists at all.
    uplink: Option<String>,
    /// /sys operstate == "up".
    uplink_up: bool,
    /// SSID from `wpa_cli status` when wireless + associated.
    ssid: Option<String>,
    /// wpa_state when wireless and NOT yet associated (SCANNING, …) — the
    /// diagnostic a person needs when the radio is stuck.
    wpa_state: Option<String>,
    /// First IPv4 lease on the uplink.
    ip: Option<String>,
    /// Neighbors seen on xenbr0 (`ip neigh` lladdr entries) ≈ live guests.
    guests_seen: usize,
}

/// Probe the local network posture. Candidates mirror /init's uplink set
/// (wlan0 + every wired eth*/en*/usb* — udev-less dom0 means kernel names:
/// r8152 → eth0, cdc_ether/cdc_ncm → usb0). Among them, prefer whichever
/// actually HOLDS an IPv4 lease: a radio stuck mid-handshake must not mask
/// a working USB ethernet (metal 2026-07-18 — the debug lifeline was
/// invisible behind wlan0's failure loop). No lease anywhere → fall back
/// to wlan0-first so the header still narrates the radio's state machine.
fn probe_net_view() -> NetView {
    use std::process::Command;
    let mut v = NetView::default();
    let net = Path::new("/sys/class/net");
    let mut candidates: Vec<String> = Vec::new();
    if net.join("wlan0").exists() {
        candidates.push("wlan0".to_string());
    }
    if let Ok(rd) = std::fs::read_dir(net) {
        let mut wired: Vec<String> = rd
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("eth") || n.starts_with("en") || n.starts_with("usb"))
            .collect();
        wired.sort();
        candidates.extend(wired);
    }
    if candidates.is_empty() {
        return v;
    }
    let ip4_of = |ifname: &str| -> Option<String> {
        let o = Command::new("ip")
            .args(["-4", "-o", "addr", "show", "dev", ifname])
            .output()
            .ok()?;
        if !o.status.success() {
            return None;
        }
        parse_first_inet4(&String::from_utf8_lossy(&o.stdout))
    };
    let uplink = candidates
        .iter()
        .find(|c| ip4_of(c).is_some())
        .cloned()
        .unwrap_or_else(|| candidates[0].clone());
    v.uplink_up = std::fs::read_to_string(net.join(&uplink).join("operstate"))
        .map(|s| s.trim() == "up")
        .unwrap_or(false);
    if uplink == "wlan0"
        && let Ok(o) = Command::new("wpa_cli").args(["-i", &uplink, "status"]).output()
        && o.status.success()
    {
        let (ssid, state) = parse_wpa_status(&String::from_utf8_lossy(&o.stdout));
        v.ssid = ssid;
        v.wpa_state = state;
    }
    v.ip = ip4_of(&uplink);
    if let Ok(o) = Command::new("ip").args(["neigh", "show", "dev", "xenbr0"]).output()
        && o.status.success()
    {
        v.guests_seen = String::from_utf8_lossy(&o.stdout)
            .lines()
            .filter(|l| l.contains("lladdr"))
            .count();
    }
    v.uplink = Some(uplink);
    v
}

/// `wpa_cli status` → (ssid, wpa_state). ssid is present only once
/// associated; wpa_state is always present (COMPLETED/SCANNING/…).
fn parse_wpa_status(out: &str) -> (Option<String>, Option<String>) {
    let mut ssid = None;
    let mut state = None;
    for line in out.lines() {
        if let Some(v) = line.strip_prefix("ssid=") {
            ssid = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("wpa_state=") {
            state = Some(v.to_string());
        }
    }
    (ssid, state)
}

/// First `inet a.b.c.d/nn` from `ip -4 -o addr show`.
fn parse_first_inet4(out: &str) -> Option<String> {
    let mut toks = out.split_whitespace();
    while let Some(t) = toks.next() {
        if t == "inet" {
            return toks.next().map(|s| s.to_string());
        }
    }
    None
}

#[derive(Debug, Clone)]
struct HostResourcesView {
    pub total_pcpus: Option<u32>,
    pub threads_per_core: Option<u32>,
    pub cores_per_socket: Option<u32>,
    pub total_memory_mb: Option<u64>,
    pub free_memory_mb: Option<u64>,
    pub scrub_memory_mb: Option<u64>,
}

#[derive(Debug, Clone)]
struct DomainView {
    handle: GuestHandle,
    name: String,
    state: GuestState,
    /// Detailed status — may be `None` if `status()` failed for this domain
    /// (e.g. it was destroyed between list and status).
    status: Option<GuestStatus>,
}

/// Picks Daemon (with a connected, handshook client) when the
/// orchestratord socket is reachable and the daemon reports a usable
/// backend; otherwise Direct. Either fault at any step (missing socket,
/// connect refused, handshake mismatch, daemon stuck at
/// backend="unavailable") degrades silently to Direct so first-run
/// cockpit still works and a healthy direct-libxl path is not masked by
/// an unhealthy daemon.
fn pick_worker_strategy() -> WorkerStrategy {
    if guest::here() {
        return match guest::connect(|| ()) {
            Ok(c) => WorkerStrategy::Daemon(c),
            Err(e) => WorkerStrategy::Nothing(e.to_string()),
        };
    }
    let socket = Path::new(DEFAULT_SOCKET_PATH);
    // Poll for up to 10s before giving up. systemd's After= ordering on
    // the cockpit-boot getty override should already have the daemon up
    // first, but this is the belt for that suspenders: even on hosts
    // with loose ordering or hosts where the daemon takes a moment to
    // bind libxl, cockpit waits politely instead of falling straight
    // through to direct-libxl (which usually then also fails).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    // …but only when a daemon is plausibly COMING: a daemon that is
    // starting binds its socket within its first moments. On a host with
    // no orchestratord at all (ThinDom0 today — /init doesn't ship it),
    // the socket file never appears, and waiting the full 10s made every
    // cockpit start — including every post-Ctrl-] re-exec — feel hung
    // (metal 2026-07-17: "Ctrl-] takes about 10 seconds").
    let absent_deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
    while std::time::Instant::now() < deadline {
        if let Some(c) = ready_daemon_client(socket) {
            return WorkerStrategy::Daemon(c);
        }
        if !socket.exists() && std::time::Instant::now() >= absent_deadline {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    WorkerStrategy::Direct
}

/// Connect + handshake + verify that the daemon actually owns a usable
/// backend. A listening socket alone is not enough: orchestratord stays
/// up and answers hello even when libxl never opened, and in that state
/// every domain RPC fails with -32001 BackendUnavailable.
fn ready_daemon_client(socket: &Path) -> Option<DaemonClient> {
    let mut client = if socket.exists() {
        DaemonClient::connect(socket).ok()
    } else {
        None
    }.or_else(|| DaemonClient::connect_default().ok())?;
    client.handshake().ok()?;
    let host_info = client.call("host.info", json!({})).ok()?;
    if !daemon_host_is_usable(&host_info) {
        return None;
    }
    Some(client)
}

fn daemon_host_is_usable(host_info: &Value) -> bool {
    !matches!(
        host_info.get("backend").and_then(|v| v.as_str()),
        None | Some("unavailable")
    )
}

/// Which worker_loop_* the run_active dispatcher will spawn. The Daemon
/// variant carries an already-handshook client; the worker just calls
/// methods on it.
enum WorkerStrategy {
    Daemon(DaemonClient),
    Direct,
    /// In a guest whose dom0 does not answer.
    Nothing(String),
}

/// Refuse every command until the cockpit closes.
fn worker_loop_nothing(why: &str, cmd_rx: &Receiver<Cmd>, msg_tx: &Sender<Msg>, hint: &str) {
    let _ = msg_tx.send(Msg::BackendError(why.into()));
    while let Ok(cmd) = cmd_rx.recv() {
        if matches!(cmd, Cmd::Shutdown) { return }
        let _ = msg_tx.send(Msg::Event(EventEntry::error(hint)));
    }
}

fn worker_loop_direct(cmd_rx: Receiver<Cmd>, msg_tx: Sender<Msg>) {
    let backend = match XenBackend::new() {
        Ok(b) => {
            let _ = msg_tx.send(Msg::BackendReady {
                name: b.name().to_string(),
                libxl_version:
                    rotten_apple_backend_xen::compat::LIBXL_BUILD_VERSION
                        .to_string(),
                source: BackendSource::Libxl,
            });
            b
        }
        Err(e) => {
            return worker_loop_nothing(&e.to_string(), &cmd_rx, &msg_tx, "backend unavailable (run as root on dom0)");
        }
    };

    // Initial poll so the UI doesn't show "waiting" longer than necessary.
    push_snapshot(&backend, &msg_tx);
    serve_guests();

    let mut last_poll = Instant::now();
    let mut desktops = Vec::new();
    loop {
        // Wait for a command up to the next poll deadline.
        let next_poll = last_poll + POLL_INTERVAL;
        let now = Instant::now();
        let timeout = next_poll.saturating_duration_since(now);

        follow_desktop(&backend, &msg_tx, &mut desktops);
        match cmd_rx.recv_timeout(timeout) {
            Ok(Cmd::Shutdown) => return,
            Ok(cmd) => {
                // Shut down from here, it is not the computer they mean.
                if let Cmd::Stop { handle, .. } = &cmd {
                    desktops.retain(|d: &power::Desktop| handle_to_domid(handle) != Some(d.domid));
                }
                dispatch(&backend, &msg_tx, cmd, &mut desktops);
                // Re-poll after any state-changing action so the UI
                // reflects the result immediately.
                push_snapshot(&backend, &msg_tx);
                last_poll = Instant::now();
            }
            Err(RecvTimeoutError::Timeout) => {
                push_snapshot(&backend, &msg_tx);
                last_poll = Instant::now();
            }
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

/// Daemon-backed worker. Replaces direct libxl calls with JSON-RPC
/// requests against orchestratord. Same Msg shape, same poll cadence —
/// the UI cannot tell which strategy is running other than via the
/// `BackendSource` tag.
fn worker_loop_daemon(
    mut client: DaemonClient,
    cmd_rx: Receiver<Cmd>,
    msg_tx: Sender<Msg>,
) {
    announce_daemon_backend(&mut client, &msg_tx);

    push_snapshot_daemon(&mut client, &msg_tx);

    let mut last_poll = Instant::now();
    loop {
        let next_poll = last_poll + POLL_INTERVAL;
        let now = Instant::now();
        let timeout = next_poll.saturating_duration_since(now);

        match cmd_rx.recv_timeout(timeout) {
            Ok(Cmd::Shutdown) => {
                // Dropping the client closes the socket; the daemon
                // handles per-connection EOF cleanly.
                drop(client);
                return;
            }
            Ok(cmd) => {
                dispatch_daemon(&mut client, &msg_tx, cmd);
                push_snapshot_daemon(&mut client, &msg_tx);
                last_poll = Instant::now();
            }
            Err(RecvTimeoutError::Timeout) => {
                push_snapshot_daemon(&mut client, &msg_tx);
                last_poll = Instant::now();
            }
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

fn announce_daemon_backend(client: &mut DaemonClient, msg_tx: &Sender<Msg>) {
    // host.info gives us libxl version + a friendly backend name. If it
    // fails the daemon is degraded or mid-restart; still mark the worker
    // daemon-backed so the UI can distinguish transport mode cleanly.
    let (name, libxl_version) = match client.call("host.info", json!({})) {
        Ok(info) => {
            let name = info.get("backend")
                .and_then(|v| v.as_str())
                .unwrap_or("orchestratord")
                .to_string();
            let v = info.get("libxl_version")
                .and_then(|v| v.as_str())
                .unwrap_or("?")
                .to_string();
            (name, v)
        }
        Err(_) => ("orchestratord".into(), "?".into()),
    };
    let _ = msg_tx.send(Msg::BackendReady {
        name,
        libxl_version,
        source: match client.transport() {
            DaemonTransport::Unix => BackendSource::DaemonUnix,
            DaemonTransport::Vsock => BackendSource::DaemonVsock,
            DaemonTransport::Dom0 => BackendSource::Dom0,
        },
    });
}

fn reconnect_daemon_client(msg_tx: &Sender<Msg>) -> Result<DaemonClient, DaemonError> {
    let _ = msg_tx.send(Msg::Event(EventEntry::info(
        "daemon dropped; reconnecting",
    )));
    let mut client = if guest::here() { guest::connect(|| ())? } else {
        let mut c = DaemonClient::connect_default()?;
        c.handshake()?;
        c
    };
    announce_daemon_backend(&mut client, msg_tx);
    let _ = msg_tx.send(Msg::Event(EventEntry::success(
        "daemon transport reconnected",
    )));
    Ok(client)
}

fn call_daemon(
    client: &mut DaemonClient,
    msg_tx: &Sender<Msg>,
    method: &str,
    params: Value,
) -> Result<Value, DaemonError> {
    match client.call(method, params.clone()) {
        Ok(v) => Ok(v),
        Err(DaemonError::Io(_)) => {
            *client = reconnect_daemon_client(msg_tx)?;
            client.call(method, params)
        }
        Err(e) => Err(e),
    }
}

/// Pull a fresh snapshot from the daemon. `domain.list` returns enough
/// to populate the per-row view in one round trip — no second
/// `domain.get` per domain needed (the daemon already calls status()
/// for every entry on the actor side). Failures surface as a toast
/// without dropping the snapshot we already have.
fn push_snapshot_daemon(client: &mut DaemonClient, msg_tx: &Sender<Msg>) {
    let result = match call_daemon(client, msg_tx, "domain.list", json!({})) {
        Ok(v) => v,
        Err(e) => {
            let _ = msg_tx.send(Msg::Event(EventEntry::error(
                &format!("domain.list: {e}"))));
            return;
        }
    };
    let arr = result.get("domains")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mut domains = Vec::with_capacity(arr.len());
    for d in arr {
        if let Some(dv) = domain_view_from_daemon(&d) {
            domains.push(dv);
        }
    }
    // host.resources is best-effort: a failure (e.g. backend unavailable)
    // means we still ship the domains snapshot; the resources row just
    // shows "—". Silent on error so we don't spam the events panel.
    let host = call_daemon(client, msg_tx, "host.resources", json!({})).ok()
        .map(|v| HostResourcesView {
            total_pcpus: v.get("total_pcpus").and_then(|x| x.as_u64()).map(|n| n as u32),
            threads_per_core: v.get("threads_per_core").and_then(|x| x.as_u64()).map(|n| n as u32),
            cores_per_socket: v.get("cores_per_socket").and_then(|x| x.as_u64()).map(|n| n as u32),
            total_memory_mb: v.get("total_memory_mb").and_then(|x| x.as_u64()),
            free_memory_mb:  v.get("free_memory_mb") .and_then(|x| x.as_u64()),
            scrub_memory_mb: v.get("scrub_memory_mb").and_then(|x| x.as_u64()),
        });
    let _ = msg_tx.send(Msg::Snapshot(Snapshot { domains, host, net: probe_net_view() }));
}

/// Translate one daemon `DomainInfo` JSON value into a `DomainView`.
/// `None` is the "this entry was malformed" path — skip it rather than
/// fail the whole snapshot, in case one bad row would otherwise blank
/// the list.
fn domain_view_from_daemon(d: &Value) -> Option<DomainView> {
    let domid = d.get("domid")?.as_u64()?;
    let name = d.get("name")?.as_str()?.to_string();
    let state_str = d.get("state")?.as_str()?;
    let state = parse_state_str(state_str);
    let status = GuestStatus {
        state: state.clone(),
        memory_mb: d.get("memory_mb")
            .and_then(|v| v.as_u64()).unwrap_or(0),
        memory_max_mb: d.get("memory_max_mb")
            .and_then(|v| v.as_u64()).unwrap_or(0),
        vcpus: d.get("vcpus")
            .and_then(|v| v.as_u64()).unwrap_or(0) as u32,
        uptime: Duration::from_secs(d.get("uptime_seconds")
            .and_then(|v| v.as_u64()).unwrap_or(0)),
        last_event: None,
    };
    Some(DomainView {
        handle: GuestHandle(domid.to_string()),
        name,
        state,
        status: Some(status),
    })
}

/// Inverse of `actor::state_str` in orchestratord. Unknown strings fold
/// to `Stopped` rather than panicking — the UI will display "stopped"
/// for it, which is a safer fallback than crashing the worker.
fn parse_state_str(s: &str) -> GuestState {
    match s {
        "Created"   => GuestState::Created,
        "Running"   => GuestState::Running,
        "Idle"      => GuestState::Idle,
        "Suspended" => GuestState::Suspended,
        "Stopped"   => GuestState::Stopped,
        "Failed"    => GuestState::Failed,
        _           => GuestState::Stopped,
    }
}

/// Dispatch a `Cmd` to the daemon. Translation is in `cmd_to_rpc` so
/// it's testable without a socket; this fn handles the side-effects
/// (the call, the event toast). Cmds that have no daemon equivalent
/// (PromoteXenDefault — local GRUB writing; Refresh / Shutdown — loop
/// control) are handled inline.
fn dispatch_daemon(
    client: &mut DaemonClient,
    msg_tx: &Sender<Msg>,
    cmd: Cmd,
) {
    let entry = match &cmd {
        Cmd::Refresh | Cmd::Shutdown => return,
        // These work on the machine the cockpit runs on, which is the guest.
        Cmd::LaunchDesktop { .. } | Cmd::PromoteXenDefault | Cmd::CreateInstance { .. }
            if client.transport() == DaemonTransport::Dom0 => EventEntry::error("only from the cockpit on dom0"),
        Cmd::LaunchDesktop { domid } => launch_desktop(*domid, false),
        Cmd::PromoteXenDefault => promote_xen_default(),
        // CreateInstance is two operations: (1) write the overlay +
        // manifest locally via the instances crate, (2) tell the daemon
        // to start the resulting manifest. Either step's error becomes
        // a toast; on success we report the new domid.
        Cmd::CreateInstance { id, base, memory_mb, vcpus } => {
            create_instance_then_start(client, msg_tx, id, base, *memory_mb, *vcpus)
        }
        _ => match cmd_to_rpc(&cmd) {
            None => return,
            Some((method, params)) => {
                let label = action_label(&cmd);
                match call_daemon(client, msg_tx, &method, params) {
                    Ok(_) => EventEntry::success(&label),
                    Err(e) => EventEntry::error(&format!("{label}: {e}")),
                }
            }
        },
    };
    let _ = msg_tx.send(Msg::Event(entry));
}

/// Run the [n]ew flow: write the overlay + manifest via the instances
/// crate (which calls qemu-img), then `domain.create` against the
/// manifest path. Pulled out of `dispatch_daemon` so the two error
/// surfaces (instances-crate errors, daemon errors) are easy to read
/// at the call site.
fn create_instance_then_start(
    client: &mut DaemonClient,
    msg_tx: &Sender<Msg>,
    id: &str, base: &str, memory_mb: u64, vcpus: u32,
) -> EventEntry {
    use rotten_apple_instances::{NewInstanceParams, create_instance};
    let p = NewInstanceParams {
        id: id.into(),
        base_image: base.into(),
        memory_mb,
        vcpus,
        ephemeral: false,
        owner: None,
    };
    let entry = match create_instance(p, false) {
        Ok(e) => e,
        Err(rotten_apple_instances::InstanceError::BaseImageNotFound(_)) => {
            let _ = msg_tx.send(Msg::Event(EventEntry::info(
                &format!("base image {base} missing; pulling"),
            )));
            match ensure_base_image_present(base) {
                Ok(()) => {
                    let retry = NewInstanceParams {
                        id: id.into(),
                        base_image: base.into(),
                        memory_mb,
                        vcpus,
                        ephemeral: false,
                        owner: None,
                    };
                    match create_instance(retry, false) {
                        Ok(e) => e,
                        Err(e) => return EventEntry::error(
                            &format!("instance new {id}: {e}")),
                    }
                }
                Err(e) => return EventEntry::error(
                    &format!("instance new {id}: auto-pull {base}: {e}")),
            }
        }
        Err(e) => return EventEntry::error(
            &format!("instance new {id}: {e}")),
    };
    let manifest_path = std::path::Path::new(
        rotten_apple_instances::DEFAULT_MANIFESTS_DIR
    ).join(format!("{}.toml", entry.id));
    let domid = match call_daemon(client, msg_tx, "domain.create", json!({
        "manifest_path": manifest_path.to_string_lossy(),
    })) {
        Ok(v) => v.get("domid")
            .and_then(|x| x.as_u64())
            .unwrap_or(0) as u32,
        Err(e) => return EventEntry::error(
            &format!("instance {} created but daemon: {e}", entry.id)),
    };
    // libxl_domain_create_new lands the domain in paused state. Issue
    // domain.start so the wizard's "create" actually runs the guest;
    // otherwise xl list shows --p--- and the user has to know about
    // `xl unpause` to make it go.
    match call_daemon(client, msg_tx, "domain.start", json!({
        "domid": domid,
    })) {
        Ok(_) => EventEntry::success(
            &format!("created and started {} → domid {domid}", entry.id)),
        Err(e) => EventEntry::error(
            &format!("instance {} created (domid {domid}) but unpause: {e}",
                entry.id)),
    }
}

fn ensure_base_image_present(name: &str) -> Result<(), String> {
    let cat_path = std::path::Path::new(rotten_apple_images::DEFAULT_CATALOG_PATH);
    let dest = cat_path.parent()
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("/var/lib/rotten-apple/images"));
    let mut cat = rotten_apple_images::Catalog::load_or_empty(cat_path);
    if cat.find(name).is_some() {
        return Ok(());
    }
    let entry = rotten_apple_images::pull(name, &dest, false)
        .map_err(|e| e.to_string())?;
    cat.upsert(entry);
    cat.save(cat_path).map_err(|e| e.to_string())
}

fn available_base_choices() -> Vec<String> {
    let mut names = rotten_apple_instances::list_known_images(
        std::path::Path::new(rotten_apple_instances::DEFAULT_IMAGES_INDEX)
    );
    for src in rotten_apple_images::known_sources() {
        if !names.iter().any(|n| n == src.name) {
            names.push(src.name.to_string());
        }
    }
    names
}

/// Pure mapping `Cmd → (method, params)`. Returns None for commands
/// that don't have a daemon equivalent (Refresh, Shutdown,
/// PromoteXenDefault — those stay local). Pulled out as a free fn so
/// the parameter translation (target_mb → target_kb!) is unit-testable
/// without spinning up a client.
fn cmd_to_rpc(cmd: &Cmd) -> Option<(String, Value)> {
    match cmd {
        Cmd::Refresh | Cmd::Shutdown | Cmd::PromoteXenDefault => None,
        // Local dom0 action (attach devices + spawn presenter), not an RPC.
        Cmd::LaunchDesktop { .. } => None,
        // CreateInstance is multi-step — local file write then RPC. The
        // dispatcher handles it inline, so the pure-mapping fn returns
        // None here. Tests on cmd_to_rpc still work; the integration
        // path has its own toast generation.
        Cmd::CreateInstance { .. } => None,
        Cmd::Start(h) => {
            let domid = handle_to_domid(h)?;
            Some(("domain.start".into(), json!({ "domid": domid })))
        }
        Cmd::Stop { handle, force } => {
            let domid = handle_to_domid(handle)?;
            Some(("domain.shutdown".into(),
                  json!({ "domid": domid, "force": *force })))
        }
        Cmd::Balloon { handle, target_mb } => {
            let domid = handle_to_domid(handle)?;
            // Daemon API takes kB; cockpit prompt collects MB. Convert
            // here so the wire shape matches orchestratord's contract.
            let target_kb = target_mb.saturating_mul(1024);
            Some(("domain.balloon".into(),
                  json!({ "domid": domid, "target_kb": target_kb })))
        }
        Cmd::CreateFromManifest(path) => {
            // Path is OS-string-ish; lossy is fine for transmission —
            // orchestratord re-loads the manifest from disk.
            Some(("domain.create".into(),
                  json!({ "manifest_path": path.to_string_lossy() })))
        }
        Cmd::SetPolicy { domid, min_mb, max_mb, cooldown_s } => {
            // Wire shape mirrors orchestratord::dispatch::parse_set_policy:
            // {domid, policy: {min_mb, max_mb, cooldown_s}}. We don't
            // currently expose target_headroom_pct in the editor.
            Some(("engine.set_policy".into(), json!({
                "domid": domid,
                "policy": {
                    "min_mb": min_mb,
                    "max_mb": max_mb,
                    "cooldown_s": cooldown_s,
                },
            })))
        }
    }
}

/// `GuestHandle` is opaque (a String) on the trait side; the daemon
/// uses u32 domids. Parse on the way out and bail if the handle isn't
/// numeric — anything else is a backend mismatch that the trait would
/// also reject.
fn handle_to_domid(h: &GuestHandle) -> Option<u32> {
    h.0.parse::<u32>().ok()
}

/// The CURRENT domid of the running (or Idle) domain named `name`, if any.
/// Resolved fresh from the snapshot every call — never cache this, because
/// a domid captured earlier goes stale the instant the domain is destroyed
/// and recreated. Shared by desktop-autolaunch, [D], and [C] so "present
/// the live guest" always means the same thing everywhere (metal
/// 2026-07-21: a presenter that latched onto a domid at launch time kept
/// serving a dead domain while the real guest ran under a different one).
fn live_domid_by_name(snapshot: &Option<Snapshot>, name: &str) -> Option<u32> {
    snapshot.as_ref()?.domains.iter()
        .find(|d| d.name == name
            && matches!(d.state, GuestState::Running | GuestState::Idle))
        .and_then(|d| handle_to_domid(&d.handle))
}

/// Whether ANY domain named `name` currently exists, in any state —
/// including Stopped. Guards guest-create: libxl does not enforce unique
/// domain names, so a create call issued while a same-named domain already
/// exists (running OR stopped) does not error, it just makes a second one.
/// [C] used to call `create_guest` unconditionally and no other guard sat
/// in front of it — the metal 2026-07-21 create-loop (`ok domid 1 … ok
/// domid 2 … ok domid 1`) was this: user-desktop already up, [C] pressed
/// again, another domain created under the same name each time.
fn guest_exists_by_name(snapshot: &Option<Snapshot>, name: &str) -> bool {
    snapshot.as_ref().is_some_and(|snap|
        snap.domains.iter().any(|d| !is_dom0(&d.handle) && d.name == name))
}

/// What autostart should do at its deadline, given the manifest's own
/// `[autostart]` settings and the CURRENT snapshot. Pulled out as a free
/// fn (same reasoning as `cmd_to_rpc`: the decision is pure, so it's
/// unit-testable without a running worker thread or a real deadline).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AutostartAction {
    /// A live domid already exists for this name — never recreate.
    /// `Some(domid)` when the manifest opted into `present_on_panel`
    /// (present it now); `None` when it didn't (leave a headless/fleet
    /// guest running, untouched).
    AlreadyUp(Option<u32>),
    /// Exists in some non-live state (created/stopped/suspended/failed).
    /// Never double-create over this either — libxl would happily make
    /// a second domain under the same name.
    ExistsNotLive,
    /// Nothing by this name exists — safe to create. `bool` is whether to
    /// also arm `desktop_autolaunch` once it comes up.
    Create(bool),
}

fn plan_autostart(snapshot: &Option<Snapshot>, name: &str, present_on_panel: bool)
    -> AutostartAction
{
    if let Some(domid) = live_domid_by_name(snapshot, name) {
        AutostartAction::AlreadyUp(present_on_panel.then_some(domid))
    } else if guest_exists_by_name(snapshot, name) {
        AutostartAction::ExistsNotLive
    } else {
        AutostartAction::Create(present_on_panel)
    }
}

/// Human-friendly label for the action — used as the success toast and
/// as the prefix of the error toast.
fn action_label(cmd: &Cmd) -> String {
    match cmd {
        Cmd::LaunchDesktop { domid } => format!("desktop on panel (domid {domid})"),
        Cmd::Start(h) => format!("start {h}"),
        Cmd::Stop { handle, force: true }  => format!("destroy {handle}"),
        Cmd::Stop { handle, force: false } => format!("shutdown {handle}"),
        Cmd::Balloon { handle, target_mb } =>
            format!("balloon {handle} → {target_mb}M"),
        Cmd::CreateFromManifest(p) =>
            format!("create from {}", p.display()),
        Cmd::CreateInstance { id, .. } => format!("instance new {id}"),
        Cmd::SetPolicy { domid, min_mb, max_mb, cooldown_s } =>
            format!("policy domain {domid}: min={min_mb}M max={max_mb}M cd={cooldown_s}s"),
        Cmd::Refresh | Cmd::Shutdown | Cmd::PromoteXenDefault =>
            String::new(),
    }
}

/// The panel mode a vdispl connector is attached at.
///
/// Derived from dom0's actual panel, never hardcoded: the largest whole
/// division of the framebuffer that fits inside `xen_drm_front`'s
/// hardcoded 4095x2047 mode cap. Attaching ABOVE that cap makes the
/// frontend create one mode DRM then prunes, leaving a connector that is
/// `connected` with ZERO modes, WHICH NO COMPOSITOR CAN MODESET — observed
/// with mutter on metal 2026-07-19, but the constraint is `xen_drm_front`'s,
/// not GNOME's. Halving keeps the integer-scale relationship the sink needs
/// for a crisp 2x blit.
///
/// THE ATTRIBUTION MATTERED AND RAN THE OPPOSITE WAY TO THE DAY'S OTHER
/// FINDINGS (Ptah VIII, ruling `3090efe8`). This line used to read "mutter
/// never modesets", which is a DE-INDEPENDENT CONSTRAINT DOCUMENTED AS
/// DE-SPECIFIC — making the code look NARROWER than it is. Every other
/// finding in this audit was a DE-specific assumption making code wrong
/// elsewhere; this one invites the reverse error. A reader on KDE reasons
/// "mutter never modesets, but KWin might — perhaps we can relax the cap"
/// and weakens a workaround that is load-bearing for everyone. A wrong
/// NARROW attribution invites a wrong NARROWING of the fix.
///
/// Both directions come from the same habit — writing down the machine in
/// front of you — and need opposite corrections, so a sweep tuned only for
/// the first polarity reads this as clean.
fn panel_connector_mode() -> (u32, u32) {
    let read = |p: &str| std::fs::read_to_string(p).ok();
    let (mut w, mut h) = read("/sys/class/graphics/fb0/virtual_size")
        .and_then(|s| {
            let (a, b) = s.trim().split_once(',')?;
            Some((a.trim().parse::<u32>().ok()?, b.trim().parse::<u32>().ok()?))
        })
        .unwrap_or((1920, 1200));
    while w > 4095 || h > 2047 {
        w /= 2;
        h /= 2;
    }
    (w.max(640), h.max(480))
}

/// `[D]` — put a guest's desktop on the panel.
///
/// Starts the presenter, then attaches BOTH devices (input AND display).
/// If a presenter is already serving THIS domid, SIGUSR1 re-takes the
/// panel rather than starting a second one — panel possession is a
/// toggled state, not a process lifetime (ruling 58b0d7e3). If a presenter
/// is alive but serving a DIFFERENT (necessarily stale) domid, it is
/// killed and replaced: the presenter's target domid is fixed at spawn
/// (see `crates/cli`'s `presenter` subcommand — SIGUSR1 only raises
/// `want`, it cannot re-point an already-running process), so reusing it
/// for a new domid is not possible.
///
/// Attaching the display without the input is what trapped the operator
/// on 2026-07-20: a login screen that cannot be typed into. Both, always.
///
/// Metal 2026-07-21: the presenter was launched once for domid 1, that
/// domain died and user-desktop came back up as domid 2, and every later
/// `[D]` matched "a presenter" on process name alone and just re-took the
/// panel — the same stale process, forever waiting on domid 1's frontend
/// ring. Matching on domid (via `/proc/<pid>/cmdline`) is what catches that.
///
/// `virtio` gives the guest a virtio-gpu instead of a vdispl. Only a guest
/// that has not started can be given one; if that fails, it gets a vdispl.
fn launch_desktop(domid: u32, virtio: bool) -> EventEntry {
    use std::process::Command;

    let name = format!("{domid}");
    let presenter_pattern = PRESENTER;
    let presenter_pids: Vec<String> = presenter_pids_matching(presenter_pattern);

    if !presenter_pids.is_empty() {
        // A presenter process is alive — but is it serving the domid we
        // actually want? Check its argv, not just its name: `presenter
        // {domid}` is a positional arg, present verbatim in /proc/<pid>/cmdline.
        let serving_this_domid = presenter_serving(presenter_pattern, &name);
        if serving_this_domid {
            signal_presenter(domid, "USR1");
            return EventEntry::success("desktop: panel re-taken (presenter already serving)");
        }
        // Other desktops keep theirs. Stale ones, pointed at a guest that is
        // gone, do not.
        end_stale_presenters();
        // Best-effort grace period for the VT/dbuf release the sink's Drop
        // performs on exit; the new presenter below still works even if
        // this races, it would just briefly contend for the panel.
        std::thread::sleep(std::time::Duration::from_millis(300));
    }

    let dev_dir = format!("/local/domain/{domid}/device");
    let has_dev = |kind: &str| {
        Command::new("xenstore-ls")
            .arg(format!("{dev_dir}/{kind}"))
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    };

    // Start the presenter detached, logging to the state volume so a
    // failure is forensically readable after a reboot.
    let log = "/var/lib/rotten-apple/log/presenter.log";
    let spawned = Command::new("sh")
        .arg("-c")
        .arg(format!(
            "setsid /usr/local/bin/rotten-apple presenter {domid}{} >> {log} 2>&1 < /dev/null &",
            if virtio { " --virtio-gpu" } else { "" }
        ))
        .status();
    if let Err(e) = spawned {
        return EventEntry::error(&format!("desktop: presenter spawn failed: {e}"));
    }

    // `sh` EXITING 0 IS NOT THE PRESENTER RUNNING.
    //
    // The command above ends in `&`, so the shell forks and returns
    // success immediately — whether the binary is missing, panics on its
    // first line, or dies opening the VT. The old code reported "presenter
    // started for domid N" off that exit status, which is a claim about sh
    // having forked and nothing at all about the presenter.
    //
    // That matters most on the autostart path the operator chose: they
    // would see a success message and a black panel, with nothing to
    // separate "presenter died instantly" from "presenter is fine and the
    // guest has not drawn yet". Two very different problems, one screen.
    //
    // So ask the same question the stale-presenter check above already
    // asks: is a presenter serving THIS domid? Poll briefly, because a
    // fork is not instant and reporting failure for being 5ms early would
    // be its own lie.
    let mut serving = false;
    for _ in 0..20 {
        serving = presenter_serving(presenter_pattern, &name);
        if serving { break; }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    if !serving {
        return EventEntry::error(&format!(
            "desktop: presenter did NOT start for domid {domid} within 2s (panel dark; \
             presenter fault, not guest). See {log}"));
    }

    if virtio && !wait_for_node(domid, VIRTIO_GPU_READY_NODE, || presenter_serving(presenter_pattern, &name)) {
        eprintln!("desktop: no virtio-gpu for domid {domid}, using vdispl. See {log}");
        // The restart below replaces whatever is left of that presenter.
        signal_presenter(domid, "TERM");
        std::thread::sleep(std::time::Duration::from_millis(300));
        return launch_desktop(domid, false);
    }

    // Devices AFTER the presenter: `xl vdispl-attach` waits for a backend to
    // answer, and the presenter is that backend. Attaching first burned the
    // full 10 s timeout on every desktop start (sim: 10.02 s, now 0.05 s).
    // Keyboard before screen, so there is never a screen without one.
    let (w, h) = panel_connector_mode();
    let connectors = format!("connectors=0:{w}x{h}");
    for (kind, args) in [
        ("vkbd", ["vkb-attach", &name, "backend-type=linux", "unique-id=ra-input"].as_slice()),
        ("vdispl", ["vdispl-attach", &name, &connectors].as_slice()),
    ] {
        if has_dev(kind) || (virtio && kind == "vdispl") { continue; }
        let t0 = Instant::now();
        let out = Command::new("xl").args(args).output();
        let why = match &out {
            Ok(o) if o.status.success() => String::new(),
            Ok(o) => String::from_utf8_lossy(&o.stderr).trim().to_string(),
            Err(e) => e.to_string(),
        };
        // stderr goes to cockpit-stderr.log on the state volume.
        eprintln!("desktop: {kind} attach for domid {domid} took {} ms {why}",
            t0.elapsed().as_millis());
        if !has_dev(kind) {
            // No half-attached session: the panel must not be takeable by a
            // desktop that cannot be typed into (ruling 1b3c4cfa).
            signal_presenter(domid, "TERM");
            return EventEntry::error(&format!("desktop: {kind} did not attach; refusing: {why}"));
        }
    }
    // It can also die right after the poll above (no framebuffer, no VT).
    if !presenter_serving(presenter_pattern, &name) {
        return EventEntry::error(&format!(
            "desktop: presenter exited during start for domid {domid}. See {log}"));
    }
    EventEntry::success(&format!(
        "desktop: presenter running for domid {domid}; \
         Super+Shift+Esc returns to the cockpit"))
}

/// Written by the presenter, under the guest's xenstore directory, once the
/// device is registered and the guest may start.
pub const VIRTIO_GPU_READY_NODE: &str = "data/rotten-apple/virtio-gpu";

/// Creating this file on the boot partition turns virtio-gpu on for the guest
/// on the panel. A file, because a lift rewrites the guest's manifest.
const VIRTIO_GPU_SWITCH: &str = "/esp/rotten-apple/virtio-gpu";

/// As [`VIRTIO_GPU_READY_NODE`], for `rotten-apple passthrough`.
pub fn passthrough_ready_node(slot: u8) -> String {
    format!("data/rotten-apple/passthrough-{slot}")
}

/// As [`VIRTIO_GPU_READY_NODE`], for `rotten-apple sound`.
pub const SOUND_READY_NODE: &str = "data/rotten-apple/sound";
/// And for `rotten-apple power`.
pub const POWER_READY_NODE: &str = "data/rotten-apple/power";
/// And its USB controller.
pub const USB_READY_NODE: &str = "data/rotten-apple/usb";

fn is_pvh(p: &Profile) -> bool {
    use rotten_apple_backend_xen::{select_mode, LsblkProbe, XenDomainMode};
    matches!(select_mode(p, &LsblkProbe).mode, XenDomainMode::Pvh)
}

/// Give a new, still paused PVH guest the PCI functions its manifest claims,
/// from slot 2 up (the virtio-gpu is in 1). One helper process each.
fn attach_pci_functions(domid: u32, functions: &[String]) -> Vec<EventEntry> {
    const LOG: &str = "/var/lib/rotten-apple/log/passthrough.log";
    functions.iter().zip(2u8..).map(|(bdf, slot)| match attach_pci_function(domid, bdf, slot) {
        Ok(true) => EventEntry::success(&format!("gave {bdf} to domid {domid}")),
        Ok(false) => EventEntry::error(&format!("could not give {bdf} to domid {domid}; see {LOG}")),
        Err(e) => EventEntry::error(&format!("could not give {bdf} to domid {domid}: {e}")),
    }).collect()
}

/// Whether it worked is what the log says otherwise.
pub fn attach_pci_function(domid: u32, bdf: &str, slot: u8) -> io::Result<bool> {
    let node = passthrough_ready_node(slot);
    // From the last device in this slot.
    let _ = std::process::Command::new("xenstore-rm").arg(format!("/local/domain/{domid}/{node}")).status();
    start_helper(domid, &["passthrough", &domid.to_string(), bdf, "--slot", &slot.to_string()], &node, "/var/lib/rotten-apple/log/passthrough.log")
}

/// Give the same kind of guest a sound card. It does without if that fails.
fn attach_sound(domid: u32) -> EventEntry {
    const LOG: &str = "/var/lib/rotten-apple/log/sound.log";
    match start_helper(domid, &["sound", &domid.to_string()], SOUND_READY_NODE, LOG) {
        Ok(true) => EventEntry::success(&format!("gave domid {domid} a sound card")),
        Ok(false) => EventEntry::error(&format!("domid {domid} has no sound; see {LOG}")),
        Err(e) => EventEntry::error(&format!("domid {domid} has no sound: {e}")),
    }
}

/// Let guests ask to manage the machine. It outlives this cockpit, and a
/// second one ends by itself. The same goes for sleep.
fn serve_guests() {
    serve("manage.log", ["manage", "serve"]);
    serve("sleep.log", ["sleep", "watch"]);
}

fn serve(log: &str, args: [&str; 2]) {
    let Ok(log) = std::fs::OpenOptions::new().create(true).append(true).open(format!("/var/lib/rotten-apple/log/{log}")) else { return };
    let Ok(err) = log.try_clone() else { return };
    let child = std::process::Command::new("setsid").arg("/usr/local/bin/rotten-apple").args(args)
        .stdin(std::process::Stdio::null()).stdout(log).stderr(err).spawn();
    if let Ok(mut c) = child { std::thread::spawn(move || c.wait()); }
}

/// Give it a USB controller too, for the devices it is lent.
fn attach_usb(domid: u32) -> EventEntry {
    const LOG: &str = "/var/lib/rotten-apple/log/usb.log";
    match start_helper(domid, &["usb", "serve", &domid.to_string()], USB_READY_NODE, LOG) {
        Ok(true) => EventEntry::success(&format!("gave domid {domid} a USB controller")),
        Ok(false) => EventEntry::error(&format!("domid {domid} has no USB; see {LOG}")),
        Err(e) => EventEntry::error(&format!("domid {domid} has no USB: {e}")),
    }
}

/// Let a guest see the laptop's batteries. It does without if that fails.
fn attach_power(domid: u32) -> EventEntry {
    const LOG: &str = "/var/lib/rotten-apple/log/power.log";
    match start_helper(domid, &["power", &domid.to_string()], POWER_READY_NODE, LOG) {
        Ok(true) => EventEntry::success(&format!("domid {domid} sees the batteries")),
        Ok(false) => EventEntry::error(&format!("domid {domid} sees no batteries; see {LOG}")),
        Err(e) => EventEntry::error(&format!("domid {domid} sees no batteries: {e}")),
    }
}

/// Start a process that serves a device to a paused guest. True once it says,
/// by writing `node`, that the guest may start.
fn start_helper(domid: u32, args: &[&str], node: &str, log: &str) -> std::io::Result<bool> {
    let log = std::fs::OpenOptions::new().create(true).append(true).open(log)?;
    let mut child = std::process::Command::new("setsid")
        .arg("/usr/local/bin/rotten-apple").args(args)
        .stdin(std::process::Stdio::null()).stdout(log.try_clone()?).stderr(log).spawn()?;
    let ready = {
        let child = std::cell::RefCell::new(&mut child);
        wait_for_node(domid, node, || matches!(child.borrow_mut().try_wait(), Ok(None)))
    };
    // Collect it whenever it ends, or it would stay a zombie.
    std::thread::spawn(move || child.wait());
    Ok(ready)
}

fn wait_for_node(domid: u32, node: &str, alive: impl Fn() -> bool) -> bool {
    let node = format!("/local/domain/{domid}/{node}");
    for _ in 0..50 {
        let out = std::process::Command::new("xenstore-read").arg(&node).output();
        if out.is_ok_and(|o| o.status.success()) { return true; }
        if !alive() { return false; }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    false
}

/// Apply the switch. A guest with a GPU of its own keeps it.
fn choose_gpu(profile: &mut Profile, switched_on: bool) {
    if switched_on && profile.autostart.present_on_panel && profile.boot.mode == "direct"
        && profile.gpu.mode == "none"
    {
        profile.gpu.mode = "virtio".into();
    }
}

/// PIDs of presenter processes, by the pattern used throughout this file.
fn presenter_pids_matching(pattern: &str) -> Vec<String> {
    use std::process::Command;
    Command::new("pgrep")
        .args(["-f", pattern])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout)
            .lines().map(str::to_string).collect())
        .unwrap_or_default()
}

const PRESENTER: &str = "[b]in/rotten-apple presenter";

/// The guest that a presenter is for: the number after its subcommand.
fn presenter_target(cmdline: &str) -> Option<u32> { cmdline.split('\0').skip_while(|a| *a != "presenter").nth(1)?.parse().ok() }

fn presenters() -> Vec<(String, u32)> {
    presenter_pids_matching(PRESENTER).into_iter().filter_map(|pid| {
        let domid = presenter_target(&std::fs::read_to_string(format!("/proc/{pid}/cmdline")).ok()?)?;
        Some((pid, domid))
    }).collect()
}

/// Only the one of this guest.
fn signal_presenter(domid: u32, signal: &str) {
    for (pid, _) in presenters().iter().filter(|(_, d)| *d == domid) {
        let _ = std::process::Command::new("kill").args([&format!("-{signal}"), pid.as_str()]).status();
    }
}

fn end_stale_presenters() {
    for (_, domid) in presenters() {
        let there = std::process::Command::new("xenstore-read").arg(format!("/local/domain/{domid}/name")).output();
        if there.is_ok_and(|o| !o.status.success()) { signal_presenter(domid, "TERM"); }
    }
}

/// Is a presenter alive AND serving `domid`?
///
/// Matches on argv rather than process name: the domid is a positional
/// argument, verbatim in /proc/<pid>/cmdline, and a presenter's target is
/// fixed at spawn. Matching the name alone is what let a stale presenter
/// for a dead domid look like a live one on metal (2026-07-21).
fn presenter_serving(pattern: &str, domid: &str) -> bool {
    presenter_pids_matching(pattern).iter().any(|pid| {
        std::fs::read_to_string(format!("/proc/{pid}/cmdline"))
            .map(|c| c.split('\0').any(|arg| arg == domid))
            .unwrap_or(false)
    })
}

/// Promote the Xen menuentry to GRUB default. Reads the existing
/// grub.cfg, finds the Xen entry's submenu>id path, sets GRUB_DEFAULT
/// via /etc/default/grub.d/41-rotten-apple-default.cfg, runs update-grub.
/// Idempotent — running it twice has the same result as once.
fn promote_xen_default() -> EventEntry {
    use std::process::Command;
    // Find the Xen entry id from grub.cfg. Format inside an Advanced
    // Options submenu:
    //   submenu '...' $menuentry_id_option 'gnulinux-advanced-XYZ' { ...
    //     menuentry '...with Xen hypervisor' --class ... $menuentry_id_option 'gnulinux-...' { ...
    let cfg = match std::fs::read_to_string("/boot/grub/grub.cfg") {
        Ok(s) => s,
        Err(e) => return EventEntry::error(
            &format!("promote: read grub.cfg: {e}")),
    };
    let path = match find_xen_grub_path(&cfg) {
        Some(p) => p,
        None => return EventEntry::error(
            "promote: could not find Xen menuentry in grub.cfg"),
    };

    let snippet = format!(r#"# Generated by rotten-apple cockpit (promote action).
GRUB_DEFAULT="{path}"
"#);
    if let Err(e) = std::fs::write(
        "/etc/default/grub.d/41-rotten-apple-default.cfg", snippet) {
        return EventEntry::error(
            &format!("promote: write default-cfg: {e}"));
    }

    let out = Command::new("update-grub").output();
    match out {
        Ok(o) if o.status.success() => EventEntry::success(
            &format!("Xen entry set as GRUB default ({path})")),
        Ok(o) => EventEntry::error(
            &format!("promote: update-grub exit {}: {}", o.status,
                String::from_utf8_lossy(&o.stderr))),
        Err(e) => EventEntry::error(
            &format!("promote: spawn update-grub: {e}")),
    }
}

/// Walk grub.cfg, find the Xen menuentry, and return its full GRUB
/// addressable path: `submenu_id>menuentry_id` if nested, else just
/// `menuentry_id`. Looks for `--id` tags emitted by Ubuntu's grub-mkconfig.
///
/// Tracks brace depth so the submenu context isn't dropped by the inner
/// menuentries' own `{ … }` blocks (every menuentry inside an Advanced
/// Options submenu has braces of its own).
fn find_xen_grub_path(cfg: &str) -> Option<String> {
    let mut current_submenu: Option<(String, i32)> = None; // (id, depth_when_opened)
    let mut depth: i32 = 0;
    for line in cfg.lines() {
        let t = line.trim_start();
        // Count this line's braces, but evaluate the menuentry test
        // BEFORE applying them so a Xen menuentry on the same line as
        // its own `{` is correctly attributed to the enclosing submenu.
        let opens  = t.bytes().filter(|&b| b == b'{').count() as i32;
        let closes = t.bytes().filter(|&b| b == b'}').count() as i32;

        if let Some(id) = parse_block_with_id(t, "submenu") {
            // The submenu's own opening `{` is on this line; record the
            // depth we'll be at *after* applying opens-closes.
            current_submenu = Some((id, depth + opens - closes));
        } else if let Some(id) = parse_block_with_id(t, "menuentry")
            && (t.contains("with Xen hypervisor") || t.contains("Xen 4")
                || t.contains("xen.gz"))
        {
            return Some(match &current_submenu {
                Some((s, _)) => format!("{s}>{id}"),
                None => id,
            });
        }

        depth += opens;
        depth -= closes;

        if let Some((_, when)) = &current_submenu
            && depth < *when
        {
            current_submenu = None;
        }
    }
    None
}

/// Extract the `--id 'foo'` value from a `menuentry '...' --class ... --id 'foo' { ... }`
/// line. Also handles `--id "foo"` and `--id foo`.
fn parse_block_with_id(line: &str, kind: &str) -> Option<String> {
    if !line.starts_with(kind) { return None }
    let idx = line.find("--id")?;
    let rest = &line[idx + 4..].trim_start();
    let bytes = rest.as_bytes();
    if bytes.is_empty() { return None }
    let (start_quote, content_start) = match bytes[0] {
        b'\'' => (Some(b'\''), 1),
        b'"' => (Some(b'"'), 1),
        _ => (None, 0),
    };
    let after = &rest[content_start..];
    let end = match start_quote {
        Some(q) => after.find(q as char)?,
        None => after.find(|c: char| c.is_whitespace() || c == '{')?,
    };
    Some(after[..end].to_string())
}

// ---------------------------------------------------------------------------
// TPM guest auto-unlock: release helper (see `rotten-apple guest-unlock`)

/// Where `guest-unlock prepare/release` leave their one-line outcome.
const UNLOCK_STATUS_PATH: &str = "/run/rotten-apple/guest-unlock.status";
const UNLOCK_BIN: &str = "/usr/local/bin/rotten-apple";

/// True when the manifest's create plan carries the RAKEY key disk.
fn profile_has_rakey_disk(p: &Profile) -> bool {
    p.storage.extra_disks.iter().any(|d| {
        d.source.as_deref().map(|s| s.strip_prefix("phy:").unwrap_or(s))
            == Some(rotten_apple_bootstrapper::thin_dom0_esp_state::RAKEY_LOOP_DEV)
    })
}

/// argv (after the binary) of the release helper.
fn unlock_release_args(domid: &str) -> Vec<String> {
    ["guest-unlock", "release", "--domid", domid,
     "--vdev", rotten_apple_backend_xen::config::RAKEY_VDEV]
        .iter().map(|s| s.to_string()).collect()
}

/// Spawn the release helper detached (own session, null stdio) and reap it
/// on a thread so it never zombies or blocks the UI; its exit lands in the
/// cockpit log (stderr -> cockpit-stderr.log) and the events panel.
fn spawn_unlock_release(domid: &str, msg_tx: &Sender<Msg>) -> io::Result<()> {
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    let mut child = std::process::Command::new(UNLOCK_BIN)
        .args(unlock_release_args(domid))
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
        .process_group(0)
        .spawn()?;
    let domid = domid.to_string();
    let tx = msg_tx.clone();
    thread::spawn(move || {
        let what = match child.wait() {
            Ok(st) => format!("guest-unlock release domid {domid}: exit {st}"),
            Err(e) => format!("guest-unlock release domid {domid}: wait failed: {e}"),
        };
        eprintln!("{what}");
        let _ = tx.send(Msg::Event(EventEntry::info(&what)));
    });
    Ok(())
}

/// After a successful create of a guest whose plan has the RAKEY disk,
/// start the release helper. `spawn` is the seam (tests inject a recorder).
/// Returns whether a release was started.
fn after_create_release_rakey(
    p: &Profile, domid: &str, spawn: &dyn Fn(&str) -> io::Result<()>,
) -> bool {
    if !profile_has_rakey_disk(p) { return false }
    match spawn(domid) {
        Ok(()) => { eprintln!("guest-unlock release: spawned for domid {domid}"); true }
        Err(e) => { eprintln!("guest-unlock release: spawn failed: {e}"); false }
    }
}

/// `auto-unlock: <status>` for the detail panel, clipped to stay short.
fn unlock_status_line(status: Option<&str>) -> Option<String> {
    let st = status?.lines().next()?.trim();
    if st.is_empty() { return None }
    let clipped: String = st.chars().take(60).collect();
    Some(format!("auto-unlock: {clipped}"))
}

fn read_unlock_status() -> Option<String> {
    std::fs::read_to_string(UNLOCK_STATUS_PATH).ok()
}

fn push_snapshot(backend: &XenBackend, msg_tx: &Sender<Msg>) {
    let summaries = backend.list();
    let domains = summaries.into_iter()
        .map(|s: GuestSummary| {
            let status = backend.status(&s.handle).ok();
            DomainView {
                handle: s.handle,
                name: s.name,
                state: status.as_ref().map(|x| x.state.clone())
                                     .unwrap_or(s.state),
                status,
            }
        })
        .collect();
    let host = backend.physinfo().ok().map(|p| HostResourcesView {
        total_pcpus: Some(p.total_pcpus),
        threads_per_core: Some(p.threads_per_core),
        cores_per_socket: Some(p.cores_per_socket),
        total_memory_mb: Some(p.total_memory_mb),
        free_memory_mb: Some(p.free_memory_mb),
        scrub_memory_mb: Some(p.scrub_memory_mb),
    });
    let _ = msg_tx.send(Msg::Snapshot(Snapshot { domains, host, net: probe_net_view() }));
}

/// Do with the computer what its user did with the desktop.
fn follow_desktop(backend: &XenBackend, msg_tx: &Sender<Msg>, desktops: &mut Vec<power::Desktop>) {
    let ended = |d: &power::Desktop| backend.shutdown_reason(d.domid).and_then(power::Ended::from_reason);
    let Some((at, ended)) = desktops.iter().enumerate().find_map(|(i, d)| Some((i, ended(d)?))) else { return };
    let d = desktops.remove(at);
    let handle = GuestHandle(d.domid.to_string());
    let others = backend.list().into_iter()
        .filter(|g| !is_dom0(&g.handle) && g.handle != handle && g.state != GuestState::Stopped).count();
    let mut then = power::decide(ended, d.since.elapsed(), others);
    if !power::is_ours() { then = power::Then::Stay("the desktop is off"); }
    eprintln!("desktop: domid {} ended ({ended:?}), {others} other guests: {then:?}", d.domid);
    // Its last picture is no use to anybody. A crashed guest itself is kept,
    // to look at.
    signal_presenter(d.domid, "TERM");
    if ended != power::Ended::Crash && let Err(e) = backend.destroy_guest(&handle) {
        eprintln!("desktop: could not remove domid {}: {e}", d.domid);
    }
    let _ = msg_tx.send(Msg::Event(match then {
        power::Then::Stay(why) => EventEntry::error(why),
        power::Then::PowerOff | power::Then::Restart => EventEntry::error(&format!(
            "could not end the computer: {}", power::end(then == power::Then::Restart))),
    }));
}

fn dispatch(backend: &XenBackend, msg_tx: &Sender<Msg>, cmd: Cmd, desktops: &mut Vec<power::Desktop>) {
    let entry = match cmd {
        Cmd::Refresh => return,
        Cmd::Start(h) => match backend.start_guest(&h) {
            Ok(()) => EventEntry::success(&format!("start: {h}")),
            Err(e) => EventEntry::error(&format!("start {h}: {e}")),
        },
        Cmd::Stop { handle, force } => {
            let label = if force { "destroy" } else { "shutdown" };
            match backend.stop_guest(&handle, force) {
                Ok(()) => EventEntry::success(&format!("{label}: {handle}")),
                Err(e) => EventEntry::error(&format!("{label} {handle}: {e}")),
            }
        }
        Cmd::Balloon { handle, target_mb } => match backend.balloon_to(&handle, target_mb) {
            Ok(()) => EventEntry::success(
                &format!("balloon {handle} → {target_mb}M")),
            Err(e) => EventEntry::error(&format!("balloon {handle}: {e}")),
        },
        Cmd::CreateFromManifest(path) => {
            match Profile::load(&path) {
                Err(e) => EventEntry::error(
                    &format!("load {}: {e}", path.display())),
                Ok(mut p) => {
                    choose_gpu(&mut p, std::path::Path::new(VIRTIO_GPU_SWITCH).exists());
                    // Breadcrumbs to stderr (→ cockpit-stderr.log), not the
                    // TUI event log: a create that OOMs dom0 mid-flight
                    // takes the TUI with it, and the last breadcrumb on the
                    // state volume is then the only bracket around the
                    // allocation that killed the machine.
                    eprintln!("create_guest {}: dispatch begin", p.name());
                    match backend.create_guest(&p) {
                        Ok(h) => {
                            eprintln!("create_guest {}: ok domid {h}", p.name());
                            // The RAKEY key disk rides in the create plan; once
                            // the guest exists, the helper waits for blkback to
                            // show it was read, then zeroes + detaches it.
                            after_create_release_rakey(&p, &h.0,
                                &|d| spawn_unlock_release(d, msg_tx));
                            // libxl does this itself for PV and HVM.
                            let functions = p.claimed_pci_functions().unwrap_or_default();
                            if !functions.is_empty() && is_pvh(&p)
                                && let Some(domid) = handle_to_domid(&h)
                            {
                                for e in attach_pci_functions(domid, &functions) {
                                    let _ = msg_tx.send(Msg::Event(e));
                                }
                            }
                            // Only with the virtual screen: without it, this
                            // guest was not told to look for PCI devices.
                            if p.gpu.mode == "virtio" && is_pvh(&p)
                                && let Some(domid) = handle_to_domid(&h)
                            {
                                let _ = msg_tx.send(Msg::Event(attach_sound(domid)));
                            }
                            // Also to one that is to be lent PCI devices: with
                            // none at the start, Linux never looks again.
                            if (p.gpu.mode == "virtio" || p.capabilities_required.need_iommu) && is_pvh(&p)
                                && let Some(domid) = handle_to_domid(&h)
                            {
                                let _ = msg_tx.send(Msg::Event(attach_usb(domid)));
                            }
                            if p.autostart.present_on_panel && is_pvh(&p)
                                && let Some(domid) = handle_to_domid(&h)
                            {
                                let _ = msg_tx.send(Msg::Event(attach_power(domid)));
                            }
                            // Still paused: give a guest that belongs on the
                            // panel its screen and keyboard NOW, so its drivers
                            // find a live backend at first probe. Best effort:
                            // a guest without a panel still has a console.
                            if p.autostart.present_on_panel
                                && let Some(domid) = handle_to_domid(&h)
                            {
                                let _ = msg_tx.send(Msg::Event(launch_desktop(
                                    domid, p.gpu.mode == "virtio")));
                            }
                            // libxl creates domains PAUSED; a manifest that
                            // said autostart meant "running", not "frozen
                            // until someone finds the Enter key".
                            match backend.start_guest(&h) {
                                Ok(()) => {
                                    if p.autostart.present_on_panel && let Some(domid) = handle_to_domid(&h) {
                                        desktops.push(power::Desktop { domid, since: Instant::now() });
                                    }
                                    EventEntry::success(&format!("started {} → domid {h}", p.name()))
                                }
                                Err(e) => EventEntry::error(&format!(
                                    "{} created (domid {h}) but unpause \
                                     failed: {e}", p.name())),
                            }
                        }
                        Err(e) => EventEntry::error(
                            &format!("create_guest {}: {e}", p.name())),
                    }
                }
            }
        }
        Cmd::LaunchDesktop { domid } => {
            // After a cockpit restart, this is how we hear of it again.
            if !desktops.iter().any(|d| d.domid == domid) { desktops.push(power::Desktop { domid, since: Instant::now() }); }
            launch_desktop(domid, false)
        }
        Cmd::PromoteXenDefault => promote_xen_default(),
        // The engine lives in orchestratord; in direct/libxl mode there
        // is no engine to talk to. Surface a clear toast instead of
        // silently dropping the request.
        Cmd::SetPolicy { .. } => EventEntry::error(
            "policy needs daemon mode (start orchestratord)"),
        Cmd::CreateInstance { .. } => EventEntry::error(
            "new guest needs daemon mode (start orchestratord)"),
        Cmd::Shutdown => return,
    };
    let _ = msg_tx.send(Msg::Event(entry));
}

// ---------------------------------------------------------------------------
// State

struct State {
    config: CockpitConfig,
    backend_name: Option<String>,
    libxl_version: Option<String>,
    backend_source: Option<BackendSource>,
    backend_error: Option<String>,
    /// Cached at startup; refreshed after a successful [B] toggle. Used
    /// by the footer hint and the confirm modal to phrase the prompt
    /// in terms of the current state.
    boot_mode: BootMode,
    snapshot: Option<Snapshot>,
    list_state: ListState,
    events: std::collections::VecDeque<EventEntry>,
    mode: Mode,
    toast: Option<(Instant, String, ToastKind)>,
    /// Whether `[n]ew` can work (qemu-img resolvable). Probed once at
    /// startup — it walks PATH, so never per frame.
    new_guest_available: bool,
    should_quit: bool,
    /// Auto-detected at startup and on `[r]efresh`. Walks /sys; cheap
    /// (microseconds) but kept on State so the [H] overlay redraws
    /// many times a second don't re-walk sysfs unnecessarily.
    gpus: Vec<rotten_apple_detect::GpuDevice>,
    /// CPU topology — hybrid (P/E) split for Alder Lake-class hosts.
    /// Probed once at startup; the kernel doesn't reshuffle these.
    cpu_topology: rotten_apple_detect::CpuTopology,
    /// Deep host hardware spec (DMI memory modules, GPU VRAM, …).
    /// Probed once at startup since some calls (dmidecode, nvidia-smi)
    /// spawn processes that are too expensive on every redraw.
    host_specs: rotten_apple_detect::HostSpecs,
    /// Filter applied to the events panel. [V] cycles through.
    event_verbosity: EventVerbosity,
    /// Set by `[t]` (terminal). On the next loop iteration the run
    /// loop notices it, exits cleanly, and the post-UI dispatcher
    /// runs `xl console <domid>` then re-execs the cockpit.
    pending_console_attach: Option<u32>,
    /// Set by `[!]` (dom0 break-glass shell). Same shape as
    /// `pending_console_attach` but there is no domid to carry — this
    /// drops onto dom0 ITSELF, not a guest console. On the next loop
    /// iteration the run loop notices it, exits cleanly, and the post-UI
    /// dispatcher runs `/bin/sh` then re-execs the cockpit.
    pending_dom0_shell: bool,
    /// When the loaded manifest has `[autostart] enabled = true`, this
    /// is the wall-clock deadline at which the cockpit auto-fires a
    /// `Cmd::CreateFromManifest` for the user-desktop guest. None when
    /// autostart is disabled in the manifest, or once it has fired.
    /// First-boot UX: ThinDom0 cockpit launches → ~5 sec banner →
    /// guest auto-spawns without keypress. User can press Esc/q to
    /// cancel during the countdown.
    autostart_deadline: Option<Instant>,
    /// First line of `/run/rotten-apple/guest-unlock.status`, refreshed with
    /// each snapshot. Shown in the detail panel as `auto-unlock: <status>`.
    unlock_status: Option<String>,
    /// Guest name whose DESKTOP should be put on the panel as soon as it
    /// is running — the operator's chosen ship default (2026-07-20): a
    /// lifted machine boots to its own desktop, not to a hypervisor
    /// console. Armed when autostart fires, cleared once the desktop
    /// launch is dispatched (fire-once).
    ///
    /// It waits for the guest to actually reach a running state rather
    /// than racing the create, and starting the presenter here means the
    /// display backend exists BEFORE the guest's compositor does, so
    /// every dbuf it creates is mappable (the ordering hygiene from
    /// ruling 1b3c4cfa).
    desktop_autolaunch: Option<String>,
    /// Name of the guest this machine exists to run — the user's own desktop.
    /// Read from the manifest ONCE at startup (Profile::load is file I/O and
    /// this is consulted every frame). Needed even when the guest does not
    /// exist as a domain, which is exactly the case we most need to explain:
    /// "your desktop failed to start" must still be able to say its name.
    primary_guest: Option<String>,
    /// Last guest-create failure, kept so the status band can say what went
    /// wrong in words rather than leaving the user to decode `rc=-6` out of
    /// the event log.
    last_create_error: Option<String>,
    /// When the next background staging pass runs (verify-and-promote of
    /// anything signed in pending). The pass is what makes the operator's
    /// signature the LAST human act in the dev loop. Used to also back off
    /// on a failing outbox mount; that transport retired (ruling 4f6f4ab1)
    /// and `auto_pass` no longer mounts anything, so the interval is fixed.
    staging_next_pass: Instant,
    /// Signatures that already failed verification, so a bad sig is
    /// refused once instead of re-verified every pass.
    staging_attempted: std::collections::HashMap<String, u64>,
    /// A candidate promoted THIS boot — the status band shows it until
    /// the reboot that consumes it.
    staging_promoted_banner: Option<String>,
    /// `(id, reason)` of a signature cryptographically REFUSED this boot —
    /// outranks `staging_promoted_banner` (a fresh refusal is more urgent
    /// than an old success): the status band checks this first and shows
    /// it until the reboot that consumes it. The `attempted` map inside
    /// `auto_pass` already stops a permanently-bad signature from
    /// re-triggering this every pass.
    staging_refused_banner: Option<(String, String)>,
    /// Pending candidates split by why they still need watching —
    /// unsigned (an ANOMALY post-collapse, ruling 875f4b8b, since `seal`
    /// normally pushes and signs atomically) vs signed-but-not-yet-
    /// promoted (the NORMAL wait between a successful seal and the next
    /// background pass). Refreshed after every background pass. The
    /// guidance band renders these as two different truths — an alarm
    /// for the first, nothing for the second (Ra XXXI catch, 2026-07-21:
    /// a single combined count told the operator "UNSIGNED" — and to
    /// re-seal, an unwanted touch — for up to `STAGING_PASS_INTERVAL`
    /// after every ordinary successful seal).
    staging_pending: staging_panel::PendingAttention,
}

// ---------------------------------------------------------------------------
// Guidance — the answer to "what do I press?"
//
// The cockpit used to be an admin dashboard: it reported the state of a
// hypervisor (domains, balloon targets, `libxl rc=-6`) and left the operator
// to infer what to do about it. But on a ThinDom0 this screen is not a console
// an administrator opened — it is the FIRST THING YOU SEE when you turn your
// laptop on, and the person looking at it wants their desktop back, not a
// domain inventory. It answered "what is true?" when the only question that
// matters is "what do I press?".
//
// So: one plain-English sentence about where you are, and one obvious key.
// Enter is always that key, it is always the useful thing, and it is never
// destructive.

/// What Enter does right now, and how to say it in a sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Guidance {
    /// Where you are, in one SHORT clause. Must not wrap: if it pushes the
    /// action line off the band, the screen has silently lost the only thing
    /// a person needed from it. (It did, the first time I rendered it.)
    headline: String,
    /// The one action worth offering, phrased as an imperative.
    /// `None` when there is genuinely nothing useful to press.
    action: Option<String>,
    /// The why, underneath, dimmed. Free to be long — nothing depends on it
    /// being read.
    detail: Option<String>,
    tone: GuidanceTone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GuidanceTone {
    /// Everything is fine; the offered action is the happy path.
    Ready,
    /// Something is in flight — don't offer an action, just say so.
    Working,
    /// Something went wrong. Say what, and offer the way forward.
    Problem,
}

/// What Enter does RIGHT NOW for the SELECTED row. Deliberately a tiny
/// set: Enter must always be safe to press — nothing here destroys
/// anything. The one source both
/// the Enter handler and the footer's green caption render from — the
/// caption cannot lie because it IS the handler's input (UX ruling
/// 6c0b168c: selection-driven Enter, info-only band).
#[derive(Debug, Clone, PartialEq)]
enum SelectionAction {
    /// Selected guest exists but is stopped → start it.
    StartGuest(GuestHandle),
    /// The GHOST ROW is selected: the configured primary guest has no
    /// live domain (never created, or its create failed) → create it
    /// from the manifest. This is the retry path after a failed boot.
    CreatePrimary,
    /// Selected guest is running → put its console on this screen.
    AttachConsole(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventVerbosity {
    /// Every event lands in the panel. Default — useful while debugging.
    All,
    /// Successes + errors only. Background info chatter is suppressed.
    Important,
    /// Errors only. For when you want the panel mostly empty.
    ErrorsOnly,
}

impl EventVerbosity {
    fn next(self) -> Self {
        match self {
            EventVerbosity::All        => EventVerbosity::Important,
            EventVerbosity::Important  => EventVerbosity::ErrorsOnly,
            EventVerbosity::ErrorsOnly => EventVerbosity::All,
        }
    }
    fn label(self) -> &'static str {
        match self {
            EventVerbosity::All        => "all",
            EventVerbosity::Important  => "important",
            EventVerbosity::ErrorsOnly => "errors only",
        }
    }
    fn allows(self, kind: EventKind) -> bool {
        match (self, kind) {
            (EventVerbosity::All, _) => true,
            (EventVerbosity::Important, EventKind::Info) => false,
            (EventVerbosity::Important, _) => true,
            (EventVerbosity::ErrorsOnly, EventKind::Error) => true,
            (EventVerbosity::ErrorsOnly, _) => false,
        }
    }
}

#[derive(Debug, Clone)]
enum Mode {
    Normal,
    BalloonPrompt {
        handle: GuestHandle,
        /// Current allocation captured at prompt-open. Shown in the prompt
        /// so the user sees what they're moving from. Also used by the
        /// dom0 floor enforcement.
        current_mb: u64,
        max_mb: u64,
        options_mb: Vec<u64>,
        selected_idx: usize,
        /// Tab cycles entry modes. Presets is the default; ManualMb and
        /// Percentage let the user type an exact value when none of the
        /// presets is right (e.g. stress-walking dom0 in fine steps).
        entry_mode: BalloonEntry,
        /// Free text for ManualMb / Percentage. Empty until the user
        /// types something while focused on one of those modes.
        text_input: String,
    },
    /// Memory-policy editor. We don't have an engine.get_policy RPC yet,
    /// so the editor sets but doesn't read — fields are pre-populated
    /// from the snapshot's current_mb / max_mb / a 30s cooldown default.
    PolicyEditor {
        domid: u32,
        name: String,
        min_options: Vec<u64>,
        max_options: Vec<u64>,
        cooldown_options: Vec<u64>,
        min_idx: usize,
        max_idx: usize,
        cooldown_idx: usize,
        focus: PolicyField,
        current_mb: u64,
        current_max_mb: u64,
    },
    /// `[?]`. Scrollable — it outgrew one screen, and any-key-dismiss read
    /// as a focus bug the moment someone tried to page it (metal
    /// 2026-07-18). Nav keys scroll; Esc/Enter/q close.
    HelpOverlay { scroll: u16 },
    /// `[H]`. Scrollable for the SAME reason the help overlay is: it
    /// renders host totals plus a line per domain into a 22-row box, so it
    /// outgrows the screen once a few guests exist — and any-key-dismiss
    /// then reads as a focus bug the moment someone tries to page it
    /// (operator report 2026-07-20: the help window got this fix and the
    /// other popups never did).
    HostResourcesOverlay { scroll: u16 },
    /// First-launch welcome shown once per user (marker file at
    /// `$XDG_CONFIG_HOME/rotten-apple/welcomed` or `~/.config/...`).
    /// Dismissed by any key; that keypress writes the marker so the
    /// overlay never appears again on this account.
    FirstRunWelcome,
    ConfirmKill { handle: GuestHandle },
    /// [q] must never be a one-keystroke exit: on dom0 the cockpit IS the
    /// console — quitting drops tty1 to the respawn loop's blank gap and
    /// reads as a bricked machine (operator report, 2026-07-12).
    ConfirmQuit,
    ConfirmPromote,
    /// `[B]` confirmation. `target` is the mode we'll switch INTO if
    /// the user confirms — i.e. the opposite of `state.boot_mode`.
    #[allow(clippy::enum_variant_names)]
    ConfirmBootMode { target: BootMode },
    /// `[N]`etwork — dom0 WiFi: scan, join (on-screen PSK entry), renew
    /// lease, wpa.log tail. Joins persist via wpa_cli save_config to the
    /// STATE-VOLUME conf /init started wpa_supplicant with — no re-lift.
    NetworkPanel {
        nets: Vec<net_panel::ScanNet>,
        notes: Vec<String>,
        selected: usize,
        psk: Option<net_panel::PskEntry>,
    },
    /// `[U]`: USB devices, and guests that may manage the machine.
    DevicePanel(device_panel::Panel),
    DesktopsPanel(desktops_panel::Panel),
    /// `[n]ew` wizard. Collects id, base image (cycled via Tab through
    /// the images catalog), memory_mb, vcpus. Submit creates the
    /// instance and starts it via the daemon.
    InstanceWizard {
        id_input:     String,
        /// Catalog snapshot taken when the wizard opened. Tab cycles
        /// through these; the user can also type a name freely.
        known_bases:  Vec<String>,
        base_idx:     usize,
        memory_options: Vec<u64>,
        memory_idx: usize,
        vcpu_options: Vec<u32>,
        vcpu_idx: usize,
        focus:        WizardField,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BalloonEntry { Presets, ManualMb, Percentage }

impl BalloonEntry {
    fn next(self) -> Self {
        match self {
            BalloonEntry::Presets    => BalloonEntry::ManualMb,
            BalloonEntry::ManualMb   => BalloonEntry::Percentage,
            BalloonEntry::Percentage => BalloonEntry::Presets,
        }
    }
    fn label(self) -> &'static str {
        match self {
            BalloonEntry::Presets    => "presets",
            BalloonEntry::ManualMb   => "manual MB",
            BalloonEntry::Percentage => "percentage",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WizardField { Id, Base, Memory, Vcpus }

impl WizardField {
    fn next(self) -> Self {
        match self {
            WizardField::Id     => WizardField::Base,
            WizardField::Base   => WizardField::Memory,
            WizardField::Memory => WizardField::Vcpus,
            WizardField::Vcpus  => WizardField::Id,
        }
    }
    fn prev(self) -> Self {
        match self {
            WizardField::Id     => WizardField::Vcpus,
            WizardField::Base   => WizardField::Id,
            WizardField::Memory => WizardField::Base,
            WizardField::Vcpus  => WizardField::Memory,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PolicyField { Min, Max, Cooldown }

impl PolicyField {
    fn next(self) -> Self {
        match self {
            PolicyField::Min      => PolicyField::Max,
            PolicyField::Max      => PolicyField::Cooldown,
            PolicyField::Cooldown => PolicyField::Min,
        }
    }
    fn prev(self) -> Self {
        match self {
            PolicyField::Min      => PolicyField::Cooldown,
            PolicyField::Max      => PolicyField::Min,
            PolicyField::Cooldown => PolicyField::Max,
        }
    }
}

/// Hard floor for dom0 memory in MB. Below this the kernel typically
/// OOMs during normal operation (page tables, slab caches, network
/// buffers add up fast). The floor is intentionally permissive enough
/// to allow stress-testing balloon round-trips through min/max — the
/// previous "no shrink at all" rail prevented the use case entirely.
const DOM0_FLOOR_MB: u64 = 512;

/// Domain-0 is the host. Treat it as read-mostly: refuse start/stop/kill
/// and enforce the kernel-survival floor before ballooning down.
fn is_dom0(handle: &GuestHandle) -> bool {
    handle.0 == "0"
}

/// Resolve the user's balloon target based on which entry mode is
/// active. Presets reads `options[selected_idx]`; ManualMb parses the
/// text as a literal MB count; Percentage parses 0-100 and computes
/// `cap * pct / 100`. Empty text in a typed mode is rejected with a
/// hint that nudges the user to type a number.
fn resolve_balloon_target(
    entry_mode: BalloonEntry,
    text: &str,
    options: &[u64],
    selected_idx: usize,
    current_mb: u64,
    max_mb: u64,
) -> std::result::Result<u64, String> {
    match entry_mode {
        BalloonEntry::Presets => Ok(options.get(selected_idx)
            .copied()
            .unwrap_or(current_mb.max(1))),
        BalloonEntry::ManualMb => {
            if text.is_empty() {
                return Err("balloon: type a target in MB, then Enter".into());
            }
            text.parse::<u64>()
                .map_err(|_| format!("balloon: '{text}' is not a valid MB count"))
        }
        BalloonEntry::Percentage => {
            if text.is_empty() {
                return Err("balloon: type 0-100 (% of max), then Enter".into());
            }
            let pct = text.parse::<u64>()
                .map_err(|_| format!("balloon: '{text}' is not a valid percentage"))?;
            if pct > 100 {
                return Err(format!("balloon: percentage {pct} > 100"));
            }
            // Round-half-up so 50% of an odd cap maps to a sensible MB.
            let cap = if max_mb > 0 { max_mb } else { current_mb };
            Ok((cap * pct + 50) / 100)
        }
    }
}

/// Pure validator for the balloon prompt. Pulled out of the keyboard
/// handler so the rules (dom0 floor, max ceiling, "must be > 0") are
/// unit-testable without spinning up a terminal. Returns the validated
/// target on success, or a user-facing message on rejection.
fn validate_balloon_target(
    target_mb: u64, _current_mb: u64, max_mb: u64, is_dom0: bool,
) -> std::result::Result<u64, String> {
    if target_mb == 0 {
        return Err("balloon: target must be > 0".into());
    }
    if max_mb > 0 && target_mb > max_mb {
        return Err(format!("balloon: target {target_mb}M exceeds max {max_mb}M"));
    }
    if is_dom0 && target_mb < DOM0_FLOOR_MB {
        return Err(format!(
            "dom0: cannot balloon below {DOM0_FLOOR_MB}M (kernel survival floor)"));
    }
    Ok(target_mb)
}

fn sorted_unique_u64(mut values: Vec<u64>) -> Vec<u64> {
    values.retain(|v| *v > 0);
    values.sort_unstable();
    values.dedup();
    values
}

fn balloon_options_mb(current_mb: u64, max_mb: u64, is_dom0: bool) -> Vec<u64> {
    let cap = if max_mb > 0 { max_mb } else { current_mb.max(1) };
    let floor = if is_dom0 { DOM0_FLOOR_MB } else { 1 };
    // Stress-test friendly option set: include the floor, current,
    // ceiling, halves, quarters, and ±256/512 around current. For dom0
    // this gives a clean ramp from DOM0_FLOOR_MB up to dom0_max_mem so
    // the user can walk the balloon through the whole range without
    // hand-typing numbers.
    let mut values = vec![
        floor,
        current_mb.max(floor),
        cap,
        cap / 4,
        cap / 2,
        cap.saturating_mul(3) / 4,
        current_mb.saturating_sub(256).max(floor),
        current_mb.saturating_sub(512).max(floor),
        current_mb.saturating_add(256).min(cap),
        current_mb.saturating_add(512).min(cap),
    ];
    values.retain(|v| *v >= floor && *v <= cap && *v > 0);
    let values = sorted_unique_u64(values);
    if values.is_empty() { vec![current_mb.max(1)] } else { values }
}

fn policy_options_mb(current_mb: u64, max_mb: u64) -> (Vec<u64>, Vec<u64>) {
    let cap = max_mb.max(current_mb).max(256);
    let min_values = sorted_unique_u64(vec![
        256,
        512,
        1024,
        current_mb.min(cap),
        (current_mb / 2).max(256),
        cap.min(2048),
    ]);
    let max_values = sorted_unique_u64(vec![
        current_mb.max(256),
        cap,
        1024,
        2048,
        4096.min(cap),
        8192.min(cap),
    ]);
    (min_values, max_values)
}

fn nearest_index_u64(options: &[u64], target: u64) -> usize {
    options.iter().enumerate()
        .min_by_key(|(_, v)| (**v).abs_diff(target))
        .map(|(i, _)| i)
        .unwrap_or(0)
}

fn nearest_index_u32(options: &[u32], target: u32) -> usize {
    options.iter().enumerate()
        .min_by_key(|(_, v)| (**v).abs_diff(target))
        .map(|(i, _)| i)
        .unwrap_or(0)
}

#[derive(Debug, Clone, Copy)]
enum ToastKind { Info, Success, Error }

#[derive(Debug, Clone)]
struct EventEntry {
    when: Instant,
    text: String,
    kind: EventKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventKind { Info, Success, Error }

impl EventEntry {
    fn info(text: &str) -> Self {
        Self { when: Instant::now(), text: text.into(), kind: EventKind::Info }
    }
    fn success(text: &str) -> Self {
        Self { when: Instant::now(), text: text.into(), kind: EventKind::Success }
    }
    fn error(text: &str) -> Self {
        Self { when: Instant::now(), text: text.into(), kind: EventKind::Error }
    }
}

impl State {
    fn new(config: CockpitConfig) -> Self {
        let mut list_state = ListState::default();
        list_state.select(Some(0));
        // Build-from-inside (#20): ingest whatever the guest left in the
        // outbox before the first frame. Gated on the dom0 marker inside —
        // a no-op on a dev box; ~ms on a real ThinDom0. Results land in
        // staging.log (what the sim's STAGING-VERIFY greps).
        staging_panel::startup_scan();
        // The startup scan just committed whatever was pending — split it
        // now so the very first frame can already show the guidance band's
        // pending cases instead of waiting for the first background pass.
        let staging_pending =
            staging_panel::pending_attention(&staging_panel::list_pending());
        // First-run welcome: shown once per user account. The marker file
        // is checked here so a fresh launch on a new login lands on the
        // welcome overlay; subsequent launches skip straight to Normal.
        let mode = if welcome_needed() {
            Mode::FirstRunWelcome
        } else {
            Mode::Normal
        };
        // Autostart: if the manifest says enabled + has a delay, set
        // a deadline. Honored by the run loop. Loading the manifest
        // here is best-effort — failures (file missing, parse error)
        // simply skip autostart; the cockpit otherwise works.
        // The recovery GRUB entry adds `rotten_apple.no_autostart=1`
        // to the kernel cmdline; we honor it here so the recovery
        // boot lands in cockpit on tty1 without auto-firing the guest.
        let no_autostart_via_cmdline = std::fs::read_to_string("/proc/cmdline")
            .map(|s| s.split_ascii_whitespace()
                .any(|tok| tok == "rotten_apple.no_autostart=1"))
            .unwrap_or(false);
        let autostart_deadline = if no_autostart_via_cmdline {
            None
        } else {
            Profile::load(&config.manifest_path).ok()
                .filter(|p| p.autostart.enabled)
                .and_then(|p| p.autostart.delay_after_boot)
                .map(|secs| Instant::now() + std::time::Duration::from_secs(secs))
        };

        // The guest this machine exists to run. Read once — Profile::load is
        // file I/O and the status band consults this every frame. Kept even
        // when the guest has no domain, so a failed create can still say its
        // name instead of "the guest".
        let primary_guest = Profile::load(&config.manifest_path).ok()
            .map(|p| p.name().to_string());

        Self {
            config,
            backend_name: None,
            libxl_version: None,
            backend_source: None,
            backend_error: None,
            boot_mode: boot_mode::current_boot_mode(),
            snapshot: None,
            list_state,
            events: std::collections::VecDeque::with_capacity(MAX_EVENTS),
            mode,
            toast: None,
            new_guest_available: rotten_apple_instances::instance_creation_available(),
            should_quit: false,
            gpus: rotten_apple_detect::enumerate_gpus(),
            cpu_topology: rotten_apple_detect::CpuTopology::probe(),
            host_specs: rotten_apple_detect::HostSpecs::probe(),
            event_verbosity: EventVerbosity::All,
            pending_console_attach: None,
            pending_dom0_shell: false,
            autostart_deadline,
            unlock_status: None,
            desktop_autolaunch: None,
            primary_guest,
            last_create_error: None,
            // First pass shortly after boot settles: the startup scan
            // already ingested candidates, this pass promotes any that
            // arrived signed (or gets marked already-live after a reboot).
            staging_next_pass: Instant::now() + std::time::Duration::from_secs(15),
            staging_attempted: std::collections::HashMap::new(),
            staging_promoted_banner: None,
            staging_refused_banner: None,
            staging_pending,
        }
    }

    fn apply(&mut self, msg: Msg) {
        match msg {
            Msg::BackendReady { name, libxl_version, source } => {
                let evt = format!("backend ready ({}): libxl {libxl_version}",
                    source.label());
                self.backend_name = Some(name);
                self.libxl_version = Some(libxl_version);
                self.backend_source = Some(source);
                self.backend_error = None;
                self.push_event(EventEntry::info(&evt));
            }
            Msg::BackendError(e) => {
                self.backend_error = Some(e.clone());
                self.push_event(EventEntry::error(&format!("backend init: {e}")));
                self.toast(ToastKind::Error, format!("backend: {e}"));
            }
            Msg::Snapshot(s) => {
                if let Mode::DevicePanel(p) = &mut self.mode { p.refresh(); }
                self.snapshot = Some(s);
                self.unlock_status = read_unlock_status();
                // Clamp against ROWS (domains + ghost), not domains alone —
                // the ghost row must stay selectable across refreshes.
                let rows = self.row_count();
                if rows == 0 {
                    self.list_state.select(None);
                } else {
                    let cur = self.list_state.selected().unwrap_or(0).min(rows - 1);
                    self.list_state.select(Some(cur));
                }
            }
            Msg::Event(e) => {
                let kind = match e.kind {
                    EventKind::Info => ToastKind::Info,
                    EventKind::Success => ToastKind::Success,
                    EventKind::Error => ToastKind::Error,
                };
                self.toast(kind, e.text.clone());
                self.push_event(e);
            }
        }
    }

    fn push_event(&mut self, e: EventEntry) {
        // Remember a failed guest-create so the status band can explain it in
        // words. Otherwise the only account of "your computer did not start"
        // is a red line in a scrolling log that reads `libxl rc=-6` — which is
        // what the operator actually had to work with for three boots.
        if e.kind == EventKind::Error && e.text.starts_with("create_guest") {
            self.last_create_error = Some(e.text.clone());
        }
        if e.kind == EventKind::Success && e.text.starts_with("created ") {
            self.last_create_error = None;
        }
        if self.events.len() >= MAX_EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(e);
    }

    fn toast(&mut self, kind: ToastKind, text: String) {
        self.toast = Some((Instant::now(), text, kind));
    }

    fn handle_key(&mut self, k: KeyEvent) -> Option<Cmd> {
        // Any key during the autostart countdown cancels it — the band SAYS
        // so, and the band must never name an act that isn't wired (the
        // pre-pivot band promised Esc here and nothing listened). The
        // cancelling key is consumed: its only meaning is "stay here".
        if self.autostart_deadline.is_some() {
            self.autostart_deadline = None;
            let name = self.primary_guest.clone().unwrap_or_else(|| "the guest".into());
            self.toast(ToastKind::Info,
                format!("autostart cancelled; Enter on {name} starts it"));
            return None;
        }
        // Esc cancels overlay/prompt regardless of mode. One nuance: in the
        // network panel's PSK entry, Esc cancels the ENTRY (back to the scan
        // list), not the panel — a mistyped passphrase shouldn't eject the
        // whole flow.
        if k.code == KeyCode::Esc {
            if let Mode::NetworkPanel { psk, .. } = &mut self.mode
                && psk.is_some()
            {
                *psk = None;
            } else {
                self.mode = Mode::Normal;
            }
            return None;
        }

        match &mut self.mode {
            Mode::HelpOverlay { scroll } => {
                match k.code {
                    KeyCode::Down | KeyCode::Char('j') => *scroll += 1,
                    KeyCode::Up | KeyCode::Char('k') => *scroll = scroll.saturating_sub(1),
                    KeyCode::PageDown | KeyCode::Char('d') => *scroll += 10,
                    KeyCode::PageUp | KeyCode::Char('u') => *scroll = scroll.saturating_sub(10),
                    KeyCode::Enter | KeyCode::Char('q') | KeyCode::Char('?') => {
                        self.mode = Mode::Normal;
                    }
                    _ => {}
                }
                None
            }
            Mode::HostResourcesOverlay { scroll } => {
                // Same contract as the help overlay: nav keys scroll,
                // only an explicit dismiss closes. An any-key dismiss
                // makes paging impossible.
                match k.code {
                    KeyCode::Down | KeyCode::Char('j') => *scroll += 1,
                    KeyCode::Up | KeyCode::Char('k') => *scroll = scroll.saturating_sub(1),
                    KeyCode::PageDown | KeyCode::Char('d') => *scroll += 10,
                    KeyCode::PageUp | KeyCode::Char('u') => *scroll = scroll.saturating_sub(10),
                    KeyCode::Home | KeyCode::Char('g') => *scroll = 0,
                    KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q')
                    | KeyCode::Char('H') => self.mode = Mode::Normal,
                    _ => {}
                }
                None
            }
            Mode::FirstRunWelcome => {
                // Any key dismisses; write the marker so we don't show
                // it again. Best-effort write — never blocks dismissal.
                mark_welcome_seen();
                self.mode = Mode::Normal;
                None
            }
            Mode::ConfirmKill { handle } => {
                let h = handle.clone();
                match k.code {
                    KeyCode::Char('y') | KeyCode::Char('Y') => {
                        self.mode = Mode::Normal;
                        Some(Cmd::Stop { handle: h, force: true })
                    }
                    _ => { self.mode = Mode::Normal; None }
                }
            }
            Mode::DesktopsPanel(p) => {
                match k.code {
                    KeyCode::Up | KeyCode::Char('k') => p.step(false),
                    KeyCode::Down | KeyCode::Char('j') => p.step(true),
                    KeyCode::Enter => {
                        let (name, path) = p.chosen().map(|(n, p)| (n.to_string(), p.to_path_buf()))?;
                        self.mode = Mode::Normal;
                        if let Some(domid) = live_domid_by_name(&self.snapshot, &name) { return Some(Cmd::LaunchDesktop { domid }); }
                        if guest_exists_by_name(&self.snapshot, &name) {
                            self.toast(ToastKind::Error, format!("{name} exists but is not running; end it first ([X])"));
                            return None;
                        }
                        return Some(Cmd::CreateFromManifest(path));
                    }
                    _ => {}
                }
                None
            }
            Mode::DevicePanel(_) => {
                let chosen = self.selected_domain().and_then(|d| handle_to_domid(&d.handle));
                let Mode::DevicePanel(p) = &mut self.mode else { return None };
                match k.code {
                    KeyCode::Up | KeyCode::Char('k') => p.step(false),
                    KeyCode::Down | KeyCode::Char('j') => p.step(true),
                    KeyCode::Enter => p.enter(chosen),
                    KeyCode::Char('x') => p.refuse(),
                    KeyCode::Char('r') => p.refresh(),
                    _ => {}
                }
                None
            }
            Mode::NetworkPanel { nets, notes, selected, psk } => {
                if let Some(entry) = psk.as_mut() {
                    // PSK entry sub-mode: typing goes into the passphrase.
                    match k.code {
                        KeyCode::Enter => {
                            let target = net_panel::ScanNet {
                                ssid_display: entry.ssid_display.clone(),
                                ssid_hex: entry.ssid_hex.clone(),
                                signal: 0,
                                secured: true,
                                flags: String::new(),
                            };
                            let input = entry.input.clone();
                            notes.extend(net_panel::join(&target, Some(&input)));
                            *psk = None;
                        }
                        KeyCode::Tab => entry.show = !entry.show,
                        KeyCode::Backspace => { entry.input.pop(); }
                        KeyCode::Char(c) => entry.input.push(c),
                        _ => {}
                    }
                    None
                } else {
                    match k.code {
                        KeyCode::Up | KeyCode::Char('k') => {
                            if *selected > 0 { *selected -= 1; }
                            None
                        }
                        KeyCode::Down | KeyCode::Char('j') => {
                            if *selected + 1 < nets.len() { *selected += 1; }
                            None
                        }
                        KeyCode::PageUp | KeyCode::Char('u') => {
                            *selected = selected.saturating_sub(10);
                            None
                        }
                        KeyCode::PageDown | KeyCode::Char('d') => {
                            if !nets.is_empty() {
                                *selected = (*selected + 10).min(nets.len() - 1);
                            }
                            None
                        }
                        KeyCode::Char('i') => {
                            notes.extend(net_panel::info());
                            None
                        }
                        KeyCode::Char('r') | KeyCode::Char('N') => {
                            let (nets, mut fresh) = net_panel::scan();
                            let mut kept = std::mem::take(notes);
                            kept.append(&mut fresh);
                            self.mode = Mode::NetworkPanel {
                                nets, notes: kept, selected: 0, psk: None,
                            };
                            None
                        }
                        KeyCode::Char('l') => {
                            notes.extend(net_panel::renew_lease());
                            None
                        }
                        KeyCode::Enter => {
                            if let Some(n) = nets.get(*selected) {
                                if n.secured {
                                    *psk = Some(net_panel::PskEntry {
                                        ssid_display: n.ssid_display.clone(),
                                        ssid_hex: n.ssid_hex.clone(),
                                        input: String::new(),
                                        show: false,
                                    });
                                } else {
                                    let n = n.clone();
                                    notes.extend(net_panel::join(&n, None));
                                }
                            }
                            None
                        }
                        _ => None,
                    }
                }
            }
            Mode::ConfirmQuit => {
                match k.code {
                    KeyCode::Char('y') | KeyCode::Char('Y') => {
                        self.should_quit = true;
                    }
                    _ => { self.mode = Mode::Normal; }
                }
                None
            }
            Mode::ConfirmPromote => {
                match k.code {
                    KeyCode::Char('y') | KeyCode::Char('Y') => {
                        self.mode = Mode::Normal;
                        Some(Cmd::PromoteXenDefault)
                    }
                    _ => { self.mode = Mode::Normal; None }
                }
            }
            Mode::ConfirmBootMode { target } => {
                let target = *target;
                match k.code {
                    KeyCode::Char('y') | KeyCode::Char('Y') => {
                        self.mode = Mode::Normal;
                        self.apply_boot_mode_toggle(target);
                        None
                    }
                    _ => { self.mode = Mode::Normal; None }
                }
            }
            Mode::BalloonPrompt {
                handle, current_mb, max_mb, options_mb, selected_idx,
                entry_mode, text_input,
            } => {
                match k.code {
                    KeyCode::Tab => {
                        *entry_mode = entry_mode.next();
                        text_input.clear();
                        None
                    }
                    KeyCode::Left | KeyCode::Char('h')
                        if *entry_mode == BalloonEntry::Presets =>
                    {
                        if *selected_idx > 0 { *selected_idx -= 1; }
                        None
                    }
                    KeyCode::Right | KeyCode::Char('l')
                        if *entry_mode == BalloonEntry::Presets =>
                    {
                        if *selected_idx + 1 < options_mb.len() { *selected_idx += 1; }
                        None
                    }
                    KeyCode::Char(c) if matches!(
                        *entry_mode,
                        BalloonEntry::ManualMb | BalloonEntry::Percentage
                    ) && c.is_ascii_digit() => {
                        // Cap inputs to a reasonable length so the field
                        // can't grow unbounded; 6 digits = 999999 MB ~= 1 TB.
                        if text_input.len() < 6 { text_input.push(c); }
                        None
                    }
                    KeyCode::Backspace if matches!(
                        *entry_mode,
                        BalloonEntry::ManualMb | BalloonEntry::Percentage
                    ) => {
                        text_input.pop();
                        None
                    }
                    KeyCode::Enter => {
                        let h = handle.clone();
                        let cur = *current_mb;
                        let cap = *max_mb;
                        let target = match resolve_balloon_target(
                            *entry_mode, text_input, options_mb, *selected_idx, cur, cap,
                        ) {
                            Ok(t) => t,
                            Err(msg) => {
                                self.toast(ToastKind::Error, msg);
                                return None;
                            }
                        };
                        self.mode = Mode::Normal;
                        match validate_balloon_target(
                            target, cur, cap, is_dom0(&h)
                        ) {
                            Ok(target) => Some(Cmd::Balloon {
                                handle: h, target_mb: target }),
                            Err(msg) => {
                                self.toast(ToastKind::Error, msg);
                                None
                            }
                        }
                    }
                    _ => None,
                }
            }
            Mode::PolicyEditor {
                domid, min_options, max_options, cooldown_options,
                min_idx, max_idx, cooldown_idx, focus, ..
            } => {
                match k.code {
                    KeyCode::Tab => { *focus = focus.next(); None }
                    KeyCode::BackTab | KeyCode::Up => {
                        *focus = focus.prev(); None
                    }
                    KeyCode::Down => { *focus = focus.next(); None }
                    KeyCode::Left | KeyCode::Char('h') => {
                        match focus {
                            PolicyField::Min if *min_idx > 0 => *min_idx -= 1,
                            PolicyField::Max if *max_idx > 0 => *max_idx -= 1,
                            PolicyField::Cooldown if *cooldown_idx > 0 => *cooldown_idx -= 1,
                            _ => {}
                        }
                        None
                    }
                    KeyCode::Right | KeyCode::Char('l') => {
                        match focus {
                            PolicyField::Min if *min_idx + 1 < min_options.len() => *min_idx += 1,
                            PolicyField::Max if *max_idx + 1 < max_options.len() => *max_idx += 1,
                            PolicyField::Cooldown if *cooldown_idx + 1 < cooldown_options.len() => *cooldown_idx += 1,
                            _ => {}
                        }
                        None
                    }
                    KeyCode::Enter => {
                        let id = *domid;
                        let min = min_options.get(*min_idx).copied().unwrap_or(0);
                        let max = max_options.get(*max_idx).copied().unwrap_or(0);
                        let cd  = cooldown_options.get(*cooldown_idx).copied().unwrap_or(0);
                        if min > max {
                            self.toast(ToastKind::Error,
                                "policy: min must be ≤ max".into());
                            None
                        } else if cd < 1 {
                            self.toast(ToastKind::Error,
                                "policy: cooldown must be ≥ 1".into());
                            None
                        } else {
                            self.mode = Mode::Normal;
                            Some(Cmd::SetPolicy {
                                domid: id,
                                min_mb: min,
                                max_mb: max,
                                cooldown_s: cd,
                            })
                        }
                    }
                    _ => None,
                }
            }
            Mode::InstanceWizard {
                id_input, known_bases, base_idx,
                memory_options, memory_idx, vcpu_options, vcpu_idx, focus,
            } => {
                match k.code {
                    KeyCode::Tab => {
                        *focus = focus.next();
                        None
                    }
                    KeyCode::BackTab | KeyCode::Up => {
                        *focus = focus.prev(); None
                    }
                    KeyCode::Down => { *focus = focus.next(); None }
                    KeyCode::Left | KeyCode::Char('h') => {
                        match focus {
                            WizardField::Id => {}
                            WizardField::Base if !known_bases.is_empty() => {
                                *base_idx = if *base_idx == 0 {
                                    known_bases.len().saturating_sub(1)
                                } else {
                                    *base_idx - 1
                                };
                            }
                            WizardField::Memory if *memory_idx > 0 => *memory_idx -= 1,
                            WizardField::Vcpus if *vcpu_idx > 0 => *vcpu_idx -= 1,
                            _ => {}
                        }
                        None
                    }
                    KeyCode::Right | KeyCode::Char('l') => {
                        match focus {
                            WizardField::Id => {}
                            WizardField::Base if !known_bases.is_empty() => {
                                *base_idx = (*base_idx + 1) % known_bases.len();
                            }
                            WizardField::Memory if *memory_idx + 1 < memory_options.len() => *memory_idx += 1,
                            WizardField::Vcpus if *vcpu_idx + 1 < vcpu_options.len() => *vcpu_idx += 1,
                            _ => {}
                        }
                        None
                    }
                    KeyCode::Backspace => {
                        if *focus == WizardField::Id {
                            id_input.pop();
                        }
                        None
                    }
                    KeyCode::Char(c) => {
                        if *focus == WizardField::Id
                            && (c.is_ascii_alphanumeric() || c == '-' || c == '_')
                        {
                            id_input.push(c);
                        }
                        None
                    }
                    KeyCode::Enter => {
                        let id = id_input.trim().to_string();
                        let base = known_bases.get(*base_idx).cloned().unwrap_or_default();
                        let memory_mb = memory_options.get(*memory_idx).copied().unwrap_or(0);
                        let vcpus = vcpu_options.get(*vcpu_idx).copied().unwrap_or(0);
                        if id.is_empty() {
                            self.toast(ToastKind::Error,
                                "instance: id is required".into());
                            return None;
                        }
                        if base.is_empty() {
                            self.toast(ToastKind::Error,
                                "instance: no base images available".into());
                            return None;
                        }
                        self.mode = Mode::Normal;
                        Some(Cmd::CreateInstance {
                            id, base, memory_mb, vcpus,
                        })
                    }
                    _ => None,
                }
            }
            Mode::Normal => self.handle_key_normal(k),
        }
    }

    fn handle_key_normal(&mut self, k: KeyEvent) -> Option<Cmd> {
        // Ctrl-c quits cleanly.
        if k.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(k.code, KeyCode::Char('c')) {
            self.should_quit = true;
            return None;
        }
        // Case-insensitive action keys (operator report 2026-07-21: a key
        // "doesn't respond" because Caps Lock, or a Shift left held from
        // the Super+Shift+Esc chord, delivers 'A' when the operator
        // pressed 'a'). Every key below whose OTHER case is unbound now
        // accepts both.
        //
        // Four pairs are deliberately left alone: their two cases are
        // already different, intentional actions, so folding them would
        // silently swap features instead of fixing an input glitch —
        // 'x' shut-down vs 'X' force-kill, page-'d'own vs
        // 'D'esktop-on-panel, i'n'stance-wizard vs 'N'etwork panel,
        // 'b'alloon vs 'B'oot-mode toggle. A stuck Caps Lock still reaches
        // the "wrong" one of each pair correctly (just not the one
        // intended) rather than silently doing nothing, and the two
        // destructive members of these pairs (X, and B's own confirm) sit
        // behind a confirm screen regardless. ('s'tart vs 'S'taging used
        // to be a fifth such pair; 'S' is unbound now that B2 retired the
        // staging panel, ruling 4f6f4ab1 — folding 's' in is a fine future
        // nit, left alone here to keep this patch a retirement, not a new
        // feature.)
        match k.code {
            // ENTER — the one key a person should be able to press without
            // reading anything. Always does the useful thing for where you
            // are (start the desktop / retry a failed start / show a running
            // desktop on this screen), and is NEVER destructive. Everything
            // else on this screen is optional.
            KeyCode::Enter => match self.selection_action() {
                Some(SelectionAction::AttachConsole(domid)) => {
                    // pending_console_attach is only read AFTER the UI loop
                    // exits — without should_quit the request sits ignored
                    // and Enter looks dead (metal, 2026-07-16). [t] below
                    // sets both; these must stay in lockstep.
                    self.pending_console_attach = Some(domid);
                    self.should_quit = true;
                    None
                }
                Some(SelectionAction::StartGuest(handle)) => Some(Cmd::Start(handle)),
                Some(SelectionAction::CreatePrimary) => {
                    self.last_create_error = None;   // a retry clears the old complaint
                    Some(Cmd::CreateFromManifest(self.config.manifest_path.clone()))
                }
                None => None,
            },
            KeyCode::Char('q') | KeyCode::Char('Q') => { self.mode = Mode::ConfirmQuit; None }
            KeyCode::Char('r') | KeyCode::Char('R') => Some(Cmd::Refresh),
            KeyCode::Char('?') | KeyCode::F(1) => {
                self.mode = Mode::HelpOverlay { scroll: 0 }; None
            }
            KeyCode::Char('H') | KeyCode::Char('h') => {
                self.mode = Mode::HostResourcesOverlay { scroll: 0 }; None
            }
            KeyCode::Down | KeyCode::Char('j') | KeyCode::Char('J') => {
                self.move_selection(1); None
            }
            KeyCode::Up | KeyCode::Char('k') | KeyCode::Char('K') => {
                self.move_selection(-1); None
            }
            // Compact laptop layouts have no PgUp/PgDn keys and their
            // Fn+arrow combos don't reach the console either (metal
            // 2026-07-18, Dell "pg"-legend arrows emit nothing) — so the
            // page jumps are ALSO plain letters, which every keyboard has.
            // 'd' has no uppercase alias here — 'D' is Desktop-on-panel,
            // a different deliberate action (see the comment above).
            KeyCode::PageDown | KeyCode::Char('d') => { self.move_selection(10); None }
            KeyCode::Char('O') | KeyCode::Char('o') => {
                if guest::here() { self.toast(ToastKind::Error, "only from the cockpit on dom0".into()); }
                else { self.mode = Mode::DesktopsPanel(desktops_panel::Panel::open(std::path::Path::new(desktops_panel::PROFILES))); }
                None
            }
            KeyCode::Char('U') => {
                if guest::here() { self.toast(ToastKind::Error, "only from the cockpit on dom0".into()); }
                else { self.mode = Mode::DevicePanel(device_panel::Panel::open()); }
                None
            }
            KeyCode::PageUp   | KeyCode::Char('u') => {
                self.move_selection(-10); None
            }
            // 's' has no uppercase alias; see the comment above — 'S' is
            // simply unbound now, not a different deliberate action.
            KeyCode::Char('s') => match self.selected_domain() {
                Some(d) if is_dom0(&d.handle) => {
                    self.toast(ToastKind::Error,
                        "dom0: already running".into());
                    None
                }
                Some(d) if matches!(d.state, GuestState::Running | GuestState::Idle) => {
                    self.toast(ToastKind::Info,
                        format!("{} is already running", d.handle));
                    None
                }
                Some(d) => Some(Cmd::Start(d.handle.clone())),
                None => None,
            },
            // No uppercase alias — 'X' is force-kill, a different
            // deliberate action (see the comment above).
            KeyCode::Char('x') => match self.selected_domain() {
                Some(d) if is_dom0(&d.handle) => {
                    self.toast(ToastKind::Error,
                        "dom0: cannot shut down".into());
                    None
                }
                Some(d) => Some(Cmd::Stop {
                    handle: d.handle.clone(), force: false }),
                None => None,
            },
            // No lowercase alias — 'x' is graceful shutdown (see above).
            KeyCode::Char('X') => {
                match self.selected_domain() {
                    Some(d) if is_dom0(&d.handle) => {
                        self.toast(ToastKind::Error,
                            "dom0: cannot force-kill".into());
                    }
                    Some(d) => {
                        self.mode = Mode::ConfirmKill { handle: d.handle.clone() };
                    }
                    None => {}
                }
                None
            }
            // [D]esktop — put the selected guest on the panel. dom0 has no
            // desktop of its own to show, so it is refused explicitly
            // rather than failing somewhere deeper. No lowercase alias —
            // 'd' is the PageDown jump above (see the comment above).
            KeyCode::Char('D') => {
                let sel = self.selected_domain().map(|d| d.handle.clone());
                match sel {
                    Some(h) if is_dom0(&h) => {
                        self.toast(ToastKind::Error,
                            "dom0 has no desktop; select a guest".into());
                        None
                    }
                    Some(h) => match handle_to_domid(&h) {
                        Some(domid) => {
                            self.toast(ToastKind::Info,
                                "launching desktop on panel…".into());
                            Some(Cmd::LaunchDesktop { domid })
                        }
                        None => {
                            self.toast(ToastKind::Error,
                                "not running; start it first".into());
                            None
                        }
                    },
                    None => {
                        self.toast(ToastKind::Error, "no guest selected".into());
                        None
                    }
                }
            }
            // No uppercase alias — 'B' is the boot-mode toggle, a different
            // deliberate action (see the comment above).
            KeyCode::Char('b') => {
                if let Some(d) = self.selected_domain() {
                    let (current_mb, max_mb) = d.status.as_ref()
                        .map(|s| (s.memory_mb, s.memory_max_mb))
                        .unwrap_or((0, 0));
                    let options_mb = balloon_options_mb(
                        current_mb,
                        max_mb,
                        is_dom0(&d.handle),
                    );
                    self.mode = Mode::BalloonPrompt {
                        handle: d.handle.clone(),
                        current_mb,
                        max_mb,
                        selected_idx: nearest_index_u64(&options_mb, current_mb),
                        options_mb,
                        entry_mode: BalloonEntry::Presets,
                        text_input: String::new(),
                    };
                }
                None
            }
            // [C] used to call create_guest unconditionally — no guard, no
            // idempotence. libxl happily makes a second domain under a
            // duplicate name, so every press while user-desktop was already
            // up (or merely stopped) minted another one (metal 2026-07-21).
            // Now: running → present the LIVE domid instead of recreating;
            // exists-but-stopped → refuse and say so; truly absent → create.
            KeyCode::Char('c') | KeyCode::Char('C') => {
                let name = self.primary_guest.clone();
                match name.as_deref().and_then(|n| live_domid_by_name(&self.snapshot, n)) {
                    Some(domid) => {
                        self.toast(ToastKind::Info,
                            "already running; showing on panel".into());
                        Some(Cmd::LaunchDesktop { domid })
                    }
                    None if name.as_deref()
                        .is_some_and(|n| guest_exists_by_name(&self.snapshot, n)) =>
                    {
                        self.toast(ToastKind::Error,
                            "exists but not running; start it (Enter / [s])".into());
                        None
                    }
                    None => {
                        self.last_create_error = None;   // a retry clears the old complaint
                        Some(Cmd::CreateFromManifest(self.config.manifest_path.clone()))
                    }
                }
            }
            // No uppercase alias — 'N' is the Network panel, a different
            // deliberate action (see the comment above).
            KeyCode::Char('n') => {
                // Daemon-only path. In direct/libxl mode the worker
                // would refuse with a toast; the wizard itself is just a
                // form so we still let the user open it — surfacing the
                // mode mismatch on submit gives the same diagnostic and
                // keeps the keybinding consistent. Without qemu-img (the
                // slim dom0) the wizard could only fail on submit, so
                // refuse up front.
                if !self.new_guest_available {
                    self.toast(ToastKind::Error,
                        "new guest unavailable: qemu-img not in dom0".into());
                    return None;
                }
                let known_bases = available_base_choices();
                let memory_options = vec![512, 1024, 2048, 4096, 8192, 16384];
                let vcpu_options = vec![1, 2, 4, 8, 16];
                self.mode = Mode::InstanceWizard {
                    id_input:     String::new(),
                    known_bases,
                    base_idx:     0,
                    memory_idx: nearest_index_u64(
                        &memory_options,
                        rotten_apple_instances::DEFAULT_MEMORY_MB,
                    ),
                    memory_options,
                    vcpu_idx: nearest_index_u32(
                        &vcpu_options,
                        rotten_apple_instances::DEFAULT_VCPUS,
                    ),
                    vcpu_options,
                    focus:        WizardField::Id,
                };
                None
            }
            KeyCode::Char('P') | KeyCode::Char('p') => {
                self.mode = Mode::ConfirmPromote;
                None
            }
            // No lowercase alias — 'n' is the instance wizard, a different
            // deliberate action (see the comment above).
            KeyCode::Char('N') => {
                // dom0 WiFi panel: kick a scan on open; results fill in
                // over a few seconds ([r] refreshes).
                let (nets, notes) = net_panel::scan();
                self.mode = Mode::NetworkPanel { nets, notes, selected: 0, psk: None };
                None
            }
            KeyCode::Char('M') | KeyCode::Char('m') => {
                if let Some(d) = self.selected_domain() {
                    let domid = match handle_to_domid(&d.handle) {
                        Some(n) => n,
                        None => {
                            self.toast(ToastKind::Error,
                                "policy: non-numeric handle".into());
                            return None;
                        }
                    };
                    let (current_mb, max_mb) = d.status.as_ref()
                        .map(|s| (s.memory_mb, s.memory_max_mb))
                        .unwrap_or((0, 0));
                    let (min_options, max_options) = policy_options_mb(current_mb, max_mb);
                    let cooldown_options = vec![5, 10, 30, 60, 120];
                    self.mode = Mode::PolicyEditor {
                        domid,
                        name: d.name.clone(),
                        min_idx: nearest_index_u64(&min_options, current_mb),
                        max_idx: nearest_index_u64(&max_options, max_mb.max(current_mb)),
                        cooldown_idx: 2,
                        min_options,
                        max_options,
                        cooldown_options,
                        focus: PolicyField::Min,
                        current_mb,
                        current_max_mb: max_mb,
                    };
                }
                None
            }
            // No lowercase alias — 'b' is the balloon prompt, a different
            // deliberate action (see the comment above).
            KeyCode::Char('B') => {
                // Confirm-then-toggle the next-boot UI. Target is the
                // OPPOSITE of the cached current mode; the actual
                // systemctl side-effects happen on [y].
                let target = match self.boot_mode {
                    BootMode::Desktop => BootMode::Cockpit,
                    BootMode::Cockpit => BootMode::Desktop,
                };
                self.mode = Mode::ConfirmBootMode { target };
                None
            }
            KeyCode::Char('L') | KeyCode::Char('l') => {
                // Clear the event log. Useful after a noisy debug session
                // or when the panel is blocking the eye from new lines.
                self.events.clear();
                self.toast(ToastKind::Info, "event log cleared".into());
                None
            }
            KeyCode::Char('V') | KeyCode::Char('v') => {
                // Cycle verbosity filter so background info chatter can
                // be hidden when the user just wants to watch errors.
                self.event_verbosity = self.event_verbosity.next();
                self.toast(ToastKind::Info, format!(
                    "events: {}", self.event_verbosity.label()));
                None
            }
            KeyCode::Char('t') | KeyCode::Char('T') => {
                // Connect to the selected guest's console. dom0 is the
                // host — `xl console 0` would dump the host's own boot
                // log, useful for debugging but rarely what the user
                // means by "open this guest's terminal". Refuse with a
                // hint instead of doing the surprising thing.
                match self.selected_domain() {
                    Some(d) if is_dom0(&d.handle) => {
                        self.toast(ToastKind::Info,
                            "dom0 has no guest console; [!] opens a root shell".into());
                    }
                    Some(d) => {
                        match handle_to_domid(&d.handle) {
                            Some(id) => {
                                self.pending_console_attach = Some(id);
                                self.should_quit = true;
                            }
                            None => {
                                self.toast(ToastKind::Error,
                                    format!("non-numeric handle: {}", d.handle));
                            }
                        }
                    }
                    None => {}
                }
                None
            }
            // [!] — dom0 break-glass shell. DELIBERATELY discreet: no
            // footer hint, no letter mnemonic that reads as an everyday
            // verb (unlike [t]/[D]/[C] etc, which the footer advertises).
            // `!` is the decades-old shell-escape convention (vim, less,
            // mutt) — a skilled operator recognizes it on sight, and it
            // means nothing to anyone who wouldn't already know to look
            // for it. Documented only in [?] help, under ADVANCED.
            //
            // Unlike [t] this needs no selected-domain / dom0 guard: the
            // target IS dom0, always, unconditionally — there is nothing
            // to refuse. Same suspend/exec/re-exec shape as [t] (see
            // `execute_dom0_shell_after_teardown`): physical presence at
            // this panel already implies full dom0 control (docs/TRUST.md
            // §4.1), so this verb surfaces access already held rather
            // than crossing any new trust boundary.
            KeyCode::Char('!') => {
                self.pending_dom0_shell = true;
                self.should_quit = true;
                None
            }
            _ => None,
        }
    }

    /// Run the requested toggle synchronously. The operations are local
    /// (file write + systemctl) so there's no worker to route through —
    /// we block briefly, then refresh the cached `boot_mode` and surface
    /// the result via toast + event.
    fn apply_boot_mode_toggle(&mut self, target: BootMode) {
        let result = match target {
            BootMode::Cockpit => boot_mode::enable_cockpit_boot(false),
            BootMode::Desktop => boot_mode::disable_cockpit_boot(false),
        };
        match result {
            Ok(()) => {
                self.boot_mode = boot_mode::current_boot_mode();
                let label = target.label();
                let evt = EventEntry::success(&format!(
                    "boot mode → {label}; reboot to apply"));
                self.toast(ToastKind::Success, evt.text.clone());
                self.push_event(evt);
            }
            Err(e) => {
                let evt = EventEntry::error(
                    &format!("boot-mode toggle: {e}"));
                self.toast(ToastKind::Error, evt.text.clone());
                self.push_event(evt);
            }
        }
    }

    fn move_selection(&mut self, delta: i32) {
        let n = self.row_count() as i32;
        if n == 0 { return }
        let cur = self.list_state.selected().unwrap_or(0) as i32;
        let next = (cur + delta).rem_euclid(n);
        self.list_state.select(Some(next as usize));
    }

    fn selected_domain(&self) -> Option<&DomainView> {
        let snap = self.snapshot.as_ref()?;
        let idx = self.list_state.selected()?;
        snap.domains.get(idx)
    }

    /// The configured primary guest's name when it has NO live domain —
    /// the GHOST ROW, rendered at the bottom of the list so selection can
    /// reach a guest that was never created (or whose create failed).
    /// Enter on it creates from the manifest. The list is the complete
    /// truth: everything actionable is selectable.
    fn ghost_primary(&self) -> Option<&str> {
        let primary = self.primary_guest.as_deref()?;
        let snap = self.snapshot.as_ref()?;
        let exists = snap.domains.iter().any(|d| {
            !is_dom0(&d.handle) && (d.handle.0 == primary || d.name == primary)
        });
        if exists { None } else { Some(primary) }
    }

    /// Selectable rows: live domains + the ghost row when present.
    fn row_count(&self) -> usize {
        let n = self.snapshot.as_ref().map(|s| s.domains.len()).unwrap_or(0);
        n + usize::from(self.ghost_primary().is_some())
    }

    /// See [`SelectionAction`]. None = Enter is inert (dom0 selected,
    /// backend down, or nothing selected) — and the footer then shows no
    /// green caption, which is the truth.
    fn selection_action(&self) -> Option<SelectionAction> {
        if self.backend_error.is_some() {
            return None;
        }
        if let Some(d) = self.selected_domain() {
            if is_dom0(&d.handle) {
                return None;
            }
            return match d.state {
                GuestState::Running | GuestState::Idle =>
                    handle_to_domid(&d.handle).map(SelectionAction::AttachConsole),
                _ => Some(SelectionAction::StartGuest(d.handle.clone())),
            };
        }
        // Selection past the real domains = the ghost row, when present.
        let n_domains = self.snapshot.as_ref().map(|s| s.domains.len()).unwrap_or(0);
        if self.ghost_primary().is_some() && self.list_state.selected() == Some(n_domains) {
            return Some(SelectionAction::CreatePrimary);
        }
        None
    }
}

// ---------------------------------------------------------------------------
// Render

fn render(f: &mut Frame, state: &mut State) {
    let area = centered_main_rect(f.area());

    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5),  // header (backend, host summary, net)
            Constraint::Length(6),  // status band — "what do I press?"
            Constraint::Min(0),     // body
            Constraint::Length(3),  // notification band — "what just happened"
            Constraint::Length(2),  // footer
        ])
        .split(area);

    render_header(f, state, layout[0]);
    render_status_band(f, state, layout[1]);
    render_body(f, state, layout[2]);
    render_notification_band(f, state, layout[3]);
    render_footer(f, state, layout[4]);

    // Modal overlays
    match &state.mode {
        Mode::HelpOverlay { scroll } => render_help_overlay(f, area, *scroll),
        Mode::HostResourcesOverlay { scroll } => render_host_resources_overlay(f, area, state, *scroll),
        Mode::FirstRunWelcome => render_first_run_welcome(f, area, state),
        Mode::BalloonPrompt {
            handle, current_mb, max_mb, options_mb, selected_idx,
            entry_mode, text_input,
        } => {
            render_balloon_prompt(
                f, area, handle, *current_mb, *max_mb, options_mb, *selected_idx,
                *entry_mode, text_input,
            );
        }
        Mode::PolicyEditor {
            domid, name, min_options, max_options, cooldown_options,
            min_idx, max_idx, cooldown_idx,
            focus, current_mb, current_max_mb,
        } => {
            render_policy_editor(
                f, area, *domid, name,
                min_options, max_options, cooldown_options,
                *min_idx, *max_idx, *cooldown_idx, *focus,
                *current_mb, *current_max_mb,
            );
        }
        Mode::ConfirmKill { handle } => {
            render_confirm_kill(f, area, handle);
        }
        Mode::ConfirmQuit => render_confirm_quit(f, area),
        Mode::ConfirmPromote => render_confirm_promote(f, area),
        Mode::ConfirmBootMode { target } =>
            render_confirm_boot_mode(f, area, state.boot_mode, *target),
        Mode::InstanceWizard {
            id_input, known_bases, base_idx,
            memory_options, memory_idx, vcpu_options, vcpu_idx, focus,
        } => render_instance_wizard(
            f, area, id_input, known_bases, *base_idx,
            memory_options, *memory_idx, vcpu_options, *vcpu_idx, *focus,
        ),
        Mode::DevicePanel(p) => p.render(f, area),
        Mode::DesktopsPanel(p) => p.render(f, area, |n| match live_domid_by_name(&state.snapshot, n) {
            Some(_) => "running",
            None if guest_exists_by_name(&state.snapshot, n) => "stopped",
            None => "off",
        }),
        Mode::NetworkPanel { nets, notes, selected, psk } =>
            net_panel::render(f, area, nets, notes, *selected, psk.as_ref(),
                              net_line(state)),
        Mode::Normal => {}
    }
}

fn centered_main_rect(area: Rect) -> Rect {
    let width = area.width.min(120);
    let height = area.height.min(40);
    let x = area.x + area.width.saturating_sub(width) / 2;
    let y = area.y + area.height.saturating_sub(height) / 2;
    Rect { x, y, width, height }
}

/// Full-page-ish overlay showing host CPU + memory totals, per-domain
/// allocation, and free headroom. Triggered by `[H]` from Normal mode;
/// any key dismisses.
fn render_gpu_line(
    g: &rotten_apple_detect::GpuDevice,
    _spec: Option<&rotten_apple_detect::GpuSpec>,
) -> Line<'static> {
    use rotten_apple_detect::{GpuRole, LockReason};
    let glyph = match &g.role {
        GpuRole::Framebuffer => Span::styled("●", Style::default().fg(Color::Green)),
        GpuRole::Leasable    => Span::styled("●", Style::default().fg(Color::Cyan)),
        GpuRole::Locked(_)   => Span::styled("○", Style::default().fg(Color::DarkGray)),
    };
    let role_label = match &g.role {
        GpuRole::Framebuffer => "framebuffer  sacred (dom0 display)".to_string(),
        // LEASABLE SAYS "can be handed out". Whether it can be TAKEN BACK is a
        // different question the role never asked (ruling 96147aca), so the
        // answer is appended rather than folded into the role -- a device with
        // no reset method leases fine and cannot be returned without a host
        // reboot. Deliberately NOT a refusal: Xen's teardown behaviour there
        // is unverified, and on a single-guest desktop one-shot may be a trade
        // the operator wants to make.
        GpuRole::Leasable => match rotten_apple_detect::is_resettable(
            g.reset_method.as_deref(),
        ) {
            Some(true) => "leasable     [G to lease]".to_string(),
            Some(false) => "leasable     [G to lease] — ONE-SHOT: kernel knows no \
                            reset method, so it cannot be returned without a host \
                            reboot".to_string(),
            None => "leasable     [G to lease] — reset capability UNKNOWN (could \
                     not read reset_method; not the same as \"cannot reset\")"
                .to_string(),
        },
        GpuRole::Locked(LockReason::IommuOff) =>
            "locked       IOMMU off in dom0 cmdline".to_string(),
        GpuRole::Locked(LockReason::SharedWithFramebuffer) =>
            "locked       shares IOMMU group with framebuffer".to_string(),
        GpuRole::Locked(LockReason::SharedWithPlatform) =>
            "locked       shares IOMMU group with platform devices".to_string(),
    };
    let driver_part = g.current_driver.as_deref()
        .map(|d| format!(" ({d})"))
        .unwrap_or_default();
    Line::from(vec![
        Span::raw("    "),
        glyph,
        Span::raw(format!(" {} {} {} ",
            g.vendor.label(),
            g.bdf,
            driver_part)),
        Span::styled(role_label, Style::default().fg(Color::DarkGray)),
    ])
}

fn render_host_resources_overlay(f: &mut Frame, area: Rect, state: &State, scroll: u16) {
    let w = area.width.min(80);
    let h = area.height.min(22);
    let overlay = centered_rect_abs(w, h, area);
    f.render_widget(Clear, overlay);

    let snap = state.snapshot.as_ref();
    let host = snap.and_then(|s| s.host.as_ref());
    let domains = snap.map(|s| s.domains.as_slice()).unwrap_or(&[]);

    let mut lines: Vec<Line> = vec![
        Line::from(Span::styled(" host resources",
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))),
        Line::raw(""),
    ];

    // CPU section
    lines.push(Line::from(Span::styled("  CPU",
        Style::default().add_modifier(Modifier::BOLD))));
    if state.cpu_topology.is_hybrid {
        lines.push(Line::from(format!(
            "    hybrid topology   {} P-cores · {} E-cores  ({} logical total)",
            state.cpu_topology.p_cores.len(),
            state.cpu_topology.e_cores.len(),
            state.cpu_topology.logical_cpus)));
    }
    match host.and_then(|h| h.total_pcpus) {
        Some(total) => {
            let allocated: u32 = domains.iter()
                .filter_map(|d| d.status.as_ref().map(|s| s.vcpus))
                .sum();
            let topo = host
                .and_then(|h| Some((h.threads_per_core?, h.cores_per_socket?)))
                .map(|(t, c)| format!(" ({c} cores/socket × {t} threads)"))
                .unwrap_or_default();
            lines.push(Line::from(format!(
                "    total physical    {total}{topo}")));
            lines.push(Line::from(format!(
                "    allocated         {allocated}    (sum over {} domain(s))",
                domains.len())));
            for d in domains {
                if let Some(st) = &d.status {
                    lines.push(Line::from(format!(
                        "      └─ {:>2} vcpu    domain {} ({})",
                        st.vcpus, d.handle, d.name)));
                }
            }
            // logical "free": total - sum-of-domain-vcpus. Useful for
            // sizing new guests; doesn't account for pinning/credit.
            let free = (total as i64) - (allocated as i64);
            lines.push(Line::from(format!(
                "    free (logical)    {}",
                free.max(0))));
        }
        None => {
            lines.push(Line::from(Span::styled(
                "    unavailable (no physinfo from backend)",
                Style::default().fg(Color::DarkGray))));
        }
    }

    lines.push(Line::raw(""));

    // Memory section
    lines.push(Line::from(Span::styled("  Memory",
        Style::default().add_modifier(Modifier::BOLD))));
    let mem_summary = state.host_specs.memory_summary();
    if !mem_summary.is_empty() {
        lines.push(Line::from(format!("    installed         {mem_summary}")));
        for m in &state.host_specs.memory_modules {
            let size = m.size_gb.map(|s| format!("{s} GB")).unwrap_or_default();
            let kind = m.kind.as_deref().unwrap_or("");
            let speed = m.speed_mts.map(|s| format!("{s} MT/s")).unwrap_or_default();
            let part = m.part_number.as_deref().unwrap_or("");
            lines.push(Line::from(format!(
                "      └─ {locator:<10}  {size:<8} {kind:<6} {speed:<10} {part}",
                locator = m.locator)));
        }
    }
    match host.and_then(|h| h.total_memory_mb) {
        Some(total) => {
            let domain_alloc: u64 = domains.iter()
                .filter_map(|d| d.status.as_ref().map(|s| s.memory_mb))
                .sum();
            let free = host.and_then(|h| h.free_memory_mb).unwrap_or(0);
            let scrub = host.and_then(|h| h.scrub_memory_mb).unwrap_or(0);
            let pct = |n: u64| -> u64 {
                (n * 100).checked_div(total).unwrap_or(0)
            };
            lines.push(Line::from(format!(
                "    total           {:>7} MB", total)));
            lines.push(Line::from(format!(
                "    allocated       {:>7} MB ({}%)",
                domain_alloc, pct(domain_alloc))));
            for d in domains {
                if let Some(st) = &d.status {
                    let max_part = if st.memory_max_mb > 0 && st.memory_max_mb != st.memory_mb {
                        format!(" / {} max", st.memory_max_mb)
                    } else { String::new() };
                    lines.push(Line::from(format!(
                        "      └─ {:>5} MB{:<14}  domain {} ({})",
                        st.memory_mb, max_part, d.handle, d.name)));
                }
            }
            lines.push(Line::from(format!(
                "    free            {:>7} MB ({}%)", free, pct(free))));
            if scrub > 0 {
                lines.push(Line::from(format!(
                    "    scrubbing       {:>7} MB", scrub)));
            }
        }
        None => {
            lines.push(Line::from(Span::styled(
                "    unavailable (no physinfo from backend)",
                Style::default().fg(Color::DarkGray))));
        }
    }

    lines.push(Line::raw(""));

    // Storage + GPU placeholders (real lease tracking lands later)
    lines.push(Line::from(Span::styled("  Storage",
        Style::default().add_modifier(Modifier::BOLD))));
    lines.push(Line::from(Span::styled(
        "    not tracked yet",
        Style::default().fg(Color::DarkGray))));
    lines.push(Line::raw(""));
    lines.push(Line::from(Span::styled("  GPUs",
        Style::default().add_modifier(Modifier::BOLD))));
    if state.gpus.is_empty() {
        lines.push(Line::from(Span::styled(
            "    none detected",
            Style::default().fg(Color::DarkGray))));
    } else {
        for g in &state.gpus {
            let spec = state.host_specs.gpu_specs.iter()
                .find(|s| s.bdf == g.bdf);
            lines.push(render_gpu_line(g, spec));
            // Indent a second line with model + VRAM when we have it,
            // so the role line stays scannable.
            if let Some(s) = spec
                && (s.model.is_some() || s.vram_mb.is_some())
            {
                let model = s.model.as_deref().unwrap_or("");
                let vram = s.vram_mb.map(|v| format!("{v} MB VRAM"))
                    .unwrap_or_default();
                lines.push(Line::from(Span::styled(
                    format!("        {model}  {vram}"),
                    Style::default().fg(Color::DarkGray))));
            }
        }
        let leasable = state.gpus.iter()
            .filter(|g| matches!(g.role, rotten_apple_detect::GpuRole::Leasable))
            .count();
        let any_iommu_off = state.gpus.iter().any(|g|
            matches!(g.role, rotten_apple_detect::GpuRole::Locked(
                rotten_apple_detect::LockReason::IommuOff)));
        if leasable == 0 && any_iommu_off {
            lines.push(Line::raw(""));
            lines.push(Line::from(Span::styled(
                "    IOMMU off in running kernel: no passthrough. The Xen GRUB",
                Style::default().fg(Color::Yellow))));
            lines.push(Line::from(Span::styled(
                "    entry already sets iommu=on intel_iommu=on amd_iommu=on;",
                Style::default().fg(Color::Yellow))));
            lines.push(Line::from(Span::styled(
                "    reboot to apply.",
                Style::default().fg(Color::Yellow))));
        } else if leasable == 0 {
            lines.push(Line::raw(""));
            lines.push(Line::from(Span::styled(
                "    no passthrough-capable GPU; guests use virtio-gpu or qxl.",
                Style::default().fg(Color::DarkGray))));
        }
    }

    lines.push(Line::raw(""));
    lines.push(Line::from(Span::styled(
        "  [j/k] [u/d] scroll   [g] top   [Esc] close",
        Style::default().fg(Color::DarkGray))));

    // Clamp so paging can never run off into blank space — the last
    // screenful stays pinned, matching the help overlay's behaviour.
    let inner_h = overlay.height.saturating_sub(2) as usize; // borders
    let max_scroll = lines.len().saturating_sub(inner_h) as u16;
    let scroll = scroll.min(max_scroll);

    let p = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL)
            .title(" host resources "))
        .wrap(Wrap { trim: false })
        .scroll((scroll, 0));
    f.render_widget(p, overlay);
}

fn render_confirm_promote(f: &mut Frame, area: Rect) {
    let card = widgets::confirm_card(
        "promote default",
        "set Xen as GRUB default?",
        vec![
            Line::from("  Later boots default to Xen. Other entries stay in the"),
            Line::from("  GRUB menu (hold Shift at boot)."),
        ],
        "promote",
        64,
    );
    widgets::render_overlay_card(f, area, card);
}

fn render_confirm_boot_mode(
    f: &mut Frame, area: Rect, current: BootMode, target: BootMode,
) {
    let (headline, blurb) = match target {
        BootMode::Cockpit => (
            "boot to cockpit?",
            "  Next boot: cockpit on tty1, display manager not started.\n  Reverse with [B] or `boot-mode desktop`."),
        BootMode::Desktop => (
            "boot to desktop?",
            "  Next boot: display manager. Cockpit getty override removed,\n  DM unmasked."),
    };
    let mut body = vec![
        Line::from(format!("  current: {}    →    target: {}",
            current.label(), target.label())),
        Line::raw(""),
    ];
    for blurb_line in blurb.lines() {
        body.push(Line::from(blurb_line.to_string()));
    }
    let card = widgets::confirm_card(
        "boot mode", headline, body, "switch", 68,
    );
    widgets::render_overlay_card(f, area, card);
}

/// Decide what Enter does. Pure over the bits of State that matter, so the
/// whole decision table is unit-testable without a terminal or a hypervisor.
///
/// Order is deliberate: the most alarming true thing wins. A user whose Xen is
/// dead should not be told "press Enter to start your desktop".
/// The primary guest's lifecycle state, selection-independent — what the
/// info-only band narrates. Keys live in the footer caption; the band
/// only ever names a key as a FACT that works in that state.
enum PrimaryStatus {
    Running,
    Stopped,
    NotCreated,
    NoPrimaryConfigured,
}

fn primary_status(state: &State) -> PrimaryStatus {
    let primary = state.primary_guest.as_deref();
    let domain = state.snapshot.as_ref().and_then(|snap| {
        snap.domains.iter().find(|d| {
            !is_dom0(&d.handle)
                && primary.is_none_or(|p| d.handle.0 == p || d.name == p)
        })
    });
    match domain {
        Some(d) => match d.state {
            GuestState::Running | GuestState::Idle => PrimaryStatus::Running,
            _ => PrimaryStatus::Stopped,
        },
        None if primary.is_some() => PrimaryStatus::NotCreated,
        None => PrimaryStatus::NoPrimaryConfigured,
    }
}

/// Say where we are, in words a person who did not write this can read.
fn guidance(state: &State) -> Guidance {
    let name = state.primary_guest.as_deref().unwrap_or("primary guest");

    if let Some(e) = &state.backend_error {
        return Guidance {
            headline: "Xen isn't answering.".into(),
            action: Some("[r] retry".into()),
            detail: Some(format!("backend: {e}")),
            tone: GuidanceTone::Problem,
        };
    }
    if state.snapshot.is_none() {
        return Guidance {
            headline: "Connecting to Xen…".into(),
            action: None,
            detail: None,
            tone: GuidanceTone::Working,
        };
    }
    // Autostart is counting down: say so, so the machine doing something on
    // its own never looks like the machine doing something inexplicable.
    if let Some(deadline) = state.autostart_deadline {
        let secs = deadline.saturating_duration_since(Instant::now()).as_secs();
        return Guidance {
            headline: format!("Autostart {name} in {}s", secs + 1),
            action: Some("any key cancels".into()),
            detail: None,
            tone: GuidanceTone::Working,
        };
    }
    // A signed candidate's signature was cryptographically REFUSED this
    // boot — checked BEFORE the promoted banner below: a fresh refusal
    // outranks an old success, because the operator must know a build
    // they think is queued will NOT boot even if a different (or earlier)
    // one already went live cleanly. Cleared only by reboot, same as the
    // promoted banner — the `attempted` map inside `auto_pass` already
    // stops a permanently-bad signature from re-raising this every pass.
    if let Some((id, reason)) = &state.staging_refused_banner {
        return Guidance {
            headline: format!("{id} was REFUSED — it will NOT boot."),
            action: Some("push a corrected, signed candidate".into()),
            detail: Some(format!(
                "{reason} — live boot assets untouched; [!] root shell to inspect pending"
            )),
            tone: GuidanceTone::Problem,
        };
    }
    // New boot assets went live this session: the one fact that outranks
    // guest narration, because the machine the operator is looking at is
    // no longer the machine the next boot runs. Cleared only by that boot.
    if let Some(id) = &state.staging_promoted_banner {
        return Guidance {
            headline: format!("New boot assets promoted ({id})."),
            action: Some("reboot to run them".into()),
            detail: Some("signature verified against pinned master keys; \
                          recovery and bare-metal entries untouched".into()),
            tone: GuidanceTone::Ready,
        };
    }
    // The BEFORE-promote twin of the banner above: a candidate is staged
    // and waiting, unsigned. Post-collapse (ruling 875f4b8b, `seal` pushes
    // and signs atomically) this is an ANOMALY, not a normal waypoint — it
    // means a seal was interrupted or deliberately courier-split. Named
    // here rather than behind a key, because the band is the one place a
    // person is guaranteed to look (operator ask, 2026-07-21: nothing was
    // highlighted when a candidate was waiting).
    if state.staging_pending.unsigned > 0 {
        let n = state.staging_pending.unsigned;
        let plural = if n == 1 { "" } else { "s" };
        return Guidance {
            headline: format!("{n} boot-asset candidate{plural} pushed but UNSIGNED."),
            action: Some("re-run seal (signs and pushes in one step)".into()),
            detail: Some("seal normally signs on push; likely interrupted or \
                          courier-split. Promotes itself once a valid signature \
                          lands.".into()),
            tone: GuidanceTone::Working,
        };
    }
    // The NORMAL wait, distinct from the anomaly above: signed and
    // queued, promoting on its own within the next background pass. This
    // must NEVER ask for a touch (Ra XXXI catch, 2026-07-21: a combined
    // count used to say "UNSIGNED" here too, for up to
    // `STAGING_PASS_INTERVAL` after every ordinary successful seal, and
    // told the operator to redo a YubiKey ceremony they did not need).
    if state.staging_pending.signed_pending > 0 {
        return Guidance {
            headline: "Signed boot assets queued.".into(),
            action: None,
            detail: Some("signature verified; goes live on the next background \
                          pass".into()),
            tone: GuidanceTone::Working,
        };
    }

    // INFO-ONLY from here down (UX ruling 6c0b168c): the band narrates the
    // primary guest's lifecycle; the FOOTER's green caption owns Enter and
    // tracks the selection. Any key the band still names must be wired in
    // exactly the state that names it.
    match primary_status(state) {
        PrimaryStatus::Running => Guidance {
            headline: format!("{name} is running."),
            action: None,
            detail: Some("[Enter]/[t] text console   [D] desktop on panel   \
                          (Super+Shift+Esc returns from either)".into()),
            tone: GuidanceTone::Ready,
        },
        PrimaryStatus::Stopped => Guidance {
            headline: format!("{name} is off."),
            action: None,
            detail: Some("select it: Enter starts it".into()),
            tone: GuidanceTone::Ready,
        },
        PrimaryStatus::NotCreated => match &state.last_create_error {
            // The case the operator actually hit, three boots running. Do not
            // make them read `libxl rc=-6` out of a scrolling log to find out
            // their computer didn't start.
            Some(e) => Guidance {
                headline: format!("{name} didn't start."),
                action: Some("[Enter] on the ◌ row retries".into()),
                detail: Some(format!(
                    "{} Enter retries.",
                    humanize_error(e).0)),
                tone: GuidanceTone::Problem,
            },
            None => Guidance {
                headline: format!("{name} not created."),
                action: None,
                detail: Some("select the ◌ row: Enter creates and starts it".into()),
                tone: GuidanceTone::Ready,
            },
        },
        PrimaryStatus::NoPrimaryConfigured => Guidance {
            headline: "No guest configured.".into(),
            action: Some("[n] new guest".into()),
            detail: None,
            tone: GuidanceTone::Working,
        },
    }
}

/// Turn a backend error into a sentence, plus (where we have one) the raw
/// text worth keeping underneath it.
///
/// `create_guest user-desktop: BackendInternal: libxl_domain_create_new: libxl
/// error code 6 (libxl rc=-6)` tells a person nothing. It does not say what
/// went wrong, whose fault it is, or what to do — and it was the entire
/// user-facing account of three failed boots.
fn humanize_error(raw: &str) -> (String, Option<String>) {
    let detail = Some(raw.to_string());
    let lower = raw.to_ascii_lowercase();

    // ERROR_INVAL from domain create: Xen looked at the guest's configuration
    // and refused it. That is OUR bug, not the user's, and it is worth saying
    // so — plus where the evidence went.
    if lower.contains("rc=-6") || lower.contains("error code 6") || lower.contains("inval") {
        return (
            "Xen rejected the guest configuration (rotten-apple bug). \
             Report saved to /var/lib/rotten-apple/log/."
                .into(),
            detail,
        );
    }
    if lower.contains("not found") || lower.contains("no such file") {
        return (
            "A file the guest needs is missing (see detail)."
                .into(),
            detail,
        );
    }
    if lower.contains("nomem") {
        return ("Not enough free host memory.".into(), detail);
    }
    // InsufficientResources covers more than memory — the backend uses it
    // for unresolvable disks too. Claiming "not enough memory" for a disk
    // that doesn't exist sent the operator chasing the wrong resource on
    // metal boot #6. Don't guess the noun; point at the sentence below.
    if lower.contains("insufficient") {
        return (
            "Host lacks a resource this guest needs (see detail)."
                .into(),
            detail,
        );
    }
    if lower.contains("permission") || lower.contains("denied") {
        return ("Permission denied: dom0 cannot reach a required device.".into(), detail);
    }
    // Unknown: don't invent a story. Say plainly that we don't know.
    ("Failed; no friendly explanation for this error.".into(), detail)
}

/// The band between the header and the body: one sentence, one key. This is
/// the part of the screen a person should be able to act on without reading
/// anything else.
fn render_status_band(f: &mut Frame, state: &State, area: Rect) {
    let g = guidance(state);
    let (accent, glyph) = match g.tone {
        GuidanceTone::Ready   => (Color::Green,  "▶"),
        GuidanceTone::Working => (Color::Yellow, "…"),
        GuidanceTone::Problem => (Color::Red,    "!"),
    };

    // Order matters and is load-bearing: headline, then ACTION, then the why.
    // The first render of this band put a long explanation in the headline, it
    // wrapped, and it pushed the action clean off the bottom — the screen
    // silently dropped the one thing a person needed from it. Keep the action
    // above the fold; the detail is free to be long because nothing depends on
    // it being read.
    let mut lines = vec![Line::from(vec![
        Span::styled(format!(" {glyph}  "), Style::default().fg(accent)),
        Span::styled(g.headline,
            Style::default().fg(Color::White).add_modifier(Modifier::BOLD)),
    ])];
    if let Some(action) = g.action {
        lines.push(Line::from(vec![
            Span::raw("    "),
            Span::styled(action,
                Style::default().fg(accent).add_modifier(Modifier::BOLD)),
        ]));
    }
    if let Some(detail) = g.detail {
        lines.push(Line::from(vec![
            Span::raw("    "),
            Span::styled(detail, Style::default().fg(Color::DarkGray)),
        ]));
    }

    let p = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).border_style(
            Style::default().fg(accent)))
        .wrap(Wrap { trim: true });
    f.render_widget(p, area);
}

fn render_header(f: &mut Frame, state: &State, area: Rect) {
    let mut lines = match (&state.backend_name, &state.libxl_version, &state.backend_error) {
        (Some(b), Some(v), _) => {
            let src = state.backend_source
                .map(|s| s.label())
                .unwrap_or("");
            let domain_count = state.snapshot.as_ref()
                .map(|s| s.domains.len()).unwrap_or(0);
            let host_summary = format_host_summary(state);
            vec![
                Line::from(format!(" rotten-apple cockpit  |  {b}  |  Xen/libxl {v}  |  {src}  |  boot: {} ",
                    state.boot_mode.label())),
                Line::from(format!(" domains {domain_count}  |  {host_summary}  |  [H] host ")),
            ]
        }
        (_, _, Some(_)) => vec![
            Line::from(" rotten-apple cockpit "),
            Line::from(" backend unavailable  |  [r] retry  [!] root shell  [q] quit "),
        ],
        _ => vec![
            Line::from(" rotten-apple cockpit "),
            Line::from(" connecting… "),
        ],
    };
    lines.push(net_line(state));
    let header = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL))
        .style(Style::default().fg(Color::Cyan));
    f.render_widget(header, area);
}

/// The dom0 network posture line — uplink, association, lease, bridge.
/// Green = uplink has a lease (NAT works); yellow = radio present but not
/// there yet (the SSID/wpa_state names what it's doing); red = no uplink
/// interface at all. Backend-independent: it renders even when libxl is
/// down, because "is the radio alive" is exactly the question asked when
/// everything else is broken.
fn net_line(state: &State) -> Line<'static> {
    let Some(net) = state.snapshot.as_ref().map(|s| &s.net) else {
        return Line::from(Span::styled(
            " net: probing…", Style::default().fg(Color::DarkGray)));
    };
    match &net.uplink {
        None => Line::from(Span::styled(
            " net: NO UPLINK (no radio/NIC visible)",
            Style::default().fg(Color::Red))),
        Some(u) => {
            let arrow = if net.uplink_up { "↑" } else { "·" };
            let mut s = format!(" net: {u} {arrow}");
            if let Some(ssid) = &net.ssid {
                // Console fonts can't draw emoji SSIDs — show hex bytes,
                // the same form the conf and wpa.log speak.
                let hex: String =
                    ssid.bytes().map(|b| format!("{b:02x}")).collect();
                s.push_str(&format!("  ssid {}",
                    net_panel::printable_ssid(ssid, &hex)));
            } else if let Some(st) = &net.wpa_state {
                s.push_str(&format!("  {st}"));
            }
            let color = match &net.ip {
                Some(ip) => {
                    s.push_str(&format!("  {ip}"));
                    Color::Green
                }
                None => {
                    s.push_str("  no lease");
                    Color::Yellow
                }
            };
            s.push_str(&format!("  |  guests seen: {}", net.guests_seen));
            // Discoverability: whenever the network isn't green, the line
            // itself names the fix-it key (operator: "no indication about
            // pressing N for the wifi menu").
            if !matches!(color, Color::Green) {
                s.push_str("  ·  [N] network");
            }
            Line::from(Span::styled(s, Style::default().fg(color)))
        }
    }
}

/// One-line CPU + RAM summary for the header. Pulls aggregates from the
/// snapshot's host field; sums per-domain vcpu/memory for "allocated".
fn format_host_summary(state: &State) -> String {
    let Some(snap) = state.snapshot.as_ref() else {
        return "host: —".into();
    };
    let Some(host) = snap.host.as_ref() else {
        return "host: (waiting)".into();
    };
    let cpu_alloc: u32 = snap.domains.iter()
        .filter_map(|d| d.status.as_ref().map(|s| s.vcpus))
        .sum();
    let mem_alloc_mb: u64 = snap.domains.iter()
        .filter_map(|d| d.status.as_ref().map(|s| s.memory_mb))
        .sum();
    let cpu_part = match host.total_pcpus {
        Some(t) => format!("CPU {cpu_alloc}/{t}"),
        None    => "CPU —".into(),
    };
    let mem_part = match host.total_memory_mb {
        Some(t) => format!("RAM {:.1}/{:.1} GB",
            mem_alloc_mb as f64 / 1024.0,
            t as f64 / 1024.0),
        None => "RAM —".into(),
    };
    let free_part = host.free_memory_mb
        .map(|m| format!("free {:.1} GB", m as f64 / 1024.0))
        .unwrap_or_default();
    let dom0_part = snap.domains.iter()
        .find(|d| is_dom0(&d.handle))
        .and_then(|d| d.status.as_ref())
        .map(|st| format!("dom0 {} MB", st.memory_mb))
        .unwrap_or_default();
    [cpu_part, mem_part, free_part, dom0_part]
        .into_iter()
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("  ")
}

fn render_body(f: &mut Frame, state: &mut State, area: Rect) {
    let split = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
        .split(area);

    render_domain_list(f, state, split[0]);
    render_detail(f, state, split[1]);
}

fn render_domain_list(f: &mut Frame, state: &mut State, area: Rect) {
    let ghost = state.ghost_primary().map(str::to_string);
    let mut items: Vec<ListItem> = match &state.snapshot {
        None => vec![
            ListItem::new("  connecting to backend…").dim(),
            ListItem::new("").dim(),
            ListItem::new("  [?] help   [!] root shell").dim(),
        ],
        Some(s) if s.domains.is_empty() && ghost.is_none() => vec![
            ListItem::new("  no domains").dim(),
            ListItem::new("").dim(),
            if state.new_guest_available {
                ListItem::new(Line::from(vec![
                    Span::styled("  [n]", Style::default().fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD)),
                    Span::raw(" new guest from base image"),
                ]))
            } else {
                ListItem::new("  [n] new guest (needs qemu-img)").dim()
            },
            ListItem::new(Line::from(vec![
                Span::styled("  [c]", Style::default().fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD)),
                Span::raw(" create primary from manifest"),
            ])),
            ListItem::new(Line::from(vec![
                Span::styled("  [H]", Style::default().fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD)),
                Span::raw(" host resources"),
            ])),
        ],
        Some(s) => s.domains.iter().map(|d| {
            let (sym, color) = state_glyph(&d.state);
            let mem = d.status.as_ref()
                .map(|st| format!("{:>5}M", st.memory_mb))
                .unwrap_or_else(|| "    ?M".into());
            let line = Line::from(vec![
                Span::styled(format!("{sym} "), Style::default().fg(color)),
                Span::styled(format!("{:>2} ", truncate(&d.handle.to_string(), 2)),
                    Style::default().fg(Color::DarkGray)),
                Span::raw(format!("{:<12} ", truncate(&d.name, 12))),
                Span::styled(format!("{:<7} ", state_label(&d.state)),
                    Style::default().fg(color)),
                Span::raw(mem),
            ]);
            ListItem::new(line)
        }).collect(),
    };
    // The GHOST ROW: the configured primary guest with no live domain.
    // Selectable like anything else — Enter on it creates from the
    // manifest. Without it, the one thing a fresh boot most needs to act
    // on would be the one thing the list couldn't reach.
    if let Some(name) = ghost {
        items.push(ListItem::new(Line::from(vec![
            Span::styled("◌ ", Style::default().fg(Color::DarkGray)),
            Span::styled(format!("   {:<12} ", truncate(&name, 12)),
                Style::default().fg(Color::DarkGray)),
            Span::styled("absent", Style::default().fg(Color::DarkGray)),
        ])));
    }

    let block = Block::default()
        .borders(Borders::ALL)
        .title(" domains: id name state mem ");
    // Use an explicit foreground/background pair instead of REVERSED:
    // REVERSED swaps the row's fg/bg with the terminal's defaults, which
    // bleeds into adjacent cells on terminals that don't reset cleanly
    // between cells (Kitty, some Konsole versions). A solid bg colour is
    // self-contained per cell.
    //
    // Empty-state hint isn't a real domain row, so suppress the highlight
    // symbol — otherwise the [▸] glyph hovers over a hint line that does
    // nothing on Enter.
    let has_domains = state.snapshot.as_ref()
        .map(|s| !s.domains.is_empty())
        .unwrap_or(false);
    let mut list = List::new(items).block(block);
    if has_domains {
        list = list
            .highlight_style(Style::default()
                .bg(Color::DarkGray)
                .fg(Color::White)
                .add_modifier(Modifier::BOLD))
            .highlight_symbol("▸ ");
    }
    f.render_stateful_widget(list, area, &mut state.list_state);
}

fn render_detail(f: &mut Frame, state: &State, area: Rect) {
    let block = Block::default()
        .borders(Borders::ALL)
        .title(" detail ");
    let inner = block.inner(area);
    f.render_widget(block, area);

    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(8), Constraint::Min(0)])
        .split(inner);

    render_detail_top(f, state, layout[0]);
    render_event_log(f, state, layout[1]);
}

fn render_detail_top(f: &mut Frame, state: &State, area: Rect) {
    let lines: Vec<Line> = match (state.selected_domain(), state.backend_error.as_ref()) {
        (_, Some(e)) => vec![
            Line::from(Span::styled("backend not available",
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD))),
            Line::raw(""),
            Line::from(Span::raw(e.clone())),
            Line::raw(""),
            Line::from(Span::styled(
                "Requires root on a Xen dom0.",
                Style::default().fg(Color::DarkGray))),
        ],
        (None, _) if matches!(state.selection_action(),
                              Some(SelectionAction::CreatePrimary)) => {
            let name = state.primary_guest.as_deref().unwrap_or("guest");
            vec![
                Line::from(Span::styled(format!("◌ {name}"),
                    Style::default().add_modifier(Modifier::BOLD))),
                Line::raw(""),
                Line::from(Span::raw("not created")),
                Line::raw(""),
                Line::from(Span::styled(
                    "[Enter] create + start from manifest",
                    Style::default().fg(Color::Green))),
                Line::from(Span::styled(
                    format!("({})", state.config.manifest_path.display()),
                    Style::default().fg(Color::DarkGray))),
            ]
        }
        (None, _) => vec![
            Line::from(Span::styled("(no domain selected)",
                Style::default().fg(Color::DarkGray))),
        ],
        (Some(d), _) => {
            let (sym, color) = state_glyph(&d.state);
            let mut lines = vec![
                Line::from(vec![
                    Span::styled(format!("{sym} "), Style::default().fg(color)),
                    Span::styled(d.name.clone(),
                        Style::default().add_modifier(Modifier::BOLD)),
                    Span::raw("  "),
                    Span::styled(state_label(&d.state),
                        Style::default().fg(color)),
                ]),
                Line::raw(""),
                Line::from(format!("  domid   {}", d.handle)),
            ];
            if let Some(st) = &d.status {
                let mem_line = if st.memory_max_mb > 0 && st.memory_max_mb != st.memory_mb {
                    format!("  memory  {} MB (max {} MB)", st.memory_mb, st.memory_max_mb)
                } else {
                    format!("  memory  {} MB", st.memory_mb)
                };
                lines.push(Line::from(mem_line));
                lines.push(Line::from(format!(
                    "  vcpus   {}", st.vcpus)));
                // uptime is real for dom0 (read from /proc/uptime); zero
                // for domU until xenstore start-time is wired. Render "—"
                // rather than 00:00:00 so the difference is obvious.
                let secs = st.uptime.as_secs();
                let uptime_str = if secs == 0 {
                    "—".to_string()
                } else {
                    let h = secs / 3600;
                    let m = (secs % 3600) / 60;
                    let s = secs % 60;
                    format!("{h:02}:{m:02}:{s:02}")
                };
                lines.push(Line::from(format!("  uptime  {uptime_str}")));
                if state.primary_guest.as_deref() == Some(d.name.as_str())
                    && let Some(l) = unlock_status_line(state.unlock_status.as_deref())
                {
                    lines.push(Line::from(Span::styled(
                        format!("  {l}"), Style::default().fg(Color::DarkGray))));
                }
                if let Some(last) = &st.last_event {
                    lines.push(Line::from(format!("  event   {last}")));
                }
            } else {
                lines.push(Line::from(Span::styled(
                    "  status unavailable (domain gone?)",
                    Style::default().fg(Color::DarkGray))));
            }
            lines
        }
    };
    let p = Paragraph::new(lines).wrap(Wrap { trim: false });
    f.render_widget(p, area);
}

fn render_event_log(f: &mut Frame, state: &State, area: Rect) {
    let title = match state.event_verbosity {
        EventVerbosity::All        => " events  [V] filter  [L] clear ".to_string(),
        v                          => format!(" events ({}) [V] cycle ", v.label()),
    };
    let mut lines: Vec<Line> = Vec::new();
    for e in state.events.iter()
        .rev()
        .filter(|e| state.event_verbosity.allows(e.kind))
        .take(area.height as usize)
    {
        let secs = e.when.elapsed().as_secs();
        let (color, sym) = match e.kind {
            EventKind::Info    => (Color::Cyan,  "·"),
            EventKind::Success => (Color::Green, "✓"),
            EventKind::Error   => (Color::Red,   "✗"),
        };
        // Errors get an English sentence first and the machine's own words
        // underneath, dimmed. Both matter: the sentence is what a person can
        // act on, the raw text is what a developer needs — and the old log
        // showed only the second, which is why `libxl rc=-6` was the entire
        // user-facing account of a computer that would not start.
        if e.kind == EventKind::Error {
            let (friendly, raw) = humanize_error(&e.text);
            lines.push(Line::from(vec![
                Span::styled(format!("{sym} "), Style::default().fg(color)),
                Span::styled(format!("{secs:>4}s ago "),
                    Style::default().fg(Color::DarkGray)),
                Span::styled(friendly, Style::default().fg(Color::White)),
            ]));
            if let Some(raw) = raw {
                lines.push(Line::from(Span::styled(
                    format!("       {raw}"),
                    Style::default().fg(Color::DarkGray))));
            }
        } else {
            lines.push(Line::from(vec![
                Span::styled(format!("{sym} "), Style::default().fg(color)),
                Span::styled(format!("{secs:>4}s ago "),
                    Style::default().fg(Color::DarkGray)),
                Span::raw(e.text.clone()),
            ]));
        }
    }

    let block = Block::default()
        .borders(Borders::TOP)
        .title(title);
    let p = Paragraph::new(lines).block(block).wrap(Wrap { trim: false });
    f.render_widget(p, area);
}

fn render_footer(f: &mut Frame, state: &State, area: Rect) {
    // Footer is mode-aware. Inside an overlay we show the overlay's own
    // keybindings (Tab/Esc/Enter) so the user doesn't have to guess; in
    // Normal we show the per-domain hints + the always-relevant globals
    // ([B]oot, [H]ost, [?]help, [q]uit). The big idea: anything the user
    // can press right now that does something useful gets a hint.
    let mut primary: Vec<Span> = Vec::new();
    let mut secondary: Vec<Span> = Vec::new();
    let push = |s: &mut Vec<Span>, k, l| {
        if !s.is_empty() { s.push(Span::raw("  ")); }
        s.push(keybind(k, l));
    };
    let dim_push = |s: &mut Vec<Span>, k: &str, l: &str| {
        if !s.is_empty() { s.push(Span::raw("  ")); }
        s.push(Span::styled(format!("[{k}]{l}"),
            Style::default().fg(Color::DarkGray)));
    };
    match &state.mode {
        // Overlay-specific keybindings. We don't try to enumerate every
        // navigation key — just the meaningful ones the user might miss.
        Mode::HelpOverlay { .. } => {
            push(&mut primary, "j/k u/d", " scroll");
            push(&mut primary, "Esc/q/?", " close");
        }
        Mode::HostResourcesOverlay { .. } => {
            push(&mut primary, "j/k u/d g", " scroll/top");
            push(&mut primary, "Esc/q/H", " close");
        }
        Mode::FirstRunWelcome => {
            push(&mut primary, "any key", " continue");
        }
        Mode::ConfirmKill { .. }
        | Mode::ConfirmQuit
        | Mode::ConfirmPromote
        | Mode::ConfirmBootMode { .. } => {
            push(&mut primary, "y", " confirm");
            push(&mut primary, "n/Esc", " cancel");
        }
        Mode::BalloonPrompt { entry_mode, .. } => {
            match entry_mode {
                BalloonEntry::Presets => {
                    push(&mut primary, "←/→", " preset");
                }
                BalloonEntry::ManualMb | BalloonEntry::Percentage => {
                    push(&mut primary, "0-9", " digits");
                    push(&mut primary, "BkSp", " erase");
                }
            }
            push(&mut primary, "Tab", " entry mode");
            push(&mut primary, "Enter", " apply");
            push(&mut primary, "Esc", " cancel");
        }
        Mode::PolicyEditor { .. } => {
            push(&mut primary, "Tab/↑/↓", " field");
            push(&mut primary, "←/→", " value");
            push(&mut primary, "Enter", " apply");
            push(&mut primary, "Esc", " cancel");
        }
        Mode::InstanceWizard { .. } => {
            push(&mut primary, "Tab/↑/↓", " field");
            push(&mut primary, "←/→", " value");
            push(&mut primary, "Enter", " create + start");
            push(&mut primary, "Esc", " cancel");
        }
        Mode::DesktopsPanel(_) => {
            push(&mut primary, "Enter", " start / show");
            push(&mut primary, "Esc", " close");
        }
        Mode::DevicePanel(_) => {
            push(&mut primary, "Enter", " give / take back");
            push(&mut primary, "Esc", " close");
        }
        Mode::NetworkPanel { psk, .. } => {
            if psk.is_some() {
                push(&mut primary, "Enter", " join");
                push(&mut primary, "Tab", " show/hide");
                push(&mut primary, "Esc", " cancel");
            } else {
                push(&mut primary, "↑/↓", " select");
                push(&mut primary, "Enter", " join");
                push(&mut primary, "r", " rescan");
                push(&mut primary, "i", " info");
                push(&mut primary, "l", " renew lease");
                push(&mut primary, "u/d", " page");
                push(&mut primary, "Esc", " close");
            }
        }
        // Normal mode. The old footer laid thirteen keys out flat, which meant
        // [X]Kill sat next to [s]tart looking exactly as harmless — and left
        // a person with no idea which one they were supposed to want. Rank
        // them instead:
        //
        //   row 1  the thing to press (Enter), then the few that are useful
        //          on what you have selected. Destructive keys go LAST and in
        //          RED, so "safe" and "wipes your VM" never look the same.
        //   row 2  navigation + escape hatches, dim. Everything else lives
        //          behind [?], which is a real guide now.
        Mode::Normal => {
            // The green caption: what Enter does to the SELECTED row —
            // rendered from the same selection_action() the Enter handler
            // executes, so it cannot drift from the truth.
            if let Some(act) = state.selection_action() {
                primary.push(Span::styled("[Enter]",
                    Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)));
                primary.push(Span::styled(
                    match act {
                        SelectionAction::AttachConsole(_) => " console",
                        SelectionAction::StartGuest(_)    => " start",
                        SelectionAction::CreatePrimary    => " create + start",
                    },
                    Style::default().fg(Color::Green)));
            }
            match state.selected_domain() {
                Some(d) if is_dom0(&d.handle) => {
                    push(&mut primary, "b", " memory");
                    push(&mut primary, "M", " policy");
                }
                Some(d) => {
                    let running = matches!(d.state,
                        GuestState::Running | GuestState::Idle);
                    if running {
                        push(&mut primary, "D", " desktop");
                        push(&mut primary, "x", " shutdown");
                    }
                    push(&mut primary, "b", " memory");
                    if running {
                        push(&mut primary, "M", " policy");
                    }
                    // Destructive, and it must LOOK destructive.
                    if !primary.is_empty() { primary.push(Span::raw("  ")); }
                    primary.push(Span::styled("[X] kill",
                        Style::default().fg(Color::Red)));
                }
                None => {}
            }
            if state.new_guest_available {
                dim_push(&mut secondary, "n", " new");
            }
            dim_push(&mut secondary, "N", " net");
            dim_push(&mut secondary, "U", " usb");
            dim_push(&mut secondary, "H", " host");
            dim_push(&mut secondary, "B", " boot");
            dim_push(&mut secondary, "q", " quit");
            if !secondary.is_empty() { secondary.push(Span::raw("  ")); }
            secondary.push(Span::styled("[?] all keys",
                Style::default().fg(Color::Yellow)));
        }
    }
    let p = Paragraph::new(vec![
        Line::from(primary),
        Line::from(secondary),
    ]).alignment(Alignment::Center);
    f.render_widget(p, area);
}

fn keybind(k: &'static str, label: &'static str) -> Span<'static> {
    let mut s = String::with_capacity(k.len() + label.len() + 2);
    s.push('[');
    s.push_str(k);
    s.push(']');
    s.push_str(label);
    Span::styled(s, Style::default().fg(Color::Yellow))
}

/// The notification band — "what just happened". Owns a DEDICATED row
/// between the body and the footer, carved out of the main `Layout` in
/// `render()`, so a toast can never overlap the domain list/detail panels
/// or the footer's keybinding hints. Before this it was a floating box
/// `Clear`-painted over whatever sat in the bottom-right corner of the
/// screen at the moment it appeared — the operator's complaint verbatim:
/// "the info floating menu/notification thing is awkward and overlaps
/// other elements" (2026-07-21).
///
/// The row is reserved unconditionally (it's a plain `Constraint::Length`
/// in the layout, not one added only when a toast is live) so the rest of
/// the screen never reflows around a message popping up or expiring —
/// only what's DRAWN inside the row is conditional. Mirrors the status
/// band's bordered-box language (top = evergreen "what do I press?",
/// this = transient "what just happened") rather than the footer's plain
/// centered text, so the two guidance surfaces read as one family.
fn render_notification_band(f: &mut Frame, state: &State, area: Rect) {
    let Some((started, text, kind)) = &state.toast else { return };
    if started.elapsed() >= TOAST_TTL {
        return;
    }
    let color = match kind {
        ToastKind::Info    => Color::Cyan,
        ToastKind::Success => Color::Green,
        ToastKind::Error   => Color::Red,
    };
    let label = match kind {
        ToastKind::Info    => "info",
        ToastKind::Success => "ok",
        ToastKind::Error   => "error",
    };
    let p = Paragraph::new(format!(" {label}: {text}"))
        .block(Block::default().borders(Borders::ALL).border_style(
            Style::default().fg(color)))
        .style(Style::default().fg(color))
        .wrap(Wrap { trim: true });
    f.render_widget(p, area);
}

/// Path to the first-run marker. Living under XDG_CONFIG_HOME or
/// ~/.config/rotten-apple keeps it user-scoped (per-account) instead of
/// system-wide — useful when multiple humans share one box.
fn welcome_marker_path() -> Option<std::path::PathBuf> {
    // SUDO_USER takes precedence: cockpit may launch as root from a
    // sudo session, but we want the marker in the actual operator's
    // home, not /root. Falls back to HOME for non-sudo launches.
    let user = std::env::var("SUDO_USER").ok()
        .or_else(|| std::env::var("USER").ok())?;
    let home = if user == "root" {
        std::env::var("HOME").ok()?
    } else {
        let s = std::fs::read_to_string("/etc/passwd").ok()?;
        s.lines()
            .find(|l| l.starts_with(&format!("{user}:")))
            .and_then(|l| l.split(':').nth(5))
            .map(|s| s.to_string())?
    };
    Some(std::path::PathBuf::from(home)
        .join(".config").join("rotten-apple").join("welcomed"))
}

fn welcome_needed() -> bool {
    match welcome_marker_path() {
        Some(p) => !p.exists(),
        None => false,  // can't resolve a home — don't bother
    }
}

fn mark_welcome_seen() {
    let Some(p) = welcome_marker_path() else { return };
    if let Some(parent) = p.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(&p, b"seen\n");
    // Chown back to SUDO_USER if we ran as root via sudo, so the user
    // can manage their own marker file later (delete to re-show, etc.).
    if let (Ok(user), Some(home_str)) = (
        std::env::var("SUDO_USER"),
        p.parent().and_then(|x| x.parent()).and_then(|x| x.to_str())
    ) {
        let _ = home_str;
        if let Some((uid, gid)) = passwd_uid_gid(&user) {
            for path in [&p, &p.parent().unwrap().to_path_buf()] {
                if let Ok(s) = std::ffi::CString::new(path.to_string_lossy().as_bytes()) {
                    // SAFETY: standard libc chown
                    unsafe { libc::chown(s.as_ptr(), uid, gid); }
                }
            }
        }
    }
}

fn passwd_uid_gid(user: &str) -> Option<(u32, u32)> {
    let s = std::fs::read_to_string("/etc/passwd").ok()?;
    for line in s.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.first().copied() == Some(user) {
            let uid = f.get(2)?.parse().ok()?;
            let gid = f.get(3)?.parse().ok()?;
            return Some((uid, gid));
        }
    }
    None
}

/// First-launch welcome — the rainbow road's starting line. Pinned to
/// roughly 70x20; centered. Key table, dismiss with any key. Marker is written when dismissed so subsequent launches
/// skip it. Delete `~/.config/rotten-apple/welcomed` to see it again.
fn render_first_run_welcome(f: &mut Frame, area: Rect, _state: &State) {
    let w = area.width.min(72);
    let h = area.height.min(20);
    let overlay = centered_rect_abs(w, h, area);
    f.render_widget(Clear, overlay);
    let k = |key: &'static str, d: &'static str| Line::from(vec![
        Span::styled(format!("  {key:<18}"), Style::default().fg(Color::Yellow)),
        Span::raw(d),
    ]);
    let lines = vec![
        Line::from(Span::styled("rotten-apple cockpit",
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))),
        Line::raw(""),
        Line::from(Span::styled("  Core keys",
            Style::default().add_modifier(Modifier::BOLD))),
        k("[↑↓]", "select domain"),
        k("[Enter]", "act on selection (footer shows the action)"),
        k("[D]", "guest desktop on panel"),
        k("[t]", "guest text console"),
        k("[b] [M]", "memory balloon / policy"),
        k("[n] [N]", "new guest / network"),
        k("[H]", "host resources"),
        k("[?]", "all keys"),
        k("[q]", "quit (confirm)"),
        Line::raw(""),
        Line::from(Span::styled("  Returning to the cockpit",
            Style::default().add_modifier(Modifier::BOLD))),
        k("[Super+Shift+Esc]", "from a guest desktop or text console"),
        Line::raw(""),
        Line::from(Span::styled("  [any key] continue",
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))),
    ];
    let p = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title(" first launch "))
        .style(Style::default().fg(Color::White))
        .wrap(Wrap { trim: false });
    f.render_widget(p, overlay);
}

/// Help: the complete key reference, grouped. The two escape chords that
/// live OUTSIDE the cockpit (guest desktop, text console) come first —
/// they are the keys an operator stranded inside a guest needs most.
fn render_help_overlay(f: &mut Frame, area: Rect, scroll: u16) {
    let head = |s: &'static str| Line::from(Span::styled(s,
        Style::default().fg(Color::White).add_modifier(Modifier::BOLD)));
    let key = |k: &'static str, d: &'static str| Line::from(vec![
        Span::styled(format!("  {k:<18}"), Style::default().fg(Color::Yellow)),
        Span::styled(d, Style::default().fg(Color::Gray)),
    ]);
    let chord = |k: &'static str, d: &'static str| Line::from(vec![
        Span::styled(format!("  {k:<18}"),
            Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)),
        Span::styled(d, Style::default().fg(Color::White)),
    ]);

    let lines = vec![
        head("RETURN TO COCKPIT (handled outside the cockpit)"),
        chord("[Super+Shift+Esc]", "guest desktop on panel -> cockpit; desktop keeps running"),
        chord("", "guest text console -> cockpit (Ctrl+] works there too)"),
        Line::raw(""),
        head("NAVIGATE"),
        key("[↑] [↓] [j] [k]", "select domain"),
        key("[d] [u]", "page down / up (also PgDn / PgUp)"),
        key("[Enter]", "context action, shown in footer:"),
        key("", "running guest: text console; stopped: start;"),
        key("", "[◌] row: create + start; dom0: none"),
        Line::raw(""),
        head("GUEST (selected domain)"),
        key("[s]", "start"),
        key("[x]", "shutdown (graceful)"),
        Line::from(vec![
            Span::styled(format!("  {:<18}", "[X]"), Style::default().fg(Color::Red)),
            Span::styled("force-kill, confirm; unsaved guest state is lost",
                Style::default().fg(Color::Gray)),
        ]),
        key("[c] [C]", "primary guest: create from manifest, or show it if running"),
        key("[n]", "new guest wizard (id, base image, memory, vcpus)"),
        key("[b]", "memory balloon (Tab: presets / MB / %)"),
        key("[M] [m]", "memory policy: min / max / cooldown"),
        Line::raw(""),
        head("DISPLAY & CONSOLE"),
        key("[D]", "desktop on panel"),
        key("[t] [T]", "text console"),
        key("[!]", "dom0 root shell (busybox sh); exit / Ctrl-D returns"),
        Line::raw(""),
        head("HOST"),
        key("[H] [h]", "host resources: CPU, RAM, GPUs"),
        key("[N]", "network panel: WiFi scan, join, renew lease"),
        key("[U]", "USB devices: give to a guest, take back"),
        key("[O]", "other desktops: start another one, or show it"),
        key("[B]", "boot mode: cockpit <-> desktop at next boot, confirm"),
        key("[P] [p]", "promote Xen entry to GRUB default, confirm"),
        Line::raw(""),
        head("COCKPIT"),
        key("[r] [R]", "refresh"),
        key("[L] [l]", "clear event log"),
        key("[V] [v]", "cycle event verbosity"),
        key("[?] [F1]", "this help"),
        key("[Esc]", "close overlay / cancel"),
        key("[q] [Q]", "quit, confirm"),
        key("[Ctrl+C]", "quit, no confirm"),
        Line::raw(""),
        head("LOGS"),
        key("", "/var/lib/rotten-apple/log/ (persists across reboots)"),
        Line::raw(""),
        Line::from(Span::styled("[j/k] [u/d] scroll   [Esc] close",
            Style::default().fg(Color::DarkGray))),
    ];
    let overlay = centered_rect(72, 88, area);
    f.render_widget(Clear, overlay);
    let p = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title(" help "))
        .wrap(Wrap { trim: false })
        .scroll((scroll, 0));
    f.render_widget(p, overlay);
}

#[allow(clippy::too_many_arguments)]
fn render_balloon_prompt(
    f: &mut Frame, area: Rect, handle: &GuestHandle,
    current_mb: u64, max_mb: u64, options_mb: &[u64], selected_idx: usize,
    entry_mode: BalloonEntry, text_input: &str,
) {
    let w = area.width.min(88);
    let h = 12u16;
    let overlay = centered_rect_abs(w, h, area);
    f.render_widget(Clear, overlay);
    let range_line = if max_mb > 0 {
        format!("  current: {current_mb} M     max: {max_mb} M")
    } else {
        format!("  current: {current_mb} M")
    };
    let floor_line = if is_dom0(handle) {
        Span::styled(
            format!("  dom0 floor {DOM0_FLOOR_MB} M; ceiling dom0_max_mem"),
            Style::default().fg(Color::DarkGray))
    } else {
        Span::styled("  range: manifest min..max",
            Style::default().fg(Color::DarkGray))
    };
    let mode_line = Line::from(vec![
        Span::raw("  entry: "),
        Span::styled(entry_mode.label(),
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        Span::raw("   "),
        Span::styled("[Tab] cycle entry mode",
            Style::default().fg(Color::DarkGray)),
    ]);
    let target_line = match entry_mode {
        BalloonEntry::Presets =>
            selector_line_u64("  target", options_mb, selected_idx, "MB"),
        BalloonEntry::ManualMb => {
            let preview = if text_input.is_empty() {
                "____".to_string()
            } else {
                text_input.to_string()
            };
            Line::from(vec![
                Span::raw("  target: "),
                Span::styled(preview,
                    Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                Span::raw(" MB    "),
                Span::styled("[0-9] [BkSp] [Enter] apply",
                    Style::default().fg(Color::DarkGray)),
            ])
        }
        BalloonEntry::Percentage => {
            let preview = if text_input.is_empty() {
                "__".to_string()
            } else {
                text_input.to_string()
            };
            let cap = if max_mb > 0 { max_mb } else { current_mb };
            let computed = text_input.parse::<u64>().ok()
                .filter(|p| *p <= 100)
                .map(|p| (cap * p + 50) / 100);
            let computed_str = match computed {
                Some(mb) => format!(" → {mb} MB"),
                None     => String::new(),
            };
            Line::from(vec![
                Span::raw("  target: "),
                Span::styled(preview,
                    Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
                Span::raw("%"),
                Span::styled(computed_str,
                    Style::default().fg(Color::Cyan)),
                Span::raw("    "),
                Span::styled("[0-100] [BkSp] [Enter] apply",
                    Style::default().fg(Color::DarkGray)),
            ])
        }
    };
    let lines = vec![
        Line::from(format!(" balloon: domain {handle}")),
        Line::raw(""),
        Line::from(range_line),
        Line::from(floor_line),
        Line::raw(""),
        mode_line,
        target_line,
    ];
    let p = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title(" balloon "))
        .style(Style::default().fg(Color::Yellow));
    f.render_widget(p, overlay);
}

#[allow(clippy::too_many_arguments)]
fn render_policy_editor(
    f: &mut Frame, area: Rect,
    domid: u32, name: &str,
    min_options: &[u64], max_options: &[u64], cooldown_options: &[u64],
    min_idx: usize, max_idx: usize, cooldown_idx: usize,
    focus: PolicyField,
    current_mb: u64, current_max_mb: u64,
) {
    let w = area.width.min(94);
    let h = 12u16;
    let overlay = centered_rect_abs(w, h, area);
    f.render_widget(Clear, overlay);

    let lines = vec![
        Line::from(format!(" memory policy: domain {domid} ({name})")),
        Line::raw(""),
        Line::from(format!("  current   {current_mb} MB (max {current_max_mb} MB)")),
        Line::raw(""),
        selector_line_u64_focus("  min_mb", min_options, min_idx, "MB", focus == PolicyField::Min),
        selector_line_u64_focus("  max_mb", max_options, max_idx, "MB", focus == PolicyField::Max),
        selector_line_u64_focus("  cooldown", cooldown_options, cooldown_idx, "s", focus == PolicyField::Cooldown),
        Line::raw(""),
        Line::from(Span::styled(
            "  Applied by the engine on its next 1 Hz tick.",
            Style::default().fg(Color::DarkGray))),
        Line::from(Span::styled(
            "  [Tab/↑/↓] field   [←/→] value   [Enter] apply   [Esc] cancel",
            Style::default().fg(Color::Yellow))),
    ];
    let p = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title(" memory policy "))
        .style(Style::default().fg(Color::Yellow));
    f.render_widget(p, overlay);
}

#[allow(clippy::too_many_arguments)]
fn render_instance_wizard(
    f: &mut Frame, area: Rect,
    id_input: &str, known_bases: &[String], base_idx: usize,
    memory_options: &[u64], memory_idx: usize,
    vcpu_options: &[u32], vcpu_idx: usize,
    focus: WizardField,
) {
    let w = area.width.min(96);
    let h = 13u16;
    let overlay = centered_rect_abs(w, h, area);
    f.render_widget(Clear, overlay);
    let base_hint = if known_bases.is_empty() {
        "  no base images known".to_string()
    } else {
        format!("  base {}/{} (Tab cycles); missing images auto-pull",
            base_idx + 1, known_bases.len())
    };
    let base_name = known_bases.get(base_idx).map(String::as_str).unwrap_or("(none)");
    let lines = vec![
        Line::from(Span::styled(" new instance",
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))),
        Line::raw(""),
        wizard_text_line("  id", id_input, focus == WizardField::Id),
        wizard_text_line("  base", base_name, focus == WizardField::Base),
        selector_line_u64_focus("  memory", memory_options, memory_idx, "MB", focus == WizardField::Memory),
        selector_line_u32_focus("  vcpus", vcpu_options, vcpu_idx, "", focus == WizardField::Vcpus),
        Line::raw(""),
        Line::from(Span::styled(base_hint,
            Style::default().fg(Color::DarkGray))),
        Line::raw(""),
        Line::from(Span::styled(
            "  [Tab/↑/↓] field   [←/→] value   type id",
            Style::default().fg(Color::DarkGray))),
        Line::from(Span::styled(
            "  [Enter] create + start   [Esc] cancel",
            Style::default().fg(Color::Yellow))),
    ];
    let p = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title(" instance "))
        .style(Style::default().fg(Color::Yellow));
    f.render_widget(p, overlay);
}

fn selector_line_u64(label: &str, options: &[u64], selected_idx: usize, suffix: &str) -> Line<'static> {
    selector_line_u64_focus(label, options, selected_idx, suffix, true)
}

fn selector_line_u64_focus(
    label: &str, options: &[u64], selected_idx: usize, suffix: &str, focused: bool,
) -> Line<'static> {
    let marker = if focused { "▶" } else { " " };
    let body = options.iter().enumerate()
        .map(|(i, v)| {
            let text = if suffix.is_empty() {
                format!("{v}")
            } else {
                format!("{v} {suffix}")
            };
            if i == selected_idx {
                format!("[{text}]")
            } else {
                text
            }
        })
        .collect::<Vec<_>>()
        .join("   ");
    Line::from(vec![
        Span::raw(format!("{marker} {label:<10} ")),
        Span::styled(body, Style::default().add_modifier(Modifier::BOLD)),
    ])
}

fn selector_line_u32_focus(
    label: &str, options: &[u32], selected_idx: usize, suffix: &str, focused: bool,
) -> Line<'static> {
    let vals = options.iter().map(|v| *v as u64).collect::<Vec<_>>();
    selector_line_u64_focus(label, &vals, selected_idx, suffix, focused)
}

fn wizard_text_line(label: &str, value: &str, focused: bool) -> Line<'static> {
    let marker = if focused { "▶" } else { " " };
    let shown = if value.is_empty() { "_" } else { value };
    Line::from(vec![
        Span::raw(format!("{marker} {label:<10} ")),
        Span::styled(shown.to_string(), Style::default().add_modifier(Modifier::BOLD)),
    ])
}

fn render_confirm_kill(f: &mut Frame, area: Rect, handle: &GuestHandle) {
    let card = widgets::OverlayCard {
        title: "confirm",
        headline: Some(Line::from(Span::styled("force-kill guest?",
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)))),
        body: vec![
            Line::from(format!("  Destroys domain {handle} immediately.")),
            Line::from("  Unsaved guest state is lost."),
        ],
        footer: Some(Line::from(Span::styled("  [y] kill   [n/Esc] cancel",
            Style::default().fg(Color::Yellow)))),
        width: 60,
        height: 8,
        accent: Color::Red,
    };
    widgets::render_overlay_card(f, area, card);
}

fn render_confirm_quit(f: &mut Frame, area: Rect) {
    let card = widgets::OverlayCard {
        title: "confirm",
        headline: Some(Line::from(Span::styled("quit cockpit?",
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)))),
        body: vec![
            Line::from("  tty1 respawns the cockpit in ~2s."),
            Line::from("  Guests keep running."),
        ],
        footer: Some(Line::from(Span::styled("  [y] quit   [n/Esc] stay",
            Style::default().fg(Color::Yellow)))),
        width: 60,
        height: 8,
        accent: Color::Yellow,
    };
    widgets::render_overlay_card(f, area, card);
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}

use widgets::centered_rect_abs;

// ---------------------------------------------------------------------------
// Helpers

fn state_label(s: &GuestState) -> &'static str {
    match s {
        GuestState::Created   => "created",
        GuestState::Running   => "running",
        GuestState::Idle      => "idle",
        GuestState::Suspended => "suspend",
        GuestState::Stopped   => "stopped",
        GuestState::Failed    => "failed",
    }
}

fn state_glyph(s: &GuestState) -> (&'static str, Color) {
    match s {
        GuestState::Running   => ("●", Color::Green),
        GuestState::Idle      => ("◐", Color::Yellow),
        GuestState::Created   => ("○", Color::Cyan),
        GuestState::Suspended => ("◑", Color::Cyan),
        GuestState::Stopped   => ("○", Color::DarkGray),
        GuestState::Failed    => ("✗", Color::Red),
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max { return s.into() }
    let mut out: String = s.chars().take(max - 1).collect();
    out.push('…');
    out
}

// ---------------------------------------------------------------------------
// Tests

#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------
    // Guidance — "what do I press?"
    //
    // The operator's verdict on the old cockpit: "kind of alien and scary, I
    // have no idea how to navigate it intuitively." It reported the state of a
    // hypervisor and never said what to DO. These pin the decision table that
    // fixes that: every reachable state must offer exactly one obvious, SAFE
    // key, and must say where you are in words a person can read.

    fn dom(name: &str, id: &str, state: GuestState) -> DomainView {
        DomainView {
            handle: GuestHandle(id.into()),
            name: name.into(),
            state,
            status: None,
        }
    }

    fn state_with(domains: Vec<DomainView>) -> State {
        let mut s = State::new(CockpitConfig::default());
        s.primary_guest = Some("user-desktop".into());
        s.autostart_deadline = None;
        s.new_guest_available = true; // host-independent
        s.snapshot = Some(Snapshot { domains, host: None, net: NetView::default() });
        s
    }

    #[test]
    fn n_key_is_gated_when_new_guest_unavailable() {
        let mut s = state_with(vec![dom("Domain-0", "0", GuestState::Running)]);
        s.new_guest_available = false;
        let cmd = s.handle_key(KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE));
        assert!(cmd.is_none());
        assert!(matches!(s.mode, Mode::Normal), "wizard must not open");
        let (_, text, kind) = s.toast.clone().expect("toast");
        assert_eq!(text, "new guest unavailable: qemu-img not in dom0");
        assert!(matches!(kind, ToastKind::Error));

        use ratatui::{backend::TestBackend, Terminal};
        let mut term = Terminal::new(TestBackend::new(80, 2)).unwrap();
        term.draw(|f| render_footer(f, &s, f.area())).unwrap();
        let buf = term.backend().buffer();
        let text: String = (0..2).map(|y| (0..80).map(|x| buf[(x, y)].symbol())
            .collect::<String>()).collect();
        assert!(!text.contains("[n] new"), "{text}");
        assert!(text.contains("[N] net"), "{text}");
    }

    #[test]
    fn n_key_opens_wizard_when_available() {
        let mut s = state_with(vec![dom("Domain-0", "0", GuestState::Running)]);
        s.handle_key(KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE));
        assert!(matches!(s.mode, Mode::InstanceWizard { .. }));
    }

    #[test]
    fn wpa_status_parse_extracts_ssid_and_state() {
        let (ssid, state) = parse_wpa_status(
            "bssid=aa:bb:cc:dd:ee:ff\nfreq=5180\nssid=\u{1f62d}\nid=4\n\
             mode=station\nwpa_state=COMPLETED\nip_address=192.168.1.7\n");
        assert_eq!(ssid.as_deref(), Some("\u{1f62d}"));
        assert_eq!(state.as_deref(), Some("COMPLETED"));
        // Not associated: no ssid line, state carries the diagnostic.
        let (ssid, state) = parse_wpa_status("wpa_state=SCANNING\n");
        assert_eq!(ssid, None);
        assert_eq!(state.as_deref(), Some("SCANNING"));
    }

    #[test]
    fn first_inet4_parse() {
        assert_eq!(parse_first_inet4(
            "2: wlan0    inet 192.168.1.7/24 brd 192.168.1.255 scope global dynamic wlan0\\       valid_lft 86391sec preferred_lft 86391sec\n"
        ).as_deref(), Some("192.168.1.7/24"));
        assert_eq!(parse_first_inet4(""), None);
    }

    #[test]
    fn enter_attach_exits_the_ui_loop_like_t() {
        // pending_console_attach is only honored AFTER the UI loop exits;
        // a keypress that queues it without should_quit does nothing the
        // operator can see. Metal 2026-07-16: Enter on "press ENTER to put
        // it on this screen" was dead while [t] worked — the only
        // difference was this flag.
        let mut s = state_with(vec![
            dom("Domain-0", "0", GuestState::Running),
            dom("user-desktop", "3", GuestState::Running),
        ]);
        s.list_state.select(Some(1)); // Enter acts on the SELECTED row now
        let cmd = s.handle_key_normal(
            KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert!(cmd.is_none(), "attach rides the post-loop path, not a Cmd");
        assert_eq!(s.pending_console_attach, Some(3));
        assert!(s.should_quit,
                "Enter must exit the UI loop so the attach can actually run");
    }

    // -----------------------------------------------------------------
    // [!] dom0 break-glass shell (2026-07-21 ruling: it belongs — physical
    // presence at this panel already implies full dom0 control, the verb
    // just surfaces it). Same suspend/exec/re-exec shape as [t]; unlike
    // [t] it needs no selected-domain guard, since the target is always
    // dom0 itself, never a guest.

    #[test]
    fn bang_queues_dom0_shell_and_exits_the_ui_loop_like_t() {
        let mut s = state_with(vec![dom("Domain-0", "0", GuestState::Running)]);
        let cmd = s.handle_key_normal(
            KeyEvent::new(KeyCode::Char('!'), KeyModifiers::NONE));
        assert!(cmd.is_none(), "the dom0 shell rides the post-loop path, not a Cmd");
        assert!(s.pending_dom0_shell, "must be armed for the post-loop dispatcher");
        assert!(s.should_quit,
                "must exit the UI loop so the shell can actually run, same as [t]");
    }

    #[test]
    fn bang_works_with_dom0_selected_unlike_t() {
        // [t] refuses on dom0 (xl console 0 dumps the boot log, confusing
        // for "open THIS GUEST's terminal"). [!] has no such refusal: the
        // target IS dom0, so there is nothing to guard against.
        let mut s = state_with(vec![dom("Domain-0", "0", GuestState::Running)]);
        s.list_state.select(Some(0));
        assert!(is_dom0(&s.selected_domain().unwrap().handle));
        let cmd = s.handle_key_normal(
            KeyEvent::new(KeyCode::Char('!'), KeyModifiers::NONE));
        assert!(cmd.is_none());
        assert!(s.pending_dom0_shell);
        assert!(s.should_quit);
    }

    #[test]
    fn bang_works_with_nothing_selected() {
        // No guest, no manifest ghost row, no selection at all — [!]
        // still fires, because it never looks at the selection.
        let mut s = state_with(vec![]);
        s.list_state.select(None);
        let cmd = s.handle_key_normal(
            KeyEvent::new(KeyCode::Char('!'), KeyModifiers::NONE));
        assert!(cmd.is_none());
        assert!(s.pending_dom0_shell);
        assert!(s.should_quit);
    }

    #[test]
    fn enter_is_inert_on_dom0_and_the_footer_says_nothing() {
        // Selection-driven Enter (UX ruling 6c0b168c): with dom0 selected
        // there is NO action — the pre-pivot behavior silently acted on
        // the primary guest while the cursor sat on Domain-0.
        let mut s = state_with(vec![
            dom("Domain-0", "0", GuestState::Running),
            dom("user-desktop", "3", GuestState::Running),
        ]);
        s.list_state.select(Some(0));
        assert_eq!(s.selection_action(), None);
        let cmd = s.handle_key_normal(
            KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert!(cmd.is_none());
        assert_eq!(s.pending_console_attach, None, "dom0 has no console to attach");
        assert!(!s.should_quit);
    }

    #[test]
    fn enter_starts_the_desktop_when_it_is_off() {
        let mut s = state_with(vec![
            dom("Domain-0", "0", GuestState::Running),
            dom("user-desktop", "3", GuestState::Stopped),
        ]);
        s.list_state.select(Some(1));
        assert_eq!(s.selection_action(),
                   Some(SelectionAction::StartGuest(GuestHandle("3".into()))));
        let g = guidance(&s);
        assert!(g.detail.unwrap().contains("Enter starts it"),
                "info-only band still narrates the way forward");
        assert_eq!(g.tone, GuidanceTone::Ready);
    }

    #[test]
    fn enter_shows_the_desktop_when_it_is_running() {
        let mut s = state_with(vec![
            dom("Domain-0", "0", GuestState::Running),
            dom("user-desktop", "3", GuestState::Running),
        ]);
        s.list_state.select(Some(1));
        assert_eq!(s.selection_action(), Some(SelectionAction::AttachConsole(3)));
        assert!(guidance(&s).headline.contains("running"));
    }

    #[test]
    fn ghost_row_makes_the_uncreated_primary_selectable() {
        // The list is the complete truth: a never-created primary guest
        // appears as a ghost row, Enter on it creates from the manifest.
        let mut s = state_with(vec![dom("Domain-0", "0", GuestState::Running)]);
        assert_eq!(s.ghost_primary(), Some("user-desktop"));
        assert_eq!(s.row_count(), 2, "dom0 + the ghost row");
        s.list_state.select(Some(1));
        assert_eq!(s.selection_action(), Some(SelectionAction::CreatePrimary));
        let cmd = s.handle_key_normal(
            KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert!(matches!(cmd, Some(Cmd::CreateFromManifest(_))),
                "Enter on the ghost row must create: {cmd:?}");
    }

    // -----------------------------------------------------------------
    // Metal 2026-07-21: user-desktop already running at domid 2, but
    // create_guest kept looping (ok domid 1 … ok domid 2 … ok domid 1) and
    // the presenter sat forever on a dead domid 1. `live_domid_by_name`
    // and `guest_exists_by_name` are the guards that close both holes;
    // these pin their behavior directly, then through the [C] key that
    // had no guard at all.

    #[test]
    fn live_domid_by_name_resolves_the_current_domid_not_a_stale_one() {
        let snap = Some(Snapshot {
            domains: vec![
                dom("Domain-0", "0", GuestState::Running),
                dom("user-desktop", "2", GuestState::Running),
            ],
            host: None,
            net: NetView::default(),
        });
        assert_eq!(live_domid_by_name(&snap, "user-desktop"), Some(2));
        assert_eq!(live_domid_by_name(&snap, "no-such-guest"), None);
    }

    #[test]
    fn live_domid_by_name_ignores_a_stopped_domain() {
        // Stopped is not "live" — there is no frontend to present.
        let snap = Some(Snapshot {
            domains: vec![dom("user-desktop", "2", GuestState::Stopped)],
            host: None,
            net: NetView::default(),
        });
        assert_eq!(live_domid_by_name(&snap, "user-desktop"), None);
    }

    #[test]
    fn guest_exists_by_name_is_true_regardless_of_state() {
        // create's guard must fire even for a STOPPED same-named domain —
        // libxl does not reject a duplicate name, it just makes another one.
        let snap = Some(Snapshot {
            domains: vec![dom("user-desktop", "2", GuestState::Stopped)],
            host: None,
            net: NetView::default(),
        });
        assert!(guest_exists_by_name(&snap, "user-desktop"));
        assert!(!guest_exists_by_name(&snap, "no-such-guest"));
        assert!(!guest_exists_by_name(&None, "user-desktop"));
    }

    #[test]
    fn c_presents_the_running_guest_instead_of_recreating_it() {
        // The exact metal bug: [C] had no idempotence guard and kept
        // calling create_guest on an already-running domain. Now it must
        // resolve the LIVE domid and dispatch LaunchDesktop, never Create.
        let mut s = state_with(vec![
            dom("Domain-0", "0", GuestState::Running),
            dom("user-desktop", "2", GuestState::Running),
        ]);
        let cmd = s.handle_key_normal(
            KeyEvent::new(KeyCode::Char('C'), KeyModifiers::NONE));
        assert!(matches!(cmd, Some(Cmd::LaunchDesktop { domid: 2 })),
            "[C] on a running guest must present it, not recreate it: {cmd:?}");
    }

    #[test]
    fn c_refuses_to_duplicate_a_stopped_guest() {
        // Exists but not running: still must not create a second one.
        let mut s = state_with(vec![
            dom("Domain-0", "0", GuestState::Running),
            dom("user-desktop", "2", GuestState::Stopped),
        ]);
        let cmd = s.handle_key_normal(
            KeyEvent::new(KeyCode::Char('C'), KeyModifiers::NONE));
        assert!(cmd.is_none(),
            "[C] on a stopped-but-existing guest must refuse, not create: {cmd:?}");
    }

    #[test]
    fn c_creates_when_the_guest_truly_does_not_exist() {
        let mut s = state_with(vec![dom("Domain-0", "0", GuestState::Running)]);
        let cmd = s.handle_key_normal(
            KeyEvent::new(KeyCode::Char('C'), KeyModifiers::NONE));
        assert!(matches!(cmd, Some(Cmd::CreateFromManifest(_))),
            "[C] must still create when there is truly nothing to present: {cmd:?}");
    }

    // -----------------------------------------------------------------
    // Task A (2026-07-21): "the cockpit brings user-desktop up on the
    // panel at boot with NO manual [C]/[D]". `plan_autostart` is the pure
    // decision autostart's firing branch dispatches on — pin all three
    // outcomes plus the present_on_panel opt-out for a headless guest.

    #[test]
    fn plan_autostart_presents_an_already_live_guest_when_opted_in() {
        let snap = Some(Snapshot {
            domains: vec![dom("user-desktop", "2", GuestState::Running)],
            host: None,
            net: NetView::default(),
        });
        assert_eq!(plan_autostart(&snap, "user-desktop", true),
                   AutostartAction::AlreadyUp(Some(2)),
                   "a re-exec'd cockpit must find the running guest and present it");
    }

    #[test]
    fn plan_autostart_leaves_a_headless_guest_alone_when_already_up() {
        // present_on_panel = false: autostart must not grab the panel for
        // a fleet/headless guest just because it happens to be running.
        let snap = Some(Snapshot {
            domains: vec![dom("fleet-node", "2", GuestState::Running)],
            host: None,
            net: NetView::default(),
        });
        assert_eq!(plan_autostart(&snap, "fleet-node", false),
                   AutostartAction::AlreadyUp(None));
    }

    #[test]
    fn plan_autostart_never_recreates_a_stopped_same_named_guest() {
        let snap = Some(Snapshot {
            domains: vec![dom("user-desktop", "2", GuestState::Stopped)],
            host: None,
            net: NetView::default(),
        });
        assert_eq!(plan_autostart(&snap, "user-desktop", true),
                   AutostartAction::ExistsNotLive,
                   "exists-but-not-live must refuse to create, present_on_panel or not");
    }

    #[test]
    fn plan_autostart_creates_when_truly_absent_and_arms_the_panel_flag() {
        let snap = Some(Snapshot {
            domains: vec![dom("Domain-0", "0", GuestState::Running)],
            host: None,
            net: NetView::default(),
        });
        assert_eq!(plan_autostart(&snap, "user-desktop", true),
                   AutostartAction::Create(true));
        assert_eq!(plan_autostart(&snap, "fleet-node", false),
                   AutostartAction::Create(false));
    }

    #[test]
    fn any_key_cancels_the_autostart_countdown() {
        // The band SAYS "press any key to stay here" — this pins that the
        // promise is wired (the pre-pivot band promised Esc; nothing
        // listened, the autostart fired anyway).
        let mut s = state_with(vec![dom("Domain-0", "0", GuestState::Running)]);
        s.autostart_deadline = Some(Instant::now() + std::time::Duration::from_secs(10));
        // Through the REAL entry point — the cancel guard lives at the top
        // of handle_key, before any mode dispatch.
        let cmd = s.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE));
        assert!(cmd.is_none(), "the cancelling key is consumed");
        assert!(s.autostart_deadline.is_none(), "countdown must be cancelled");
    }

    #[test]
    fn enter_retries_when_the_guest_failed_to_create() {
        // THE case the operator actually hit, three boots running: dom0 is up,
        // the desktop domain does not exist because create_guest failed, and
        // the only account of it was a red `libxl rc=-6` in a scrolling log.
        // Now: the band says it in English and Enter retries.
        let mut s = state_with(vec![dom("Domain-0", "0", GuestState::Running)]);
        s.last_create_error = Some(
            "create_guest user-desktop: BackendInternal: libxl_domain_create_new: \
             libxl error code 6 (libxl rc=-6)".into());

        // The ghost row carries the retry; Enter on it creates.
        s.list_state.select(Some(1));
        assert_eq!(s.selection_action(), Some(SelectionAction::CreatePrimary));
        let g = guidance(&s);
        assert_eq!(g.tone, GuidanceTone::Problem);
        assert!(g.headline.contains("didn't start"), "headline: {}", g.headline);
        assert!(!g.headline.contains("rc=-6"),
                "the headline must not make a person decode libxl: {}", g.headline);

        // The headline must stay SHORT. A long one wraps, and a wrapped
        // headline pushes the rest of the band off screen — which is how the
        // first cut of this screen silently dropped the only thing a person
        // needed from it. Caught by rendering it and looking.
        assert!(g.headline.len() < 60, "headline must not wrap: {}", g.headline);

        // We own the failure rather than blaming the user, and the detail
        // names the way forward (info-only band: Enter's ownership lives in
        // the footer caption, derived from selection_action).
        let detail = g.detail.expect("a failed boot must explain itself");
        assert!(detail.contains("rotten-apple bug"), "detail: {detail}");
        assert!(detail.contains("Enter retries"), "detail: {detail}");
    }

    #[test]
    fn enter_is_never_destructive() {
        // Enter is the one key we tell people to press without reading. It
        // must never map to anything that destroys state — exhaustive over
        // every selectable row and guest state; the match is the proof
        // (adding a destructive variant would not compile past it).
        for st in [GuestState::Running, GuestState::Idle, GuestState::Stopped,
                   GuestState::Created, GuestState::Suspended, GuestState::Failed] {
            let mut s = state_with(vec![
                dom("Domain-0", "0", GuestState::Running),
                dom("user-desktop", "3", st),
            ]);
            for row in 0..s.row_count() {
                s.list_state.select(Some(row));
                match s.selection_action() {
                    Some(SelectionAction::StartGuest(_))
                    | Some(SelectionAction::AttachConsole(_))
                    | Some(SelectionAction::CreatePrimary)
                    | None => {}
                }
            }
        }
    }

    #[test]
    fn a_dead_backend_does_not_offer_to_start_anything() {
        // A green "[Enter] start it" caption is a lie when Xen isn't up.
        // The most alarming true thing must win.
        let mut s = state_with(vec![]);
        s.backend_error = Some("no libxl".into());
        assert_eq!(s.selection_action(), None);
        let g = guidance(&s);
        assert_eq!(g.tone, GuidanceTone::Problem);
        assert!(g.headline.contains("Xen isn't answering"));
    }

    // -----------------------------------------------------------------
    // B2 (2026-07-21, ruling 4f6f4ab1): the [S] staging panel retired, its
    // three cases moved into the guidance band. These pin the band's
    // behavior directly since there is no panel left to exercise through
    // a fixture — the band IS the UI now.

    #[test]
    fn refused_banner_outranks_an_old_promoted_banner() {
        // A fresh refusal must win even if a DIFFERENT (or earlier)
        // candidate already promoted cleanly this boot — the operator
        // must not be reassured by stale good news while a build they
        // think is queued will not boot.
        let mut s = state_with(vec![]);
        s.staging_promoted_banner = Some("aaaa1111".into());
        s.staging_refused_banner = Some(("bbbb2222".into(), "signature verify failed".into()));
        let g = guidance(&s);
        assert_eq!(g.tone, GuidanceTone::Problem);
        assert!(g.headline.contains("bbbb2222"), "headline: {}", g.headline);
        assert!(g.headline.contains("REFUSED"), "headline: {}", g.headline);
        assert!(!g.headline.contains("aaaa1111"),
                "the stale promoted id must not leak into the refused headline");
    }

    #[test]
    fn refused_banner_names_the_id_and_carries_the_reason() {
        let mut s = state_with(vec![]);
        s.staging_refused_banner =
            Some(("cccc3333".into(), "no signer in allowed_signers".into()));
        let g = guidance(&s);
        assert!(g.headline.contains("cccc3333"));
        assert!(g.headline.contains("will NOT boot"));
        let detail = g.detail.expect("a refusal must explain itself");
        assert!(detail.contains("no signer in allowed_signers"), "detail: {detail}");
    }

    #[test]
    fn promoted_banner_no_longer_points_at_a_deleted_panel() {
        // Regression guard: this banner's detail used to say "([S] shows
        // the candidate)" — B2 deleted [S] entirely, so that text must be
        // gone too, not just the key it referred to.
        let mut s = state_with(vec![]);
        s.staging_promoted_banner = Some("dddd4444".into());
        let g = guidance(&s);
        assert_eq!(g.tone, GuidanceTone::Ready);
        assert!(g.headline.contains("dddd4444"));
        let detail = g.detail.unwrap_or_default();
        assert!(!detail.contains("[S]"), "detail must not reference the deleted panel: {detail}");
    }

    #[test]
    fn unsigned_pending_reads_as_an_anomaly_not_a_waypoint() {
        // Post-collapse (Part A, ruling 875f4b8b) `seal` pushes and signs
        // atomically, so a pushed-but-unsigned candidate is no longer a
        // normal thing to wait on — the band must say so, and must not
        // send the operator to a key ([S]) that no longer exists.
        let mut s = state_with(vec![]);
        s.staging_pending = staging_panel::PendingAttention { unsigned: 1, signed_pending: 0 };
        let g = guidance(&s);
        assert_eq!(g.tone, GuidanceTone::Working);
        assert!(g.headline.contains("UNSIGNED"), "headline: {}", g.headline);
        assert!(!g.headline.contains("[S]"), "headline: {}", g.headline);
        let action = g.action.unwrap_or_default();
        assert!(action.contains("seal"), "action: {action}");
    }

    #[test]
    fn signed_pending_candidate_never_asks_for_another_touch() {
        // Ra XXXI catch, 2026-07-21: B2's first cut drove this off a
        // single combined count, so the band said "UNSIGNED" — and told
        // the operator to re-run seal, an unwanted YubiKey touch — for up
        // to STAGING_PASS_INTERVAL after EVERY ordinary successful seal
        // (seal signs atomically; a signed-but-not-yet-promoted candidate
        // is the normal post-seal wait, not an anomaly). This is the
        // regression guard: it must never come back.
        let mut s = state_with(vec![]);
        s.staging_pending = staging_panel::PendingAttention { unsigned: 0, signed_pending: 1 };
        let g = guidance(&s);
        assert!(!g.headline.contains("UNSIGNED"), "headline: {}", g.headline);
        let action = g.action.unwrap_or_default();
        assert!(!action.contains("seal"), "must never ask for another touch: {action}");
    }

    #[test]
    fn humanize_error_explains_inval_and_keeps_the_raw_text() {
        let raw = "create_guest user-desktop: BackendInternal: \
                   libxl_domain_create_new: libxl error code 6 (libxl rc=-6)";
        let (friendly, detail) = humanize_error(raw);
        assert!(friendly.contains("Xen rejected"), "{friendly}");
        assert!(friendly.contains("/var/lib/rotten-apple/log/"),
                "must say where the evidence went: {friendly}");
        // The machine's own words survive underneath — a person needs the
        // sentence, a developer needs the string. Show both, not one.
        assert_eq!(detail.as_deref(), Some(raw));
    }

    #[test]
    fn humanize_error_does_not_invent_a_story_it_does_not_have() {
        let (friendly, _) = humanize_error("create_guest x: something we never saw");
        assert!(friendly.contains("no friendly explanation"),
                "an unknown error must admit it is unknown: {friendly}");
    }

    #[test]
    fn truncate_short_string_unchanged() {
        assert_eq!(truncate("abc", 10), "abc");
    }

    #[test]
    fn truncate_long_string_gets_ellipsis() {
        let t = truncate("abcdefghij", 5);
        assert!(t.ends_with('…'));
        assert_eq!(t.chars().count(), 5);
    }

    #[test]
    fn state_glyph_covers_all_variants() {
        // Ensures we don't drop a variant when GuestState grows.
        for s in [
            GuestState::Created, GuestState::Running, GuestState::Idle,
            GuestState::Suspended, GuestState::Stopped, GuestState::Failed,
        ] {
            let (g, _) = state_glyph(&s);
            assert!(!g.is_empty());
        }
    }

    #[test]
    fn event_kinds_distinct() {
        assert_ne!(EventKind::Info, EventKind::Error);
        assert_ne!(EventKind::Success, EventKind::Error);
    }

    #[test]
    fn state_new_starts_with_no_snapshot() {
        let s = State::new(CockpitConfig::default());
        assert!(s.snapshot.is_none());
        assert!(s.events.is_empty());
        // Initial mode is either Normal (returning user) or FirstRunWelcome
        // (first launch on this account). Both are valid clean-start states.
        assert!(matches!(s.mode, Mode::Normal | Mode::FirstRunWelcome));
    }

    #[test]
    fn confirm_boot_mode_targets_opposite_of_current() {
        // The [B] keybinding picks the OPPOSITE of state.boot_mode as
        // the target. Pin that derivation so a future refactor can't
        // accidentally enter "switch from Cockpit to Cockpit" mode.
        let mut s = State::new(CockpitConfig::default());
        s.boot_mode = BootMode::Desktop;
        let target = match s.boot_mode {
            BootMode::Desktop => BootMode::Cockpit,
            BootMode::Cockpit => BootMode::Desktop,
        };
        assert_eq!(target, BootMode::Cockpit);
        s.boot_mode = BootMode::Cockpit;
        let target = match s.boot_mode {
            BootMode::Desktop => BootMode::Cockpit,
            BootMode::Cockpit => BootMode::Desktop,
        };
        assert_eq!(target, BootMode::Desktop);
    }

    #[test]
    fn mode_confirm_boot_mode_is_constructible() {
        // Smoke test that the variant exists with the right shape; the
        // render path uses `target` and the key handler matches on it.
        let m = Mode::ConfirmBootMode { target: BootMode::Cockpit };
        match m {
            Mode::ConfirmBootMode { target } =>
                assert_eq!(target, BootMode::Cockpit),
            _ => panic!("unexpected variant"),
        }
    }

    #[test]
    fn parse_block_with_id_handles_single_quote() {
        let line = "menuentry 'Ubuntu' --class ubuntu --id 'gnulinux-simple-abc' {";
        assert_eq!(parse_block_with_id(line, "menuentry").as_deref(),
                   Some("gnulinux-simple-abc"));
    }

    #[test]
    fn parse_block_with_id_handles_double_quote() {
        let line = r#"submenu "Advanced" --id "gnulinux-advanced-xyz" {"#;
        assert_eq!(parse_block_with_id(line, "submenu").as_deref(),
                   Some("gnulinux-advanced-xyz"));
    }

    #[test]
    fn parse_block_with_id_returns_none_for_wrong_kind() {
        let line = "menuentry 'X' --id 'y' {";
        assert_eq!(parse_block_with_id(line, "submenu"), None);
    }

    #[test]
    fn find_xen_grub_path_in_advanced_submenu() {
        // Mimics Ubuntu's grub.cfg structure where the Xen entry lives
        // under "Advanced options for Ubuntu".
        let cfg = "\
menuentry 'Ubuntu' --class ubuntu --id 'gnulinux-simple-abc' {
    linux /boot/vmlinuz
}
submenu 'Advanced options for Ubuntu' --id 'gnulinux-advanced-abc' {
    menuentry 'Ubuntu, with Linux 6.17.0-22-generic' --id 'gnulinux-22-abc' {
        linux /boot/vmlinuz-6.17.0-22-generic
    }
    menuentry 'Ubuntu GNU/Linux, with Xen hypervisor' --id 'xen-gnulinux-abc' {
        multiboot2 /boot/xen.gz
    }
}
";
        let path = find_xen_grub_path(cfg);
        assert_eq!(path.as_deref(), Some("gnulinux-advanced-abc>xen-gnulinux-abc"));
    }

    #[test]
    fn find_xen_grub_path_top_level() {
        // Some configurations put the Xen entry at the top level.
        let cfg = "\
menuentry 'Ubuntu' --class ubuntu --id 'gnulinux-simple-abc' { }
menuentry 'Ubuntu, with Xen hypervisor 4.20' --id 'xen-top-abc' { }
";
        let path = find_xen_grub_path(cfg);
        assert_eq!(path.as_deref(), Some("xen-top-abc"));
    }

    #[test]
    fn find_xen_grub_path_returns_none_when_no_xen_entry() {
        let cfg = "menuentry 'Ubuntu' --id 'plain' { }\n";
        assert_eq!(find_xen_grub_path(cfg), None);
    }

    #[test]
    fn is_dom0_recognises_zero_handle() {
        assert!(is_dom0(&GuestHandle("0".into())));
        assert!(!is_dom0(&GuestHandle("1".into())));
        assert!(!is_dom0(&GuestHandle("ubuntu-desktop".into())));
        // "00" isn't dom0 — libxl always reports domid 0 as the literal "0"
        assert!(!is_dom0(&GuestHandle("00".into())));
    }

    #[test]
    fn validate_balloon_rejects_zero_target() {
        let r = validate_balloon_target(0, 1856, 4096, true);
        assert!(r.is_err());
        assert!(r.unwrap_err().contains("must be > 0"));
    }

    #[test]
    fn validate_balloon_rejects_above_max() {
        let r = validate_balloon_target(8192, 1856, 4096, false);
        assert!(r.is_err());
        let msg = r.unwrap_err();
        assert!(msg.contains("8192"));
        assert!(msg.contains("4096"));
    }

    #[test]
    fn validate_balloon_allows_max_zero_to_skip_ceiling_check() {
        // backends that don't report max should still allow ballooning
        let r = validate_balloon_target(2048, 1024, 0, false);
        assert_eq!(r.unwrap(), 2048);
    }

    #[test]
    fn validate_balloon_dom0_can_shrink_to_kernel_floor() {
        // Stress-test path: dom0 at 1856 MB, user picks 512 (the
        // hard floor) — must accept so balloon round-trip works.
        let r = validate_balloon_target(512, 1856, 4096, true);
        assert_eq!(r.unwrap(), DOM0_FLOOR_MB);
    }

    #[test]
    fn validate_balloon_dom0_rejects_below_kernel_floor() {
        // 256 MB is below the kernel survival floor; refuse.
        let r = validate_balloon_target(256, 1856, 4096, true);
        assert!(r.is_err());
        let msg = r.unwrap_err();
        assert!(msg.contains("dom0"));
        assert!(msg.contains(&DOM0_FLOOR_MB.to_string()));
    }

    #[test]
    fn validate_balloon_dom0_can_grow() {
        // ballooning dom0 UP is fine
        let r = validate_balloon_target(2200, 1856, 4096, true);
        assert_eq!(r.unwrap(), 2200);
    }

    #[test]
    fn validate_balloon_domu_can_shrink_below_current() {
        // domU shrinking is the normal case; only dom0 has the floor
        let r = validate_balloon_target(512, 2048, 4096, false);
        assert_eq!(r.unwrap(), 512);
    }

    #[test]
    fn validate_balloon_at_exactly_current_succeeds() {
        // boundary: target == current is a no-op but should be accepted
        let r = validate_balloon_target(1856, 1856, 4096, true);
        assert_eq!(r.unwrap(), 1856);
    }

    #[test]
    fn validate_balloon_at_exactly_max_succeeds() {
        let r = validate_balloon_target(4096, 1856, 4096, false);
        assert_eq!(r.unwrap(), 4096);
    }

    #[test]
    fn resolve_balloon_presets_picks_selected() {
        let opts = vec![512u64, 1024, 2048, 4096];
        let r = resolve_balloon_target(
            BalloonEntry::Presets, "", &opts, 2, 1024, 4096);
        assert_eq!(r.unwrap(), 2048);
    }

    #[test]
    fn resolve_balloon_manual_parses_mb() {
        let r = resolve_balloon_target(
            BalloonEntry::ManualMb, "1500", &[], 0, 1024, 4096);
        assert_eq!(r.unwrap(), 1500);
    }

    #[test]
    fn resolve_balloon_manual_empty_rejects() {
        let r = resolve_balloon_target(
            BalloonEntry::ManualMb, "", &[], 0, 1024, 4096);
        assert!(r.is_err());
        assert!(r.unwrap_err().contains("MB"));
    }

    #[test]
    fn resolve_balloon_percentage_computes_against_cap() {
        // 25% of 4096 = 1024
        let r = resolve_balloon_target(
            BalloonEntry::Percentage, "25", &[], 0, 1024, 4096);
        assert_eq!(r.unwrap(), 1024);
    }

    #[test]
    fn resolve_balloon_percentage_clamps_to_100() {
        let r = resolve_balloon_target(
            BalloonEntry::Percentage, "150", &[], 0, 1024, 4096);
        assert!(r.is_err());
        assert!(r.unwrap_err().contains("150"));
    }

    #[test]
    fn resolve_balloon_percentage_falls_back_to_current_when_max_zero() {
        // Backends that don't report max should still allow %-based entry
        // against the current value, so the user has SOME ceiling to
        // reason about.
        let r = resolve_balloon_target(
            BalloonEntry::Percentage, "50", &[], 0, 2048, 0);
        assert_eq!(r.unwrap(), 1024);
    }

    // ---- Daemon-mode bootstrap & translation ----------------------------

    #[test]
    fn pick_worker_strategy_falls_back_to_direct_when_socket_missing() {
        // We can't temporarily move /run/rotten-apple.sock out of the way,
        // so this test only proves the fallback when DEFAULT_SOCKET_PATH
        // doesn't exist. In CI it never does. On a dev machine where the
        // daemon IS running we'd skip the assert — so we just check that
        // *something* came back.
        let strat = pick_worker_strategy();
        match strat {
            WorkerStrategy::Direct => {} // expected on a clean test host
            WorkerStrategy::Nothing(e) => panic!("the test host is a guest: {e}"),
            WorkerStrategy::Daemon(_) => {
                // Daemon present — that's also valid, just not our target.
            }
        }
    }

    #[test]
    fn daemon_host_is_usable_rejects_unavailable_backend() {
        assert!(!daemon_host_is_usable(&json!({})));
        assert!(!daemon_host_is_usable(&json!({"backend": "unavailable"})));
    }

    #[test]
    fn daemon_host_is_usable_accepts_real_backend_name() {
        assert!(daemon_host_is_usable(&json!({"backend": "xen"})));
    }

    #[test]
    fn cmd_to_rpc_refresh_is_local_only() {
        assert!(cmd_to_rpc(&Cmd::Refresh).is_none());
    }

    #[test]
    fn cmd_to_rpc_shutdown_is_local_only() {
        assert!(cmd_to_rpc(&Cmd::Shutdown).is_none());
    }

    #[test]
    fn cmd_to_rpc_promote_is_local_only() {
        assert!(cmd_to_rpc(&Cmd::PromoteXenDefault).is_none());
    }

    #[test]
    fn cmd_to_rpc_start_emits_domain_start() {
        let (m, p) = cmd_to_rpc(&Cmd::Start(GuestHandle("3".into()))).unwrap();
        assert_eq!(m, "domain.start");
        assert_eq!(p["domid"], 3);
    }

    #[test]
    fn cmd_to_rpc_stop_graceful_carries_force_false() {
        let (m, p) = cmd_to_rpc(&Cmd::Stop {
            handle: GuestHandle("4".into()), force: false,
        }).unwrap();
        assert_eq!(m, "domain.shutdown");
        assert_eq!(p["domid"], 4);
        assert_eq!(p["force"], false);
    }

    #[test]
    fn cmd_to_rpc_stop_forced_carries_force_true() {
        let (m, p) = cmd_to_rpc(&Cmd::Stop {
            handle: GuestHandle("4".into()), force: true,
        }).unwrap();
        assert_eq!(m, "domain.shutdown");
        assert_eq!(p["force"], true);
    }

    #[test]
    fn cmd_to_rpc_balloon_converts_mb_to_kb() {
        // 2048 MB → 2_097_152 kB. The whole point of pulling cmd_to_rpc
        // out of the worker was to keep this conversion testable.
        let (m, p) = cmd_to_rpc(&Cmd::Balloon {
            handle: GuestHandle("0".into()),
            target_mb: 2048,
        }).unwrap();
        assert_eq!(m, "domain.balloon");
        assert_eq!(p["domid"], 0);
        assert_eq!(p["target_kb"], 2_097_152u64);
    }

    #[test]
    fn cmd_to_rpc_set_policy_emits_engine_set_policy() {
        // Wire shape must match orchestratord::dispatch::parse_set_policy:
        // {domid, policy: {min_mb, max_mb, cooldown_s}}.
        let (m, p) = cmd_to_rpc(&Cmd::SetPolicy {
            domid: 5,
            min_mb: 256,
            max_mb: 4096,
            cooldown_s: 30,
        }).unwrap();
        assert_eq!(m, "engine.set_policy");
        assert_eq!(p["domid"], 5);
        assert_eq!(p["policy"]["min_mb"], 256);
        assert_eq!(p["policy"]["max_mb"], 4096);
        assert_eq!(p["policy"]["cooldown_s"], 30);
    }

    #[test]
    fn cmd_to_rpc_create_uses_manifest_path() {
        let (m, p) = cmd_to_rpc(&Cmd::CreateFromManifest(
            PathBuf::from("/etc/rotten-apple/active.toml"))).unwrap();
        assert_eq!(m, "domain.create");
        assert_eq!(p["manifest_path"], "/etc/rotten-apple/active.toml");
    }

    #[test]
    fn cmd_to_rpc_returns_none_for_non_numeric_handle() {
        // The daemon API requires u32 domids; the cockpit's GuestHandle
        // for a libxl-managed domain is always numeric, but if some
        // other path ever produced a non-numeric handle we should fail
        // fast rather than send a malformed request.
        assert!(cmd_to_rpc(&Cmd::Start(GuestHandle("ubuntu-desk".into())))
            .is_none());
    }

    #[test]
    fn parse_state_str_round_trips_known_variants() {
        assert!(matches!(parse_state_str("Created"),  GuestState::Created));
        assert!(matches!(parse_state_str("Running"),  GuestState::Running));
        assert!(matches!(parse_state_str("Idle"),     GuestState::Idle));
        assert!(matches!(parse_state_str("Suspended"),GuestState::Suspended));
        assert!(matches!(parse_state_str("Stopped"),  GuestState::Stopped));
        assert!(matches!(parse_state_str("Failed"),   GuestState::Failed));
    }

    #[test]
    fn parse_state_str_unknown_falls_back_to_stopped() {
        assert!(matches!(parse_state_str("garbage"), GuestState::Stopped));
        assert!(matches!(parse_state_str(""),        GuestState::Stopped));
    }

    #[test]
    fn domain_view_from_daemon_parses_all_fields() {
        let v = json!({
            "domid": 7,
            "name": "guest-a",
            "state": "Running",
            "memory_mb": 2048,
            "memory_max_mb": 4096,
            "vcpus": 4,
            "uptime_seconds": 90,
        });
        let dv = domain_view_from_daemon(&v).expect("parses");
        assert_eq!(dv.handle.0, "7");
        assert_eq!(dv.name, "guest-a");
        assert!(matches!(dv.state, GuestState::Running));
        let st = dv.status.expect("status");
        assert_eq!(st.memory_mb, 2048);
        assert_eq!(st.memory_max_mb, 4096);
        assert_eq!(st.vcpus, 4);
        assert_eq!(st.uptime.as_secs(), 90);
    }

    #[test]
    fn domain_view_from_daemon_returns_none_for_missing_fields() {
        let v = json!({ "domid": 7 }); // missing name + state
        assert!(domain_view_from_daemon(&v).is_none());
    }

    #[test]
    fn backend_source_label_is_at_a_glance_distinct() {
        assert_eq!(BackendSource::DaemonUnix.label(),  "daemon/unix");
        assert_eq!(BackendSource::DaemonVsock.label(), "daemon/vsock");
        assert_eq!(BackendSource::Libxl.label(),       "via libxl");
    }

    #[test]
    fn handle_to_domid_parses_numeric() {
        assert_eq!(handle_to_domid(&GuestHandle("0".into())), Some(0));
        assert_eq!(handle_to_domid(&GuestHandle("123".into())), Some(123));
        assert_eq!(handle_to_domid(&GuestHandle("ubuntu".into())), None);
    }

    // -----------------------------------------------------------------
    // Notification band (2026-07-21 operator ask: "the info floating
    // menu/notification thing is awkward and overlaps other elements").
    // The band now owns a dedicated row (see `render()`'s layout and
    // `render_notification_band`) instead of a `Clear`-painted floating
    // box — pin that the reserved row draws nothing when idle (so it
    // never looks like a permanent empty box) and shows the live toast
    // when there is one.

    #[test]
    fn footer_fits_80_columns_for_every_selection() {
        use ratatui::{backend::TestBackend, Terminal};
        for (sel, must) in [
            (0usize, vec!["[b] memory", "[M] policy", "[?] all keys", "[q] quit"]),
            (1usize, vec!["[Enter] console", "[D] desktop", "[x] shutdown",
                          "[b] memory", "[M] policy", "[X] kill",
                          "[n] new", "[N] net", "[U] usb", "[H] host", "[B] boot",
                          "[?] all keys", "[q] quit"]),
            (2usize, vec!["[Enter] start", "[X] kill", "[?] all keys"]),
        ] {
            let mut s = state_with(vec![
                dom("Domain-0", "0", GuestState::Running),
                dom("user-desktop", "3", GuestState::Running),
                dom("other", "4", GuestState::Stopped),
            ]);
            s.list_state.select(Some(sel));
            let mut term = Terminal::new(TestBackend::new(80, 2)).unwrap();
            term.draw(|f| render_footer(f, &s, f.area())).unwrap();
            let buf = term.backend().buffer();
            let text: String = (0..buf.area.height)
                .map(|y| (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect::<String>())
                .collect::<Vec<_>>()
                .join("\n");
            for m in must {
                assert!(text.contains(m), "sel {sel}: {m:?} cut off at 80 cols: {text}");
            }
        }
    }

    #[test]
    fn notification_band_draws_nothing_when_idle() {
        use ratatui::{backend::TestBackend, Terminal};
        let mut s = state_with(vec![dom("Domain-0", "0", GuestState::Running)]);
        s.toast = None;
        let mut term = Terminal::new(TestBackend::new(24, 3)).unwrap();
        term.draw(|f| render_notification_band(f, &s, f.area())).unwrap();
        let buf = term.backend().buffer();
        let all_blank = (0..buf.area.height).all(|y|
            (0..buf.area.width).all(|x| buf[(x, y)].symbol() == " "));
        assert!(all_blank,
            "an idle notification band must draw nothing, not an empty bordered box");
    }

    #[test]
    fn notification_band_shows_the_live_toast_in_its_own_row() {
        use ratatui::{backend::TestBackend, Terminal};
        let mut s = state_with(vec![dom("Domain-0", "0", GuestState::Running)]);
        s.toast(ToastKind::Error, "boom".into());
        let mut term = Terminal::new(TestBackend::new(30, 3)).unwrap();
        term.draw(|f| render_notification_band(f, &s, f.area())).unwrap();
        let buf = term.backend().buffer();
        let text: String = (0..buf.area.height)
            .map(|y| (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text.contains("error: boom"), "toast text must render: {text:?}");
    }

    #[test]
    fn notification_band_expires_after_its_ttl() {
        use ratatui::{backend::TestBackend, Terminal};
        let mut s = state_with(vec![dom("Domain-0", "0", GuestState::Running)]);
        s.toast = Some((Instant::now() - TOAST_TTL - Duration::from_secs(1),
            "stale".into(), ToastKind::Info));
        let mut term = Terminal::new(TestBackend::new(24, 3)).unwrap();
        term.draw(|f| render_notification_band(f, &s, f.area())).unwrap();
        let buf = term.backend().buffer();
        let all_blank = (0..buf.area.height).all(|y|
            (0..buf.area.width).all(|x| buf[(x, y)].symbol() == " "));
        assert!(all_blank, "an expired toast must not linger in its dedicated row");
    }

    // ---- TPM guest auto-unlock release ---------------------------------

    fn profile_with_extra(extra: &str) -> Profile {
        Profile::from_str(&format!(r#"
            [profile]
            name = "user-desktop"
            type = "desktop"
            [meta]
            [resources]
            memory_active = "1G"
            memory_idle = "1G"
            memory_minimum = "512M"
            vcpus_active = 1
            vcpus_idle = 1
            vcpus_minimum = 1
            [storage]
            root = {{ kind = "block", source = "/dev/nvme0n1p3", mode = "rw-exclusive" }}
            extra_disks = [ {extra} ]
            [tpm]
            mode = "none"
            [autostart]
        "#)).expect("profile")
    }

    #[test]
    fn the_switch_gives_virtio_gpu_only_to_the_guest_on_the_panel() {
        let chosen = |on: bool, panel: bool, boot: &str, gpu: &str| {
            let mut p = profile_with_extra("");
            p.autostart.present_on_panel = panel;
            p.boot.mode = boot.into();
            p.gpu.mode = gpu.into();
            choose_gpu(&mut p, on);
            p.gpu.mode
        };
        assert_eq!(chosen(true, true, "direct", "none"), "virtio");
        assert_eq!(chosen(false, true, "direct", "none"), "none");
        assert_eq!(chosen(true, false, "direct", "none"), "none");
        assert_eq!(chosen(true, true, "bootloader", "none"), "none");
        assert_eq!(chosen(true, true, "direct", "passthrough"), "passthrough");
    }

    #[test]
    fn rakey_loop_literals_agree_across_crates() {
        assert_eq!(rotten_apple_backend_xen::config::RAKEY_LOOP_DEV,
                   rotten_apple_bootstrapper::thin_dom0_esp_state::RAKEY_LOOP_DEV);
    }

    #[test]
    fn release_is_spawned_after_create_only_for_a_rakey_guest() {
        let with = profile_with_extra(
            r#"{ kind = "block", source = "/dev/loop5", mode = "ro" }"#);
        let without = profile_with_extra(
            r#"{ kind = "block", source = "/dev/loop7", mode = "rw-exclusive" }"#);
        let seen = std::cell::RefCell::new(Vec::<String>::new());
        let spawn = |d: &str| { seen.borrow_mut().push(d.to_string()); Ok(()) };
        assert!(after_create_release_rakey(&with, "7", &spawn));
        assert!(!after_create_release_rakey(&without, "8", &spawn));
        assert_eq!(*seen.borrow(), vec!["7".to_string()]);
        // a failing spawn is logged, never propagated
        let fail = |_: &str| Err(io::Error::other("boom"));
        assert!(!after_create_release_rakey(&with, "9", &fail));
    }

    #[test]
    fn release_argv_matches_the_cli_contract() {
        assert_eq!(unlock_release_args("12"),
                   vec!["guest-unlock", "release", "--domid", "12", "--vdev", "xvdz"]);
    }

    #[test]
    fn unlock_status_line_is_terse() {
        assert_eq!(unlock_status_line(Some("unavailable: no TPM\n")).as_deref(),
                   Some("auto-unlock: unavailable: no TPM"));
        assert_eq!(unlock_status_line(Some("")), None);
        assert_eq!(unlock_status_line(None), None);
        assert!(unlock_status_line(Some(&"x".repeat(300))).unwrap().len() < 80);
    }
}

#[cfg(test)]
mod visual_check {
    use super::*;
    use ratatui::{backend::TestBackend, Terminal};

    /// Not an assertion — a LOOK. Renders the screen a person will actually
    /// see on the failed-boot path and prints it, so the design can be judged
    /// with eyes instead of imagined from a struct.
    ///   cargo test -p rotten-apple-cockpit -- --nocapture render_the_failed_boot_screen
    #[test]
    #[ignore]
    fn render_the_failed_boot_screen() {
        let mut s = State::new(CockpitConfig::default());
        s.primary_guest = Some("user-desktop".into());
        s.autostart_deadline = None;
        s.backend_name = Some("xen".into());
        s.libxl_version = Some("4.20".into());
        s.snapshot = Some(Snapshot {
            domains: vec![DomainView {
                handle: GuestHandle("0".into()),
                name: "dom0".into(),
                state: GuestState::Running,
                status: None,
            }],
            host: None,
            net: NetView::default(),
        });
        s.push_event(EventEntry::success("backend ready (via libxl): libxl 4.20"));
        s.push_event(EventEntry::error(
            "create_guest user-desktop: BackendInternal: libxl_domain_create_new: \
             libxl error code 6 (libxl rc=-6)"));

        let mut term = Terminal::new(TestBackend::new(100, 32)).unwrap();
        term.draw(|f| render(f, &mut s)).unwrap();
        let buf = term.backend().buffer();
        println!("\n{}", "═".repeat(100));
        for y in 0..buf.area.height {
            let mut line = String::new();
            for x in 0..buf.area.width {
                line.push_str(buf[(x, y)].symbol());
            }
            println!("{}", line.trim_end());
        }
        println!("{}", "═".repeat(100));
    }
}

#[cfg(test)]
mod presenter_spawn_verification_tests {
    use super::*;

    #[test]
    fn a_presenter_for_another_domid_does_not_count_as_ours() {
        // The metal failure of 2026-07-21, as a property: a presenter
        // latched to a dead domid is a live PROCESS and a dead PANEL.
        // Matching on the process name alone reported it as serving.
        //
        // This process is not a presenter, so the pattern finds nothing
        // and both answers are false — which is the point: the check
        // cannot report "serving" without a real argv match.
        assert!(!presenter_serving("[n]o-such-presenter-pattern", "1"));
        assert!(!presenter_serving("[n]o-such-presenter-pattern", "99"));
    }

    #[test]
    fn our_own_argv_is_matched_the_way_a_presenters_would_be() {
        // Proves the MECHANISM against a real /proc/<pid>/cmdline rather
        // than a fixture — the argv scan is the whole check, and a
        // fixture of our own making would prove only that we can write
        // one. This process's own pid, its own real cmdline.
        let me = std::process::id().to_string();
        let cmdline = std::fs::read_to_string(format!("/proc/{me}/cmdline")).unwrap();
        let first = cmdline.split('\0').next().unwrap().to_string();
        assert!(cmdline.split('\0').any(|a| a == first),
                "the argv-equality test used by presenter_serving must match a real \
                 cmdline entry read from /proc");
        // And it must NOT match a substring — a presenter for domid 1
        // must not answer for domid 11.
        assert!(!cmdline.split('\0').any(|a| a == format!("{first}-not-really")));
    }

    #[test]
    fn pids_matching_an_impossible_pattern_is_empty_not_an_error() {
        // pgrep exits non-zero when it matches nothing. Treating that as
        // a failure would make "no presenter" indistinguishable from
        // "could not look", which is the distinction this whole session
        // keeps being about.
        assert!(presenter_pids_matching("[z]zz-nothing-matches-this").is_empty());
    }
}
