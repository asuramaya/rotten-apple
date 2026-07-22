//! `rotten-apple-devmodel-probe --domid N` — E1 (msg 1165, thread
//! `50d3ae21`): the one experiment that settles both of ruling
//! `ac261499`'s remaining unknowns at once — does Xen 4.20 actually route
//! ioreqs for a PVH domU, and does the guest probe PCI config space with
//! no ACPI. See `~/.osiris/seats/ra/VIRTIO-PLAN.md` §2.5 and §4 for the
//! full argument; `probe.rs` for the sequence; `ioreq.rs` for what gets
//! decoded and logged.
//!
//! This binary IS the seed of `crates/devmodel` (not a throwaway): the
//! FFI plumbing (`sys.rs`, `probe.rs`'s handle/server/page guards) and
//! the pure ioreq/conf1 decode (`ioreq.rs`) are exactly what stage 2
//! ("PCI config space + MSI-X") builds on next.

mod ioreq;
mod pciconfig;
mod probe;
mod safety;
mod sys;

use std::io::Write as _;

/// State-volume log, own append-only handle — same doctrine as
/// `libxl.log` (see backend-xen/src/ctx.rs's own doc comment): immune to
/// whatever a TUI does to its own stdout/stderr. This is the ONLY
/// destination for the per-ioreq trace; a few milestone lines are also
/// echoed to stderr (below) so an operator watching the sim interactively
/// sees progress without the high-frequency trace flooding their
/// terminal.
const LOG_PATH: &str = "/var/lib/rotten-apple/log/devmodel.log";

fn open_log() -> Result<std::fs::File, String> {
    if let Some(dir) = std::path::Path::new(LOG_PATH).parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    }
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(LOG_PATH)
        .map_err(|e| format!("open {LOG_PATH}: {e}"))
}

fn parse_domid(args: &[String]) -> Result<u32, String> {
    let mut domid: Option<u32> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--domid" => {
                let v = args.get(i + 1).ok_or("--domid needs a value")?;
                domid = Some(v.parse().map_err(|_| format!("--domid: not a number: {v:?}"))?);
                i += 2;
            }
            other => return Err(format!("unrecognized argument: {other:?} (usage: --domid N)")),
        }
    }
    domid.ok_or_else(|| "missing required --domid N".to_string())
}

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let domid = match parse_domid(&args) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("rotten-apple-devmodel-probe: {e}");
            return std::process::ExitCode::from(2);
        }
    };

    let mut log_file = match open_log() {
        Ok(f) => f,
        Err(e) => {
            eprintln!("rotten-apple-devmodel-probe: {e}");
            return std::process::ExitCode::from(2);
        }
    };

    eprintln!("rotten-apple-devmodel-probe: domid={domid}, log={LOG_PATH}");

    let log_to_file = move |line: &str| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let _ = writeln!(log_file, "[{now}] {line}");
        let _ = log_file.flush(); // unbuffered in spirit, matching libxl.log
    };

    let cfg = probe::RunConfig { domid, log: Box::new(log_to_file) };
    match probe::run(cfg) {
        Ok(()) => {
            eprintln!("rotten-apple-devmodel-probe: clean shutdown");
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("rotten-apple-devmodel-probe: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
