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

use rotten_apple_devmodel::probe;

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

/// `--max-seconds`'s default (Ra XXXIV, msg 3641/thread `dbac6d21`): the
/// probe tears itself down rather than outliving the operator's
/// attention, so a forgotten E1 run doesn't sit registered against a
/// live domain indefinitely.
const DEFAULT_MAX_SECONDS: u64 = 300;

struct Args {
    domid: u32,
    max_seconds: u64,
    /// Serve a virtio-gpu of this size instead, keeping the last frame here.
    gpu: Option<((u32, u32), std::path::PathBuf)>,
}

fn parse_args(args: &[String]) -> Result<Args, String> {
    let mut domid: Option<u32> = None;
    let mut max_seconds: u64 = DEFAULT_MAX_SECONDS;
    let mut gpu = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--domid" => {
                let v = args.get(i + 1).ok_or("--domid needs a value")?;
                domid = Some(v.parse().map_err(|_| format!("--domid: not a number: {v:?}"))?);
                i += 2;
            }
            "--max-seconds" => {
                let v = args.get(i + 1).ok_or("--max-seconds needs a value")?;
                max_seconds = v.parse().map_err(|_| format!("--max-seconds: not a number: {v:?}"))?;
                i += 2;
            }
            "--gpu" => {
                let size = args.get(i + 1).and_then(|v| v.split_once('x'))
                    .and_then(|(w, h)| Some((w.parse().ok()?, h.parse().ok()?)));
                let file = args.get(i + 2);
                let (Some(size), Some(file)) = (size, file) else {
                    return Err("--gpu needs WxH and a file".into());
                };
                gpu = Some((size, file.into()));
                i += 3;
            }
            other => {
                return Err(format!(
                    "unrecognized argument: {other:?} (usage: --domid N [--max-seconds N] [--gpu WxH FILE])"
                ));
            }
        }
    }
    let domid = domid.ok_or_else(|| "missing required --domid N".to_string())?;
    Ok(Args { domid, max_seconds, gpu })
}

/// Keeps a copy of the guest's screen in a file: raw XRGB, no header.
struct FileDisplay {
    file: std::path::PathBuf,
    screen: Vec<u8>,
    shown: u64,
    changed: bool,
}

impl rotten_apple_devmodel::gpu::Display for FileDisplay {
    fn show(&mut self, _screen: usize, f: &rotten_apple_devmodel::gpu::Frame, d: rotten_apple_devmodel::gpu::Rect) {
        self.screen.resize(f.width as usize * f.height as usize * 4, 0);
        for y in d.y as usize..(d.y + d.h) as usize {
            let (from, to) = (y * f.stride + d.x as usize * 4, (y * f.width as usize + d.x as usize) * 4);
            let n = d.w as usize * 4;
            self.screen[to..to + n].copy_from_slice(&f.pixels[from..from + n]);
        }
        self.shown += 1;
        self.changed = true;
        if self.shown <= 40 {
            let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis());
            eprintln!("gpu: t={t} frame {} is {}x{}, changed {d:?}, {} non-zero bytes", self.shown, f.width, f.height,
                f.pixels[..f.stride * f.height as usize].iter().filter(|b| **b != 0).count());
        }
    }

    fn cursor(&mut self, _screen: usize, argb: Option<&[u8]>) {
        eprintln!("gpu: cursor {}", if argb.is_some() { "set" } else { "hidden" });
    }

    fn tick(&mut self) -> Option<Vec<rotten_apple_devmodel::gpu::Screen>> {
        if std::mem::take(&mut self.changed) {
            let _ = std::fs::write(&self.file, &self.screen);
            eprintln!("gpu: {} frames so far", self.shown);
        }
        None
    }
}

fn serve_gpu(domid: u32, size: (u32, u32), file: std::path::PathBuf, max_seconds: u64) -> Result<(), String> {
    let attached = rotten_apple_devmodel::gpuserver::attach(domid, &mut |l| eprintln!("{l}"))?;
    let end = std::time::Instant::now() + std::time::Duration::from_secs(max_seconds);
    let screen = rotten_apple_devmodel::gpu::Screen { size, edid: None };
    let display = move || Ok(FileDisplay { file, screen: Vec::new(), shown: 0, changed: false });
    attached.run(vec![screen], display, || std::time::Instant::now() >= end, |l: &str| eprintln!("{l}"))
}

fn main() -> std::process::ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let args = match parse_args(&raw_args) {
        Ok(a) => a,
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

    eprintln!(
        "rotten-apple-devmodel-probe: domid={}, max_seconds={}, log={LOG_PATH}",
        args.domid, args.max_seconds,
    );

    if let Some((size, file)) = args.gpu {
        return match serve_gpu(args.domid, size, file, args.max_seconds) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("gpu: {e}");
                std::process::ExitCode::FAILURE
            }
        };
    }

    let log_to_file = move |line: &str| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let _ = writeln!(log_file, "[{now}] {line}");
        let _ = log_file.flush(); // unbuffered in spirit, matching libxl.log
    };

    let cfg = probe::RunConfig {
        domid: args.domid,
        max_seconds: args.max_seconds,
        log: Box::new(log_to_file),
    };
    // NOTE: after this point the process may have forked (Ra XXXIV, msg
    // 3641/thread `dbac6d21`) — the reaper (parent) returns from `run()`
    // normally, but the worker (child) calls `std::process::exit`
    // directly from inside `run()` and never reaches this match at all.
    // See `probe::run`'s own doc for why.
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
