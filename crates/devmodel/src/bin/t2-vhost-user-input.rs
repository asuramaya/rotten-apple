//! `rotten-apple-devmodel-t2 --socket PATH` — T2 stage (a) (Ra XXIV,
//! msg 4842; obligation `bebb57a4`): serve our virtio-input device logic
//! over a vhost-user socket so QEMU can drive it with the real Linux
//! `virtio_input.ko`.
//!
//! Pair it with, on the same machine, no Xen involved:
//!
//! ```text
//! qemu-system-x86_64 ... \
//!   -chardev socket,id=vui,path=/tmp/rotten-apple-input.sock \
//!   -device vhost-user-input-pci,chardev=vui
//! ```
//!
//! QEMU is the FRONTEND and connects to us; we listen. Read
//! `vhostuser.rs`'s header first for what this harness does and does not
//! prove — in particular, QEMU owns the PCI/COMMON_CFG/MSI-X layer here,
//! so none of Phase B's or C1's emulation is on trial in this loop.

// Was `#[path = "../vhostuser.rs"] mod vhostuser;`. Now a real library
// import: `lib.rs` exists so this transport and the ioreq one can share
// the device's facts instead of each re-declaring them (Ptah's stage (a)
// escalation, answered by Ra — see `lib.rs`'s header).
use rotten_apple_devmodel::vhostuser;

use std::process::ExitCode;

use vhost_user_backend::VhostUserDaemon;
use vmm_sys_util::epoll::EventSet;
use vm_memory::{GuestMemoryAtomic, GuestMemoryMmap};

struct Args {
    socket: String,
    /// Repeats of `reference_motion_sequence()` to inject the first time
    /// the guest driver kicks the eventq. 0 = inject nothing, which is the
    /// production shape and the `--arm ours` shape.
    ///
    /// A repeat count above 1 exists to STARVE the queue on purpose: the
    /// Linux driver posts a fixed number of eventq buffers, so a long
    /// enough sequence guarantees events that find no buffer and must wait.
    /// That is the `pending-never-dropped` invariant under real pressure
    /// rather than synthetic pressure.
    inject_motion: u32,
    /// Print the reference sequence as `type code value` lines and exit —
    /// no socket, no daemon.
    ///
    /// This exists so the motion arm's EXPECTED list is generated from the
    /// same Rust definition the backend injects, instead of being retyped
    /// into the shell script. A harness whose expectations are a hand copy
    /// of the thing under test can pass while both are wrong together.
    dump_motion_sequence: bool,
    /// Milliseconds after the driver's FIRST eventq kick before the motion
    /// events are pushed.
    ///
    /// Deliberately generous (seconds, not milliseconds) and deliberately
    /// anchored to the kick rather than to daemon start. The race being
    /// lost on purpose: `/init` must have `/dev/input/eventN` OPEN before
    /// the timer fires, because Linux's input core discards events with no
    /// open evdev client. Daemon start is before QEMU boots, so a delay
    /// measured from there is a race against boot time.
    inject_delay_ms: u64,
}

fn parse_args(args: &[String]) -> Result<Args, String> {
    let mut socket: Option<String> = None;
    let mut inject_motion: u32 = 0;
    let mut dump_motion_sequence = false;
    let mut inject_delay_ms: u64 = 2500;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--socket" => {
                let v = args.get(i + 1).ok_or("--socket needs a value")?;
                socket = Some(v.clone());
                i += 2;
            }
            "--dump-motion-sequence" => {
                dump_motion_sequence = true;
                i += 1;
            }
            "--repeat" => {
                let v = args.get(i + 1).ok_or("--repeat needs a count")?;
                inject_motion = v.parse().map_err(|_| format!("--repeat: not a number: {v:?}"))?;
                i += 2;
            }
            "--inject-delay-ms" => {
                let v = args.get(i + 1).ok_or("--inject-delay-ms needs a value")?;
                inject_delay_ms = v
                    .parse()
                    .map_err(|_| format!("--inject-delay-ms: not a number: {v:?}"))?;
                i += 2;
            }
            "--inject-motion" => {
                let v = args.get(i + 1).ok_or("--inject-motion needs a repeat count")?;
                inject_motion = v
                    .parse()
                    .map_err(|_| format!("--inject-motion: not a number: {v:?}"))?;
                i += 2;
            }
            other => {
                return Err(format!(
                    "unrecognized argument: {other:?} (usage: --socket PATH [--inject-motion N] \
                     | --dump-motion-sequence [--repeat N])"
                ));
            }
        }
    }
    // --dump-motion-sequence never opens a socket, so requiring one would
    // be a lie about what the mode needs.
    if dump_motion_sequence {
        return Ok(Args {
            socket: String::new(),
            inject_motion: inject_motion.max(1),
            dump_motion_sequence,
            inject_delay_ms,
        });
    }
    Ok(Args {
        socket: socket.ok_or_else(|| "missing required --socket PATH".to_string())?,
        inject_motion,
        dump_motion_sequence,
        inject_delay_ms,
    })
}

fn main() -> ExitCode {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let args = match parse_args(&raw) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("rotten-apple-devmodel-t2: {e}");
            return ExitCode::from(2);
        }
    };

    // An EMPTY memory map on purpose: the frontend sends the real regions
    // over the socket (`VHOST_USER_SET_MEM_TABLE` -> `update_memory`).
    // Anything we invented here would be a mapping no guest ever agreed
    // to. Deliberately built WITHOUT vm-memory's `xen` feature — that path
    // is for Xen grant/foreign mapping, which this harness does not have
    // and does not want (Ra's standing steer, re-verified against
    // vhost-user-backend 0.23.0 which does still expose it).
    //
    // `GuestMemoryMmap::default()`, NOT `from_ranges(&[])`: the latter
    // REFUSES an empty region list ("No memory region found") and killed
    // the daemon before it ever bound the socket. That bug survived a
    // clean compile and six green unit tests — only running the binary
    // caught it.
    let mem = GuestMemoryAtomic::new(GuestMemoryMmap::default());

    if args.dump_motion_sequence {
        let one = vhostuser::reference_motion_sequence();
        for _ in 0..args.inject_motion {
            for e in &one {
                println!("{} {} {}", e.kind, e.code, e.value_i32());
            }
        }
        return ExitCode::SUCCESS;
    }

    let backend = vhostuser::shared();

    // The motion timerfd. Created HERE and not in the backend because the
    // registration API lives on the daemon (`get_epoll_handlers`), so the
    // injection POLICY belongs to this harness binary and only the
    // MECHANISM belongs to the backend.
    let mut timer_fd: i32 = -1;
    if args.inject_motion > 0 {
        let one = vhostuser::reference_motion_sequence();
        let mut seq = Vec::with_capacity(one.len() * args.inject_motion as usize);
        for _ in 0..args.inject_motion {
            seq.extend_from_slice(&one);
        }
        // SAFETY: a plain timerfd_create with no borrowed arguments.
        timer_fd = unsafe { libc::timerfd_create(libc::CLOCK_MONOTONIC, libc::TFD_NONBLOCK) };
        if timer_fd < 0 {
            eprintln!(
                "rotten-apple-devmodel-t2: timerfd_create: {}",
                std::io::Error::last_os_error()
            );
            return ExitCode::FAILURE;
        }
        eprintln!(
            "rotten-apple-devmodel-t2: will inject {} events ({} x {}) {}ms after the first eventq kick",
            seq.len(),
            args.inject_motion,
            one.len(),
            args.inject_delay_ms,
        );
        // The lock cannot be contended here: the daemon has not started.
        backend
            .write()
            .expect("fresh backend lock")
            .arm_motion(timer_fd, args.inject_delay_ms, seq);
    }
    let mut daemon = match VhostUserDaemon::new(
        "rotten-apple-devmodel-t2".to_string(),
        backend,
        mem,
    ) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("rotten-apple-devmodel-t2: daemon: {e:?}");
            return ExitCode::FAILURE;
        }
    };

    // Register the timerfd with the daemon's epoll BEFORE serve() blocks.
    // Index MUST be 3: `register_listener` refuses `data <= num_queues()`
    // (== 2), and 2 is itself dispatched as the exit event — see
    // `vhostuser::MOTION_TIMER`.
    if timer_fd >= 0 {
        let handlers = daemon.get_epoll_handlers();
        match handlers.first() {
            Some(h) => {
                if let Err(e) = h.register_listener(
                    timer_fd,
                    EventSet::IN,
                    u64::from(vhostuser::MOTION_TIMER),
                ) {
                    eprintln!("rotten-apple-devmodel-t2: register_listener: {e}");
                    return ExitCode::FAILURE;
                }
                eprintln!(
                    "rotten-apple-devmodel-t2: motion timer registered at device_event={}",
                    vhostuser::MOTION_TIMER,
                );
            }
            None => {
                eprintln!("rotten-apple-devmodel-t2: no epoll handler to register the timer on");
                return ExitCode::FAILURE;
            }
        }
    }

    eprintln!("rotten-apple-devmodel-t2: listening on {}", args.socket);
    match daemon.serve(&args.socket) {
        Ok(()) => {
            eprintln!("rotten-apple-devmodel-t2: frontend disconnected, clean exit");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("rotten-apple-devmodel-t2: serve: {e:?}");
            ExitCode::FAILURE
        }
    }
}
