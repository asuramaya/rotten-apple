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
use vm_memory::{GuestMemoryAtomic, GuestMemoryMmap};

struct Args {
    socket: String,
}

fn parse_args(args: &[String]) -> Result<Args, String> {
    let mut socket: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--socket" => {
                let v = args.get(i + 1).ok_or("--socket needs a value")?;
                socket = Some(v.clone());
                i += 2;
            }
            other => return Err(format!("unrecognized argument: {other:?} (usage: --socket PATH)")),
        }
    }
    Ok(Args { socket: socket.ok_or_else(|| "missing required --socket PATH".to_string())? })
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

    let backend = vhostuser::shared();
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
