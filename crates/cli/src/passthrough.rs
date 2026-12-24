//! `rotten-apple passthrough`: hand a real PCI function to a PVH guest and
//! stay behind to answer for it. The cockpit starts one per function.

use rotten_apple_devmodel::pthost::{attach, Bdf};
use rotten_apple_presenter::metal::RealXenStore;
use rotten_apple_presenter::XenStore as _;
use std::sync::atomic::{AtomicBool, Ordering};

static QUIT: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    QUIT.store(true, Ordering::Relaxed);
}

pub fn run(domid: u32, bdf: &str, slot: u8) -> Result<(), String> {
    let bdf: Bdf = bdf.parse()?;
    for s in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: the handler only stores to an atomic.
        unsafe { libc::signal(s, on_signal as *const () as libc::sighandler_t) };
    }
    let passed = attach(domid, bdf, slot, &mut |l| println!("{l}"))?;
    let served = crate::pci::Served::new(&bdf.to_string(), domid, slot)?;
    let node = format!("/local/domain/{domid}/{}", rotten_apple_cockpit::passthrough_ready_node(slot));
    RealXenStore::open().and_then(|mut xs| xs.write(&node, "1")).map_err(|e| e.0)?;
    let r = passed.run(|| QUIT.load(Ordering::Relaxed), |l| println!("{l}"));
    drop(served);
    r
}
