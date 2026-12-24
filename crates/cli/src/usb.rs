//! `rotten-apple usb`: lend dom0's USB devices to guests.

use rotten_apple_devmodel::xhciserver::{self, Lent};
use rotten_apple_presenter::metal::RealXenStore;
use rotten_apple_presenter::XenStore as _;
use rotten_apple_usb::{inventory, InUse, Loans, Mine, SYSFS};
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(clap::Subcommand, Debug)]
pub enum Action {
    /// What is plugged in, and who has it.
    List,
    /// Lend the device in PORT to a guest.
    Give { port: String, domid: u32 },
    /// Take the device in PORT back.
    Take { port: String },
    /// Serve a USB controller to a guest that has not started yet. The
    /// cockpit runs this.
    Serve { domid: u32 },
}

static QUIT: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) { QUIT.store(true, Ordering::Relaxed); }

fn log(l: &str) { println!("{l}"); }

struct Guest { mine: Mine, loans: Loans }

impl Lent for Guest {
    fn wanted(&mut self) -> Vec<(String, String)> { self.mine.now() }
    fn result(&mut self, name: &str, r: Result<(), String>) {
        if let Err(e) = r { self.loans.set_trouble(name, &e); }
    }
}

pub fn run(action: Action) -> Result<(), String> {
    let loans = Loans::default();
    let devices = || inventory(SYSFS.as_ref(), &InUse::now());
    match action {
        Action::List => {
            for d in devices() {
                let who = match (d.kept, loans.holder(&d.port)) {
                    (Some(why), _) => format!("stays here: {why}"),
                    (_, Some(g)) => match loans.trouble(&d.port) {
                        Some(e) => format!("lent to guest {g}, but: {e}"),
                        None => format!("lent to guest {g}"),
                    },
                    _ => "free".into(),
                };
                println!("{:<12} {:<48} {who}", d.port, d.label);
            }
            Ok(())
        }
        Action::Give { port, domid } => {
            let all = devices();
            let d = all.iter().find(|d| d.port == port).ok_or_else(|| format!("nothing in port {port}"))?;
            loans.lend(d, domid)
        }
        Action::Take { port } => loans.end(&port).map_err(|e| format!("{port}: {e}")),
        Action::Serve { domid } => serve(domid, loans),
    }
}

fn serve(domid: u32, loans: Loans) -> Result<(), String> {
    for s in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: the handler only stores to an atomic.
        unsafe { libc::signal(s, on_signal as *const () as libc::sighandler_t) };
    }
    let attached = xhciserver::attach(domid, &mut log)?;
    // After the fork in there, or the lock would outlive us.
    let lock = loans.serve(domid).map_err(|e| format!("{}: {e}", rotten_apple_usb::RUN))?;
    let node = format!("/local/domain/{domid}/{}", rotten_apple_cockpit::USB_READY_NODE);
    RealXenStore::open().and_then(|mut xs| xs.write(&node, "1")).map_err(|e| e.0)?;
    let guest = Guest { mine: Mine::new(loans.clone(), domid), loans: loans.clone() };
    let r = attached.run(guest, || QUIT.load(Ordering::Relaxed), log);
    for l in loans.list().iter().filter(|l| l.domid == domid) { let _ = loans.end(&l.port); }
    drop(lock);
    r
}
