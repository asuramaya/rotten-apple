//! Serve one USB controller to a guest: [`crate::xhci`] on its PCI bus, with
//! dom0's real devices in the ports.

use crate::guestmem::GuestMem;
use crate::ioreq::{self, DecodedIoreq, IoreqType};
use crate::pciconfig::{self, PciFunction};
use crate::server::Server;
use crate::sys;
use crate::usbhost::{eventfd, wake_up, HostUsb};
use crate::virtiopci::{lock as lock_function, ForeignMem, Injector};
use crate::xhci::{self, Engine, Regs, Work};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;
use std::sync::mpsc::{Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// After the sound card.
const SLOT: u8 = 8;
const AT: u32 = 3 << 20;
const DEVICES: &str = "/sys/bus/usb/devices";

enum Message { Do(Work), Reset(Sender<()>) }

/// Which devices the guest should have, by their names in sysfs and their
/// "bus-device" numbers, and what came of it.
pub trait Lent: Send {
    fn wanted(&mut self) -> Vec<(String, String)>;
    fn result(&mut self, name: &str, r: Result<(), String>);
}

pub struct Attached { server: Server, bar: u32 }

/// Call this while the guest is still paused, before starting any thread.
pub fn attach(domid: u32, log: &mut dyn FnMut(&str)) -> Result<Attached, String> {
    let bar = sys::HVM_BELOW_4G_MMIO_START + AT;
    let server = Server::attach(domid, SLOT, &[(u64::from(bar), u64::from(xhci::BAR_SIZE))], "usb", log)?;
    log(&format!("usb: attached to domain {domid} at PCI 00:0{SLOT}.0"));
    Ok(Attached { server, bar })
}

struct Registers {
    bridge: PciFunction,
    function: Arc<Mutex<PciFunction>>,
    regs: Arc<Mutex<Regs>>,
    bar: u64,
    injector: Injector,
    work: Sender<Message>,
    wake: Arc<OwnedFd>,
}

impl Registers {
    fn respond(&mut self, d: &DecodedIoreq, is_config_address: bool, lane: u32, latch: u32) -> u64 {
        let ones = ioreq::all_ones_response(d.size);
        let other = if d.dir { ones } else { d.data };
        match d.ty {
            IoreqType::PciConfig => {
                let a = ioreq::decode_pci_config_addr(d.addr);
                let mut function;
                let f = match (a.segment, a.bus, a.device, a.function) {
                    (0, 0, 0, 0) => &mut self.bridge,
                    (0, 0, SLOT, 0) => { function = lock_function(&self.function); &mut *function }
                    _ => return other,
                };
                if d.dir { return u64::from(f.config.read(a.offset as u8, d.size)); }
                for o in f.config_write(a.offset as u8, d.size, d.data as u32) { self.injector.send(o); }
                d.data
            }
            IoreqType::Copy => {
                let off = d.addr.wrapping_sub(self.bar);
                let mut f = lock_function(&self.function);
                if off >= u64::from(xhci::BAR_SIZE) || !f.config.decode_enabled().memory { return other; }
                if off >= xhci::MSIX_TABLE {
                    // The same table as every device of ours has, elsewhere.
                    let at = if off < xhci::MSIX_PBA { off - xhci::MSIX_TABLE + pciconfig::BAR0_MSIX_TABLE_OFFSET }
                        else { off - xhci::MSIX_PBA + pciconfig::BAR0_MSIX_PBA_OFFSET };
                    if d.dir { return f.mmio_read(at, d.size); }
                    for o in f.mmio_write(at, d.size, d.data) { self.injector.send(o); }
                    return d.data;
                }
                drop(f);
                if d.dir { return xhci::lock(&self.regs).read(off, d.size); }
                let work = xhci::lock(&self.regs).write(off, d.size, d.data);
                for w in work { self.hand_over(w); }
                d.data
            }
            _ if d.dir && is_config_address => ioreq::read_lane(latch, lane, d.size),
            _ => other,
        }
    }

    fn hand_over(&self, w: Work) {
        if w != Work::Reset {
            let _ = self.work.send(Message::Do(w));
            return wake_up(&self.wake);
        }
        // The driver may reuse its memory as soon as this access is over.
        let (tx, rx) = std::sync::mpsc::channel();
        let _ = self.work.send(Message::Reset(tx));
        wake_up(&self.wake);
        let _ = rx.recv_timeout(Duration::from_secs(2));
    }
}

fn device_thread<M: GuestMem>(
    mut engine: Engine<M, HostUsb>, work: Receiver<Message>, wake: Arc<OwnedFd>, mut lent: impl Lent, log: impl Fn(&str),
) {
    let mut looked: Option<Instant> = None;
    // Not to try, and fail, four times a second.
    let mut failed: Vec<(String, String)> = Vec::new();
    let mut new: Vec<(usize, Instant)> = Vec::new();
    loop {
        if looked.is_none_or(|t| t.elapsed() >= Duration::from_millis(250)) {
            looked = Some(Instant::now());
            let wanted = lent.wanted();
            for d in engine.unplug(|d| !wanted.iter().any(|(n, i)| *n == d.name && *i == d.number)) {
                log(&format!("usb: {} is taken away", d.name));
            }
            failed.retain(|f| wanted.contains(f));
            for (name, number) in wanted {
                if failed.iter().any(|(n, i)| *n == name && *i == number) || engine.devices().any(|d| d.name == name) { continue; }
                let r = HostUsb::open(Path::new(DEVICES), &name, &number, wake.clone()).map_err(|e| e.to_string())
                    .and_then(|d| engine.plug(d).map_err(|_| "no free port".to_string()));
                match &r {
                    Ok(p) => { log(&format!("usb: {name} is in port {}", p + 1)); new.push((*p, Instant::now())); }
                    Err(e) => { log(&format!("usb: {name}: {e}")); failed.push((name.clone(), number)); }
                }
                lent.result(&name, r.map(drop));
            }
            new.retain(|(p, t)| {
                if t.elapsed() < Duration::from_secs(5) { return true; }
                if let Some(why) = engine.unused(*p) { log(&format!("usb: the guest ignores port {}: {why}", p + 1)); }
                false
            });
        }
        let poll = |fd, events| libc::pollfd { fd, events, revents: 0 };
        let mut fds = vec![poll(wake.as_raw_fd(), libc::POLLIN)];
        fds.extend(engine.devices().map(|d| poll(d.fd(), libc::POLLOUT)));
        // SAFETY: a valid array of that many.
        unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 250) };
        // An unplugged device is always "ready" until it is noticed above.
        if fds[1..].iter().any(|f| f.revents & (libc::POLLHUP | libc::POLLERR) != 0) { std::thread::sleep(Duration::from_millis(5)); }
        // SAFETY: eight bytes from a descriptor we own, which does not block.
        unsafe { libc::read(wake.as_raw_fd(), [0u8; 8].as_mut_ptr().cast(), 8) };
        loop {
            match work.try_recv() {
                Ok(Message::Do(w)) => engine.work(&w),
                Ok(Message::Reset(done)) => {
                    engine.work(&Work::Reset);
                    log("usb: the guest's driver started over");
                    let _ = done.send(());
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => return,
            }
        }
        engine.reap();
    }
}

impl Attached {
    /// Serve until `quit` or the guest is gone.
    pub fn run(
        self, lent: impl Lent + 'static, quit: impl Fn() -> bool, log: impl Fn(&str) + Clone + Send + 'static,
    ) -> Result<(), String> {
        let domid = self.server.domid;
        let function = Arc::new(Mutex::new(pciconfig::usb_function(self.bar)));
        let regs = Arc::new(Mutex::new(Regs::new()));
        let wake = Arc::new(eventfd().map_err(|e| format!("eventfd: {e}"))?);
        let (tx, work) = std::sync::mpsc::channel();
        let (f, injector) = (function.clone(), Injector::open(domid)?);
        let interrupt = Box::new(move || {
            let o = {
                let mut f = lock_function(&f);
                if !f.msix.enabled { return; }
                f.msix.raise(0)
            };
            injector.send(o);
        });
        let engine = Engine::new(ForeignMem::open(domid)?, regs.clone(), interrupt, Box::new(log.clone()));
        let mut registers = Registers {
            bridge: pciconfig::host_bridge_function(), function, regs, bar: u64::from(self.bar),
            injector: Injector::open(domid)?, work: tx, wake: wake.clone(),
        };
        let (l, w) = (log.clone(), wake.clone());
        let thread = std::thread::spawn(move || device_thread(engine, work, w, lent, l));
        let result = self.server.serve(|| quit() || thread.is_finished(), &log,
            |d, is_ca, lane, latch| registers.respond(d, is_ca, lane, latch));
        drop(registers); // ends the device thread
        wake_up(&wake);
        thread.join().map_err(|_| "the usb device thread panicked".to_string())?;
        result
    }
}
