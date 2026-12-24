//! One emulated PCI function's connection to Xen: registering it, answering
//! the guest's accesses, and removing it however this process ends.

use crate::ioreq::{self, DecodedIoreq};
use crate::probe::{self, Handles, IoreqServer, MappedPage};
use crate::sys;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

/// Fork the reaper and wait until it is ready. The returned descriptor is
/// what it watches: it closes when this process ends, however that happens.
///
/// # Safety
/// The process must still be single-threaded.
unsafe fn spawn_reaper(
    evtchn: *mut sys::xenevtchn_handle,
    bound: &[(sys::evtchn_port_t, u32)],
    domid: u32,
    id: sys::ioservid_t,
    max_vcpu_id: u32,
    name: &str,
    log: &mut dyn FnMut(&str),
) -> Result<OwnedFd, String> {
    let pipe = || -> Result<(OwnedFd, OwnedFd), String> {
        let mut p = [0; 2];
        // SAFETY: a valid array of two; the descriptors are fresh and ours.
        unsafe {
            if libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
                return Err(format!("pipe: {}", std::io::Error::last_os_error()));
            }
            Ok((OwnedFd::from_raw_fd(p[0]), OwnedFd::from_raw_fd(p[1])))
        }
    };
    let (alive_rx, alive_tx) = pipe()?;
    let (ready_rx, ready_tx) = pipe()?;
    // SAFETY: single-threaded, per this function's contract.
    match unsafe { libc::fork() } {
        -1 => Err(format!("fork: {}", std::io::Error::last_os_error())),
        0 => {
            drop(alive_tx);
            drop(ready_rx);
            // Out of the way of signals meant for the process group.
            // SAFETY: plain libc calls in our own process.
            unsafe {
                libc::setsid();
                for s in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGUSR1, libc::SIGUSR2] {
                    libc::signal(s, libc::SIG_IGN);
                }
            }
            // Mappings do not survive a fork, so everything but the event
            // channels is opened again here.
            let ready = Handles::open().and_then(|h| MappedPage::map(&h, domid, id).map(|p| (h, p)));
            let (h, page) = match ready {
                Ok(v) => v,
                Err(e) => { log(&format!("{name} reaper: {e}")); std::process::exit(1) }
            };
            // SAFETY: writes one byte to our own pipe.
            unsafe { libc::write(ready_tx.as_raw_fd(), [1u8].as_ptr().cast(), 1) };
            drop(ready_tx);
            let mut f = std::fs::File::from(alive_rx);
            let _ = f.read(&mut [0u8]); // returns at end of file
            // Disable first. A vCPU we answer may start its next access at
            // once, and removing the server under one that waits leaves it
            // waiting for ever: Xen frees the event channel without waking
            // it (1 run in 3 with a busy guest, nested Xen, 2026-12-23).
            let mut server = IoreqServer::adopt(&h, domid, id);
            server.disable();
            for _ in 0..1000 {
                for vcpu in probe::reap_pending_slots(max_vcpu_id, |v| page.slot(v), log).to_notify {
                    if let Some((port, _)) = bound.iter().find(|(_, v)| *v == vcpu) {
                        // SAFETY: bound before the fork on a file we still hold.
                        unsafe { sys::xenevtchn_notify(evtchn, *port) };
                    }
                }
                // Not reached while the guest is paused, hence the limit.
                if probe::nothing_pending(max_vcpu_id, |v| page.slot(v)) { break; }
                std::thread::sleep(Duration::from_millis(1));
            }
            drop(page);
            drop(server);
            log(&format!("{name} reaper: device removed"));
            std::process::exit(0)
        }
        _ => {
            drop(alive_rx);
            drop(ready_tx);
            let mut b = [0u8; 1];
            match std::fs::File::from(ready_rx).read(&mut b) {
                Ok(1) => Ok(alive_tx),
                _ => Err("the reaper did not start".into()),
            }
        }
    }
}

/// Registered with Xen; the guest's accesses wait for [`Server::serve`].
pub(crate) struct Server {
    pub(crate) handles: Handles,
    pub(crate) domid: u32,
    page: MappedPage,
    bound: Vec<(sys::evtchn_port_t, u32)>,
    id: sys::ioservid_t,
    name: String,
    _alive: OwnedFd,
}

impl Server {
    /// Register PCI function 00:`slot`.0 and the memory ranges (address,
    /// size) it answers. Call this while the guest is still paused, because
    /// Linux looks for PCI devices once, early in its boot, and from a
    /// process that has not started any threads, because this forks.
    ///
    /// Every server also registers the host bridge at 00:00.0. Xen asks one
    /// of them, and they all give the same answer.
    pub(crate) fn attach(
        domid: u32, slot: u8, mmio: &[(u64, u64)], name: &str, log: &mut dyn FnMut(&str),
    ) -> Result<Server, String> {
        let handles = Handles::open()?;
        let max_vcpu_id = handles.max_vcpu_id(domid)?;
        let mut server = IoreqServer::create(&handles, domid)?;
        let page = MappedPage::map(&handles, domid, server.id)?;
        server.map_port_range(ioreq::CONF1_CONFIG_ADDRESS_PORT_START, ioreq::CONF1_CONFIG_DATA_PORT_END)?;
        server.map_pcidev(0, 0, 0, 0)?;
        server.map_pcidev(0, 0, slot, 0)?;
        for (base, size) in mmio {
            server.map_mmio_range(*base, *size)?;
        }
        let bound = server.enable_and_bind(&page, max_vcpu_id)?;
        // SAFETY: this function's contract.
        let alive = unsafe { spawn_reaper(handles.xce, &bound, domid, server.id, max_vcpu_id, name, log)? };
        let id = server.id;
        // From here the reaper removes the device, not us.
        std::mem::forget(server);
        Ok(Server { handles, domid, page, bound, id, name: name.into(), _alive: alive })
    }

    /// Answer for `size` bytes at `base` from now on, or not any more.
    pub(crate) fn change_range(&self, base: u64, size: u64, add: bool) -> Result<(), String> {
        let call = if add { sys::xendevicemodel_map_io_range_to_ioreq_server } else { sys::xendevicemodel_unmap_io_range_from_ioreq_server };
        // SAFETY: a live handle and plain numbers.
        let rc = unsafe {
            call(self.handles.dmod, self.domid as sys::domid_t, self.id, sys::XEN_DMOP_IO_RANGE_MEMORY as std::os::raw::c_int, base, base + size - 1)
        };
        if rc == 0 { Ok(()) } else { Err(format!("answering at {base:#x}: {}", std::io::Error::last_os_error())) }
    }

    /// Answer accesses until `quit` or the guest is gone.
    pub(crate) fn serve(
        &self,
        quit: impl Fn() -> bool,
        log: &impl Fn(&str),
        mut respond: impl FnMut(&DecodedIoreq, bool, u32, u32) -> u64,
    ) -> Result<(), String> {
        let mut latch = 0u32;
        // Every access is offered to the log; only trouble is worth keeping.
        let mut trouble = |l: &str| if l.starts_with("ANOMALY") || l.starts_with("PANIC") { log(l) };
        let mut checked = Instant::now();
        loop {
            if quit() {
                return Ok(());
            }
            // Holding a dead guest's memory would keep it from going away.
            if checked.elapsed() > Duration::from_millis(500) {
                checked = Instant::now();
                if !self.handles.is_alive(self.domid) {
                    log(&format!("{}: the guest is gone", self.name));
                    return Ok(());
                }
            }
            let Some(port) = self.handles.next_event(500)? else { continue };
            let Some(&(_, vcpu)) = self.bound.iter().find(|(p, _)| *p == port) else { continue };
            let answered = probe::dispatch_one_ioreq_with(self.page.slot(vcpu), vcpu, &mut latch, &mut trouble, &mut respond);
            if answered {
                // SAFETY: a port bound on this handle.
                unsafe { sys::xenevtchn_notify(self.handles.xce, port) };
            }
        }
    }
}
