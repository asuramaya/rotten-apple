//! Serve one virtio-gpu to a guest over Xen's ioreq interface.
//!
//! Three parties (the first and last are [`crate::server`]):
//!
//! - **This thread** answers the guest's register accesses. A vCPU is stopped
//!   until each one is answered, so nothing slow happens here.
//! - **The device thread** owns the virtqueues and the [`Display`]. A frame
//!   copy can take milliseconds and happens there.
//! - **The reaper**, a forked child. If this process dies with an access
//!   unanswered, that vCPU would hang for ever, and the registered device
//!   would keep catching new ones. The child outlives us, answers what is
//!   outstanding and removes the device. The child is the reaper, rather than
//!   the worker as in [`crate::probe`], so that the pid our supervisor started
//!   is the one doing the work and receiving its signals.

use crate::gpu::{self, Display, Gpu, Screen, VIRTIO_GPU_F_EDID};
use crate::guestmem::{GuestMem, Region, PAGE};
use crate::ioreq::{self, DecodedIoreq, IoreqType};
use crate::pciconfig::{self, MsixOutcome, PciFunction};
use crate::server::Server;
use crate::sys;
use crate::virtqueue::{Queue, QueueLayout};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

const VIRTIO_GPU_EVENT_DISPLAY: u8 = 1;
const CONTROL_QUEUE: usize = 0;
const CURSOR_QUEUE: usize = 1;
const GPU_SLOT: u8 = 1;

/// Guest memory through Xen's foreign mapping.
struct ForeignMem {
    fmem: *mut sys::xenforeignmemory_handle,
    domid: u32,
}

// SAFETY: a file descriptor and its buffers, used by one thread at a time.
unsafe impl Send for ForeignMem {}

impl ForeignMem {
    fn open(domid: u32) -> Result<Self, String> {
        // SAFETY: a null logger is allowed.
        let fmem = unsafe { sys::xenforeignmemory_open(std::ptr::null_mut(), 0) };
        if fmem.is_null() {
            return Err(format!("xenforeignmemory_open: {}", std::io::Error::last_os_error()));
        }
        Ok(ForeignMem { fmem, domid })
    }
}

struct Unmap(*mut sys::xenforeignmemory_handle, *mut std::os::raw::c_void, usize);

impl Drop for Unmap {
    fn drop(&mut self) {
        // SAFETY: made by a successful map of exactly this many pages. The
        // handle outlives every region: the device thread owns both and drops
        // the handle last.
        unsafe { sys::xenforeignmemory_unmap(self.0, self.1, self.2) };
    }
}

impl GuestMem for ForeignMem {
    fn map_frames(&self, gfns: &[u64]) -> std::io::Result<Region> {
        let mut err = vec![0i32; gfns.len()];
        // SAFETY: both arrays hold `gfns.len()` entries.
        let addr = unsafe {
            sys::xenforeignmemory_map(
                self.fmem, self.domid, libc::PROT_READ | libc::PROT_WRITE, gfns.len(), gfns.as_ptr(), err.as_mut_ptr(),
            )
        };
        if addr.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let unmap = Unmap(self.fmem, addr, gfns.len());
        // With an error array the call succeeds even when single pages failed;
        // touching one of those would be a SIGBUS.
        if let Some(e) = err.iter().find(|e| **e != 0) {
            return Err(std::io::Error::from_raw_os_error(e.abs()));
        }
        // SAFETY: mapped until `unmap` drops.
        Ok(unsafe { Region::new(addr as *mut u8, gfns.len() * PAGE as usize, Box::new(unmap)) })
    }
}

/// Message-signalled interrupts: the only kind a PVH guest can receive.
struct Injector {
    dmod: *mut sys::xendevicemodel_handle,
    domid: u32,
}

// SAFETY: as `ForeignMem`.
unsafe impl Send for Injector {}

impl Injector {
    fn open(domid: u32) -> Result<Self, String> {
        // SAFETY: a null logger is allowed.
        let dmod = unsafe { sys::xendevicemodel_open(std::ptr::null_mut(), 0) };
        if dmod.is_null() {
            return Err(format!("xendevicemodel_open: {}", std::io::Error::last_os_error()));
        }
        Ok(Injector { dmod, domid })
    }

    fn send(&self, o: MsixOutcome) {
        if let MsixOutcome::Sent { address, data } = o {
            // SAFETY: a live handle.
            unsafe { sys::xendevicemodel_inject_msi(self.dmod, self.domid as sys::domid_t, address, data) };
        }
    }
}

enum Work {
    Start(Vec<Option<QueueLayout>>),
    Kick,
    /// Answered once nothing of the old driver's is in use any more.
    Reset(Sender<()>),
}

fn lock(f: &Mutex<PciFunction>) -> MutexGuard<'_, PciFunction> {
    f.lock().unwrap_or_else(|e| e.into_inner())
}

struct Registers {
    bridge: PciFunction,
    gpu: Arc<Mutex<PciFunction>>,
    bar0: u64,
    injector: Injector,
    work: Sender<Work>,
}

impl Registers {
    fn respond(&mut self, d: &DecodedIoreq, is_config_address: bool, lane: u32, latch: u32) -> u64 {
        let ones = ioreq::all_ones_response(d.size);
        match d.ty {
            IoreqType::PciConfig => {
                let a = ioreq::decode_pci_config_addr(d.addr);
                let mut gpu;
                let f = match (a.segment, a.bus, a.device, a.function) {
                    (0, 0, 0, 0) => &mut self.bridge,
                    (0, 0, GPU_SLOT, 0) => {
                        gpu = lock(&self.gpu);
                        &mut *gpu
                    }
                    _ => return if d.dir { ones } else { d.data },
                };
                if d.dir {
                    return u64::from(f.config.read(a.offset as u8, d.size));
                }
                for o in f.config_write(a.offset as u8, d.size, d.data as u32) {
                    self.injector.send(o);
                }
                d.data
            }
            IoreqType::Copy => self.mmio(d),
            _ if d.dir && is_config_address => ioreq::read_lane(latch, lane, d.size),
            _ if d.dir => ones,
            _ => d.data,
        }
    }

    fn mmio(&mut self, d: &DecodedIoreq) -> u64 {
        let ones = ioreq::all_ones_response(d.size);
        let mut f = lock(&self.gpu);
        let off = d.addr.wrapping_sub(self.bar0);
        if off >= u64::from(pciconfig::BAR0_SIZE) || !f.config.decode_enabled().memory {
            return if d.dir { ones } else { d.data };
        }
        if d.dir {
            return f.mmio_read(off, d.size);
        }
        let before = f.common_cfg.device_status();
        for o in f.mmio_write(off, d.size, d.data) {
            self.injector.send(o);
        }
        let after = f.common_cfg.device_status();
        const DRIVER_OK: u8 = pciconfig::VIRTIO_STATUS_DRIVER_OK;
        if (pciconfig::BAR0_NOTIFY_CFG_OFFSET..pciconfig::BAR0_DEVICE_CFG_OFFSET).contains(&off) {
            let _ = self.work.send(Work::Kick);
        } else if before & DRIVER_OK == 0 && after & DRIVER_OK != 0 {
            let _ = self.work.send(Work::Start(f.common_cfg.layouts()));
        } else if before != 0 && after == 0 {
            // The driver may reuse its memory as soon as it sees status 0, so
            // the device thread has to let go first. Unlocked: that thread
            // takes this lock to raise interrupts.
            drop(f);
            let (tx, rx) = std::sync::mpsc::channel();
            let _ = self.work.send(Work::Reset(tx));
            let _ = rx.recv_timeout(Duration::from_secs(2));
        }
        d.data
    }
}

fn device_thread<D: Display>(
    mut gpu: Gpu<D>,
    mem: ForeignMem,
    injector: Injector,
    function: Arc<Mutex<PciFunction>>,
    work: Receiver<Work>,
    log: impl Fn(&str),
) {
    let mut queues: [Option<Queue>; 2] = [None, None];
    /// A configuration change, in place of a queue.
    const CONFIG: usize = usize::MAX;
    let interrupt = |q: usize| {
        let o = {
            let mut f = lock(&function);
            let vector = if q == CONFIG { f.common_cfg.config_vector() } else { f.common_cfg.queue_vector(q) };
            match vector.filter(|v| *v < pciconfig::MSIX_VECTOR_COUNT) {
                Some(v) if f.msix.enabled => f.msix.raise(v),
                _ => return,
            }
        };
        injector.send(o);
    };
    let beat = Duration::from_millis(200);
    let mut ticked = std::time::Instant::now();
    loop {
        // By the clock: a busy guest leaves no pause to time out in.
        if ticked.elapsed() >= beat {
            ticked = std::time::Instant::now();
            if let Some(screens) = gpu.display.tick() && gpu.set_screens(screens) {
                lock(&function).config_event(VIRTIO_GPU_EVENT_DISPLAY);
                interrupt(CONFIG);
            }
        }
        match work.recv_timeout(beat) {
            Ok(Work::Start(layouts)) => {
                for (q, l) in layouts.into_iter().enumerate().take(2) {
                    queues[q] = l.and_then(|l| Queue::new(&mem, l).map_err(|e| log(&format!("gpu: queue {q}: {e}"))).ok());
                }
                log(&format!("gpu: the guest's driver is up ({} queues)", queues.iter().flatten().count()));
            }
            Ok(Work::Kick) => {}
            Ok(Work::Reset(done)) => {
                queues = [None, None];
                gpu.reset();
                log("gpu: reset by the guest");
                let _ = done.send(());
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        // Until both are empty. The cursor goes first, and again after every
        // frame, so that the pointer never waits behind a run of them.
        loop {
            match serve_one(CURSOR_QUEUE, &mut queues, &mut gpu, &mem) {
                Ok(true) => { interrupt(CURSOR_QUEUE); continue; }
                Ok(false) => {}
                Err(e) => give_up(CURSOR_QUEUE, &mut queues, &function, &log, e),
            }
            match serve_one(CONTROL_QUEUE, &mut queues, &mut gpu, &mem) {
                Ok(true) => interrupt(CONTROL_QUEUE),
                Ok(false) => break,
                Err(e) => { give_up(CONTROL_QUEUE, &mut queues, &function, &log, e); break; }
            }
        }
    }
    // Mappings go before the handle they were made with.
    drop(queues);
    drop(gpu);
    drop(mem);
}

fn give_up(q: usize, queues: &mut [Option<Queue>; 2], f: &Mutex<PciFunction>, log: &impl Fn(&str), e: std::io::Error) {
    log(&format!("gpu: queue {q} stopped: {e}"));
    queues[q] = None;
    lock(f).common_cfg.set_needs_reset();
}

/// Answer one request. Ok(true) if there was one.
fn serve_one<D: Display>(q: usize, queues: &mut [Option<Queue>; 2], gpu: &mut Gpu<D>, mem: &ForeignMem) -> std::io::Result<bool> {
    let Some(queue) = queues[q].as_mut() else { return Ok(false) };
    let Some(chain) = queue.pop()? else { return Ok(false) };
    let req = chain.read_all(mem)?;
    let len = if q == CURSOR_QUEUE {
        gpu.cursor(&req);
        0
    } else {
        chain.write_all(mem, &gpu.control(mem, &req))?
    };
    queue.push(chain.head, len);
    Ok(true)
}

impl Drop for ForeignMem {
    fn drop(&mut self) {
        // SAFETY: opened in `open`, closed once.
        unsafe { sys::xenforeignmemory_close(self.fmem) };
    }
}

/// The virtio-gpu, attached to a guest that has not started yet.
pub struct Attached {
    server: Server,
    bar0: u32,
}

/// Register the device. See [`Server::attach`] for when to call this.
pub fn attach(domid: u32, log: &mut dyn FnMut(&str)) -> Result<Attached, String> {
    let bar0 = sys::HVM_BELOW_4G_MMIO_START;
    let mmio = [(u64::from(bar0), u64::from(pciconfig::BAR0_SIZE))];
    // SAFETY: this function's contract is that one's.
    let server = Server::attach(domid, GPU_SLOT, &mmio, "gpu", log)?;
    log(&format!("gpu: virtio-gpu attached to domain {domid} at PCI 00:0{GPU_SLOT}.0"));
    Ok(Attached { server, bar0 })
}

impl Attached {
    /// Serve until `quit` or the guest is gone. Its vCPUs depend on this
    /// running. `display` is made on the thread that will use it.
    pub fn run<D: Display>(
        self,
        screens: Vec<Screen>,
        display: impl FnOnce() -> Result<D, String> + Send + 'static,
        quit: impl Fn() -> bool,
        log: impl Fn(&str) + Clone + Send + 'static,
    ) -> Result<(), String> {
        let domid = self.server.domid;
        let function = Arc::new(Mutex::new(pciconfig::virtio_gpu_function(self.bar0, VIRTIO_GPU_F_EDID, &gpu::config(&screens))));
        let (tx, rx) = std::sync::mpsc::channel();
        let mut regs = Registers {
            bridge: pciconfig::host_bridge_function(),
            gpu: function.clone(),
            bar0: u64::from(self.bar0),
            injector: Injector::open(domid)?,
            work: tx,
        };
        let (mem, injector) = (ForeignMem::open(domid)?, Injector::open(domid)?);
        let device = {
            let log = log.clone();
            std::thread::spawn(move || {
                let display = display()?;
                device_thread(Gpu::new(screens, display), mem, injector, function, rx, log);
                Ok::<(), String>(())
            })
        };
        let result = self.server.serve(|| quit() || device.is_finished(), &log,
            |d, is_ca, lane, latch| regs.respond(d, is_ca, lane, latch));
        drop(regs); // ends the device thread, which gives the panel back
        match device.join() {
            Ok(r) => result.and(r),
            Err(_) => Err("the gpu device thread panicked".into()),
        }
    }
}
