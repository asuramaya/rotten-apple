//! Serve one virtio-gpu to a guest. The device thread, which owns the
//! [`Display`], is here; the rest is [`crate::virtiopci`].

use crate::gpu::{self, Display, Gpu, Screen, VIRTIO_GPU_F_EDID};
use crate::pciconfig;
use crate::virtiopci::{self, Device, Work};
use std::sync::mpsc::RecvTimeoutError;
use std::time::{Duration, Instant};

const VIRTIO_GPU_EVENT_DISPLAY: u8 = 1;
const CONTROL_QUEUE: usize = 0;
const CURSOR_QUEUE: usize = 1;
const GPU_SLOT: u8 = 1;

fn device_thread<D: Display>(mut gpu: Gpu<D>, mut dev: Device, log: impl Fn(&str)) {
    let beat = Duration::from_millis(200);
    let mut ticked = Instant::now();
    loop {
        // By the clock: a busy guest leaves no pause to time out in.
        if ticked.elapsed() >= beat {
            ticked = Instant::now();
            if let Some(screens) = gpu.display.tick() && gpu.set_screens(screens) {
                dev.config_event(VIRTIO_GPU_EVENT_DISPLAY);
            }
        }
        match dev.work.recv_timeout(beat) {
            Ok(Work::Start(layouts)) => dev.start(layouts, &log),
            Ok(Work::Kick) => {}
            Ok(Work::Reset(done)) => {
                dev.queues.clear();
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
            match serve_one(CURSOR_QUEUE, &mut dev, &mut gpu) {
                Ok(true) => { dev.interrupt(CURSOR_QUEUE); continue; }
                Ok(false) => {}
                Err(e) => dev.give_up(CURSOR_QUEUE, &e, &log),
            }
            match serve_one(CONTROL_QUEUE, &mut dev, &mut gpu) {
                Ok(true) => dev.interrupt(CONTROL_QUEUE),
                Ok(false) => break,
                Err(e) => { dev.give_up(CONTROL_QUEUE, &e, &log); break; }
            }
        }
    }
    // The guest's pictures are mappings too, so they go before `dev`.
    drop(gpu);
}

/// Answer one request. Ok(true) if there was one.
fn serve_one<D: Display>(q: usize, dev: &mut Device, gpu: &mut Gpu<D>) -> std::io::Result<bool> {
    let Some(Some(queue)) = dev.queues.get_mut(q) else { return Ok(false) };
    let Some(chain) = queue.pop()? else { return Ok(false) };
    let req = chain.read_all(&dev.mem)?;
    let len = if q == CURSOR_QUEUE {
        gpu.cursor(&req);
        0
    } else {
        chain.write_all(&dev.mem, &gpu.control(&dev.mem, &req))?
    };
    queue.push(chain.head, len);
    Ok(true)
}

/// The virtio-gpu, attached to a guest that has not started yet.
pub struct Attached(virtiopci::Attached);

/// Call this while the guest is still paused, before starting any thread.
pub fn attach(domid: u32, log: &mut dyn FnMut(&str)) -> Result<Attached, String> {
    virtiopci::attach(domid, GPU_SLOT, 0, "gpu", log).map(Attached)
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
        let function = pciconfig::virtio_gpu_function(self.0.bar0, VIRTIO_GPU_F_EDID, &gpu::config(&screens));
        let device_log = log.clone();
        self.0.run(function, move |dev| {
            device_thread(Gpu::new(screens, display()?), dev, device_log);
            Ok(())
        }, quit, log)
    }
}
