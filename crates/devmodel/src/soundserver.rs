//! Serve one virtio-snd to a guest. The device thread, which owns the
//! [`Audio`], is here; the rest is [`crate::virtiopci`].

use crate::pciconfig;
use crate::sound::{self, Audio, Done, Sound, Way};
use crate::virtiopci::{self, Device, Work};
use std::sync::mpsc::RecvTimeoutError;
use std::time::{Duration, Instant};

const CONTROL_QUEUE: usize = 0;
const LATE: Duration = Duration::from_millis(200);
/// Above the slots for real PCI functions, 2 to 6.
const SOUND_SLOT: u8 = 7;

fn device_thread<A: Audio>(mut sound: Sound<A>, mut dev: Device, log: impl Fn(&str)) {
    let mut ticked = Instant::now();
    let mut woke = ticked;
    loop {
        if ticked.elapsed() >= Duration::from_secs(1) {
            ticked = Instant::now();
            sound.audio.tick();
        }
        // While it plays, come back well before a buffer runs dry or over.
        let wait = if sound.busy() { Duration::from_millis(8) } else { Duration::from_millis(500) };
        // Linux gives up on a sound card that stands still for half a second
        // or so. When that happens, say whose fault it was.
        let (busy, before) = (sound.busy(), Instant::now());
        if busy && before - woke > LATE { log(&format!("sound: held up for {} ms by the card or its files", (before - woke).as_millis())); }
        let got = dev.work.recv_timeout(wait);
        woke = Instant::now();
        if busy && woke - before > LATE { log(&format!("sound: dom0 did not run us for {} ms", (woke - before).as_millis())); }
        match got {
            Ok(Work::Start(layouts)) => dev.start(layouts, &log),
            Ok(Work::Kick) | Err(RecvTimeoutError::Timeout) => {}
            Ok(Work::Reset(done)) => {
                dev.queues.clear();
                sound.reset();
                log("sound: reset by the guest");
                let _ = done.send(());
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
        // The driver sends periods before the request to start them.
        for way in [Way::Play, Way::Record] { periods(&mut sound, &mut dev, way, &log); }
        if let Err(e) = control(&mut sound, &mut dev) { dev.give_up(CONTROL_QUEUE, &e, &log); }
        for way in [Way::Play, Way::Record] { periods(&mut sound, &mut dev, way, &log); }
    }
}

fn queue_of(way: Way) -> usize {
    match way { Way::Play => 2, Way::Record => 3 }
}

fn periods<A: Audio>(sound: &mut Sound<A>, dev: &mut Device, way: Way, log: &impl Fn(&str)) {
    let mut serve = || {
        let Some(Some(queue)) = dev.queues.get_mut(queue_of(way)) else { return Ok(()) };
        while let Some(chain) = queue.pop()? { sound.period(way, chain); }
        let done = sound.pump(way, &dev.mem)?;
        give(dev, way, done);
        Ok(())
    };
    let served: std::io::Result<()> = serve();
    if let Err(e) = served { dev.give_up(queue_of(way), &e, log); }
}

fn give(dev: &mut Device, way: Way, done: Vec<Done>) {
    if done.is_empty() { return; }
    if let Some(Some(queue)) = dev.queues.get_mut(queue_of(way)) {
        for (head, len) in done { queue.push(head, len); }
        dev.interrupt(queue_of(way));
    }
}

fn control<A: Audio>(sound: &mut Sound<A>, dev: &mut Device) -> std::io::Result<()> {
    loop {
        let Some(Some(queue)) = dev.queues.get_mut(CONTROL_QUEUE) else { return Ok(()) };
        let Some(chain) = queue.pop()? else { return Ok(()) };
        let req = chain.read_all(&dev.mem)?;
        let (reply, back) = sound.control(&dev.mem, &req);
        let len = chain.write_all(&dev.mem, &reply)?;
        if let Some((way, done)) = back { give(dev, way, done); }
        if let Some(Some(queue)) = dev.queues.get_mut(CONTROL_QUEUE) { queue.push(chain.head, len); }
        dev.interrupt(CONTROL_QUEUE);
    }
}

/// The sound card, attached to a guest that has not started yet.
pub struct Attached(virtiopci::Attached);

/// Call this while the guest is still paused, before starting any thread.
pub fn attach(domid: u32, log: &mut dyn FnMut(&str)) -> Result<Attached, String> {
    virtiopci::attach(domid, SOUND_SLOT, 1 << 20, "sound", log).map(Attached)
}

impl Attached {
    /// Serve until `quit` or the guest is gone. `audio` is made on the
    /// thread that will use it.
    pub fn run<A: Audio>(
        self,
        audio: impl FnOnce() -> A + Send + 'static,
        quit: impl Fn() -> bool,
        log: impl Fn(&str) + Clone + Send + 'static,
    ) -> Result<(), String> {
        let function = pciconfig::virtio_sound_function(self.0.bar0, &sound::config());
        let device_log = log.clone();
        self.0.run(function, move |dev| {
            device_thread(Sound::new(audio()), dev, device_log);
            Ok(())
        }, quit, log)
    }
}
