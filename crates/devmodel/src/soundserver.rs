//! Serve one virtio-snd to a guest. The device thread, which owns the
//! [`Speaker`], is here; the rest is [`crate::virtiopci`].

use crate::pciconfig;
use crate::sound::{self, Sound, Speaker};
use crate::virtiopci::{self, Device, Work};
use std::sync::mpsc::RecvTimeoutError;
use std::time::{Duration, Instant};

const CONTROL_QUEUE: usize = 0;
const PLAY_QUEUE: usize = 2;
/// Above the slots for real PCI functions, 2 to 6.
const SOUND_SLOT: u8 = 7;

fn device_thread<S: Speaker>(mut sound: Sound<S>, mut dev: Device, log: impl Fn(&str)) {
    let mut ticked = Instant::now();
    loop {
        if ticked.elapsed() >= Duration::from_secs(1) {
            ticked = Instant::now();
            sound.speaker.tick();
        }
        // While it plays, come back well before the speaker runs dry.
        let wait = if sound.busy() { Duration::from_millis(8) } else { Duration::from_millis(500) };
        match dev.work.recv_timeout(wait) {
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
        for (q, serve) in [(PLAY_QUEUE, play as fn(&mut _, &mut _) -> _), (CONTROL_QUEUE, control), (PLAY_QUEUE, play)] {
            if let Err(e) = serve(&mut sound, &mut dev) { dev.give_up(q, &e, &log); }
        }
    }
}

fn play<S: Speaker>(sound: &mut Sound<S>, dev: &mut Device) -> std::io::Result<()> {
    let Some(Some(queue)) = dev.queues.get_mut(PLAY_QUEUE) else { return Ok(()) };
    while let Some(chain) = queue.pop()? { sound.play(chain); }
    let done = sound.pump(&dev.mem)?;
    if !done.is_empty() {
        for c in done { queue.push(c.head, 8); }
        dev.interrupt(PLAY_QUEUE);
    }
    Ok(())
}

fn control<S: Speaker>(sound: &mut Sound<S>, dev: &mut Device) -> std::io::Result<()> {
    loop {
        let Some(Some(queue)) = dev.queues.get_mut(CONTROL_QUEUE) else { return Ok(()) };
        let Some(chain) = queue.pop()? else { return Ok(()) };
        let req = chain.read_all(&dev.mem)?;
        let (reply, back) = sound.control(&dev.mem, &req);
        let len = chain.write_all(&dev.mem, &reply)?;
        if !back.is_empty() && let Some(Some(played)) = dev.queues.get_mut(PLAY_QUEUE) {
            for c in back { played.push(c.head, 8); }
            dev.interrupt(PLAY_QUEUE);
        }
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
    /// Serve until `quit` or the guest is gone. `speaker` is made on the
    /// thread that will use it.
    pub fn run<S: Speaker>(
        self,
        speaker: impl FnOnce() -> S + Send + 'static,
        quit: impl Fn() -> bool,
        log: impl Fn(&str) + Clone + Send + 'static,
    ) -> Result<(), String> {
        let function = pciconfig::virtio_sound_function(self.0.bar0, &sound::config());
        let device_log = log.clone();
        self.0.run(function, move |dev| {
            device_thread(Sound::new(speaker()), dev, device_log);
            Ok(())
        }, quit, log)
    }
}
