//! `rotten-apple sound`: a guest's sound card. Its one output goes to
//! whatever dom0 finds best to play on: headphones once they are plugged in,
//! else the built-in speaker.

use crate::alsa::{Alsa, Pcm, Profile};
use rotten_apple_devmodel::sound::{Format, Speaker};
use rotten_apple_devmodel::soundserver;
use rotten_apple_presenter::metal::RealXenStore;
use rotten_apple_presenter::XenStore as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Sound kept in the card. More survives a busier dom0, and lags more.
const LATENCY: Duration = Duration::from_millis(60);

static QUIT: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    QUIT.store(true, Ordering::Relaxed);
}

fn log(l: &str) { println!("{l}"); }

/// Something to play on.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Output {
    card: u32,
    pcm: String,
    /// Its name in the card's profile, if the card has one.
    device: Option<String>,
    jack: Option<String>,
    hdmi: bool,
    usb: bool,
    priority: u32,
}

impl Output {
    /// Higher is better; none if nothing would be heard.
    fn score(&self, plugged: Option<bool>) -> Option<u32> {
        let base = match (&self.jack, plugged) {
            (Some(_), Some(false)) => return None,
            // Few monitors have speakers worth hearing, and many have none.
            _ if self.hdmi => 500,
            (Some(_), Some(true)) => 3000,
            (Some(_), None) => 1000,
            (None, _) if self.usb => 2500, // somebody plugged it in
            (None, _) => 2000,
        };
        Some(base + self.priority.min(499))
    }
}

/// A profile names outputs in its own private way.
fn public_name(pcm: &str) -> String {
    let p = pcm.strip_prefix("_ucm").and_then(|r| r.split_once('.')).map_or(pcm, |(_, r)| r);
    if p.starts_with("hw:") { format!("plug{p}") } else { p.into() }
}

struct Card { number: u32, id: String, profile: Option<(Profile, String)>, ready: bool }

fn proc_card(n: u32, f: &str) -> std::path::PathBuf {
    Path::new("/proc/asound").join(format!("card{n}")).join(f)
}

fn outputs(a: &'static Alsa, card: &Card) -> Vec<Output> {
    let (n, usb) = (card.number, proc_card(card.number, "usbid").exists());
    let mut found = Vec::new();
    if let Some((p, verb)) = &card.profile {
        for device in p.list(&format!("_devices/{verb}")) {
            let get = |k: &str| p.get(&format!("{k}/{device}/{verb}")).filter(|v| !v.is_empty());
            let Some(pcm) = get("PlaybackPCM") else { continue };
            found.push(Output {
                card: n, pcm: public_name(&pcm), jack: get("JackControl"), hdmi: device.starts_with("HDMI"), usb,
                priority: get("PlaybackPriority").and_then(|v| v.parse().ok()).unwrap_or(0), device: Some(device),
            });
        }
    }
    if !found.is_empty() { return found; }
    // No profile: the first device is the analogue one, and the driver itself
    // switches between headphones and speaker. HDMI outputs start at 3.
    let plain = |d: u32, jack: Option<String>| Output {
        card: n, pcm: format!("plughw:{n},{d}"), device: None, hdmi: jack.is_some(), jack, usb, priority: 0,
    };
    if proc_card(n, "pcm0p").exists() { found.push(plain(0, None)); }
    for d in 3..12 {
        let jack = format!("HDMI/DP,pcm={d} Jack");
        if proc_card(n, &format!("pcm{d}p")).exists() && a.jack(n, &jack).is_some() { found.push(plain(d, Some(jack))); }
    }
    found
}

/// Controls between a card's output and its sockets, by the names Linux
/// drivers use when no profile says which they are.
fn on_the_way_out(name: &str) -> bool {
    matches!(name, "Master" | "PCM" | "Front" | "Line Out" | "Desktop Speaker" | "Bass Speaker")
        || name.starts_with("Speaker") || name.starts_with("Headphone")
}

enum Playing {
    Card(Pcm),
    /// No card: swallow it as fast as one would play it.
    Nowhere { since: Instant, taken: u64 },
}

pub struct Alsas {
    alsa: Option<&'static Alsa>,
    cards: Vec<Card>,
    /// `/proc/asound/cards` as of the last look.
    listing: String,
    outputs: Vec<Output>,
    format: Option<Format>,
    playing: Option<(Playing, Option<Output>)>,
    stopped: Option<Instant>,
}

impl Alsas {
    fn new() -> Self {
        let alsa = Alsa::load().map_err(|e| log(&format!("sound: {e}; the guest's sound goes nowhere"))).ok();
        Alsas {
            alsa, cards: Vec::new(), listing: String::new(), outputs: Vec::new(), format: None, playing: None, stopped: None,
        }
    }

    fn look(&mut self) {
        let Some(a) = self.alsa else { return };
        let listing = std::fs::read_to_string("/proc/asound/cards").unwrap_or_default();
        if listing == self.listing { return; }
        self.listing = listing;
        let mut old = std::mem::take(&mut self.cards);
        for number in 0..32 {
            let Ok(id) = std::fs::read_to_string(proc_card(number, "id")) else { continue };
            if let Some(i) = old.iter().position(|c| c.number == number && c.id == id) {
                self.cards.push(old.swap_remove(i));
                continue;
            }
            let profile = a.profile(number).and_then(|p| {
                let verbs = p.list("_verbs");
                let verb = verbs.iter().find(|v| *v == "HiFi").or(verbs.first())?.clone();
                Some((p, verb))
            });
            self.cards.push(Card { number, id, profile, ready: false });
        }
        self.outputs = self.cards.iter().flat_map(|c| outputs(a, c)).collect();
        for o in &self.outputs { log(&format!("sound: found {o:?}")); }
    }

    fn best(&self) -> Option<Output> {
        let a = self.alsa?;
        let score = |o: &Output| o.score(o.jack.as_ref().and_then(|j| a.jack(o.card, j)));
        // The first of equals: `max_by_key` would take the last.
        self.outputs.iter().rev().filter_map(|o| Some((score(o)?, o))).max_by_key(|(s, _)| *s).map(|(_, o)| o.clone())
    }

    /// Set the card's mixer so that `o` can be heard.
    fn prepare(&mut self, o: &Output) {
        let (Some(a), Some(card)) = (self.alsa, self.cards.iter_mut().find(|c| c.number == o.card)) else { return };
        let warn = |r: Result<(), String>| if let Err(e) = r { log(&format!("sound: {}: {e}", card.id.trim())) };
        match (&card.profile, &o.device) {
            (Some((p, verb)), Some(device)) => {
                if !card.ready {
                    let _ = p.set("_boot", None); // not every profile has this
                    warn(p.set("_verb", Some(verb)));
                }
                for d in p.list("_enadevs") { if d != *device { warn(p.set("_disdev", Some(&d))); } }
                warn(p.set("_enadev", Some(device)));
                let names: Vec<String> = ["PlaybackMixerElem", "PlaybackMasterElem"].iter()
                    .filter_map(|k| p.get(&format!("{k}/{device}/{verb}"))).collect();
                if !names.is_empty() { a.unmute(o.card, |n| names.iter().any(|w| w == n)); }
            }
            _ if !card.ready => a.unmute(o.card, on_the_way_out),
            _ => {}
        }
        card.ready = true;
    }

    /// Begin on the best output there is now.
    fn begin(&mut self, f: Format) {
        // Close first: many outputs can be open only once.
        self.playing = None;
        let to = self.best();
        if let (Some(a), Some(o)) = (self.alsa, &to) {
            self.prepare(o);
            match a.open(&o.pcm, f.rate, f.channels, f.sample, LATENCY.as_micros() as u32) {
                Ok(p) => {
                    log(&format!("sound: {} Hz to {} ({})", f.rate, o.pcm, o.device.as_deref().unwrap_or("no profile")));
                    self.playing = Some((Playing::Card(p), to));
                    return;
                }
                Err(e) => log(&format!("sound: {e}")),
            }
        }
        self.playing = Some((Playing::Nowhere { since: Instant::now(), taken: 0 }, to));
    }
}

impl Speaker for Alsas {
    fn open(&mut self, f: Format) {
        self.stopped = None;
        self.format = Some(f);
        self.look();
        self.begin(f);
    }

    fn write(&mut self, data: &[u8]) -> usize {
        let (Some(f), Some((playing, _))) = (self.format, &mut self.playing) else { return data.len() };
        match playing {
            Playing::Card(p) => match p.write(data, f.frame()) {
                Ok(n) => n * f.frame(),
                Err(e) => {
                    log(&format!("sound: {e}"));
                    *playing = Playing::Nowhere { since: Instant::now(), taken: 0 };
                    0
                }
            },
            Playing::Nowhere { since, taken } => {
                let due = (since.elapsed() + LATENCY).as_micros() * u128::from(f.rate) / 1_000_000;
                let n = (due as u64).saturating_sub(*taken).min((data.len() / f.frame()) as u64);
                *taken += n;
                n as usize * f.frame()
            }
        }
    }

    fn waiting(&mut self) -> usize {
        match (self.format, &mut self.playing) {
            (Some(f), Some((Playing::Card(p), _))) => p.delay() * f.frame(),
            _ => 0,
        }
    }

    fn stop(&mut self) {
        if let Some((Playing::Card(p), _)) = &mut self.playing {
            p.finish();
            if p.gaps > 0 { log(&format!("sound: ran dry {} times", p.gaps)); }
        }
        self.stopped = Some(Instant::now());
    }

    fn tick(&mut self) {
        if let Some(t) = self.stopped {
            // Long since heard. A closed card can go to sleep.
            if t.elapsed() > Duration::from_secs(2) { self.playing = None; self.stopped = None; self.format = None; }
            return;
        }
        let Some(f) = self.format else { return };
        // Headphones went in or out, or a card came or went.
        self.look();
        let best = self.best();
        let Some((playing, on)) = &self.playing else { return };
        if *on != best || (matches!(playing, Playing::Nowhere { .. }) && best.is_some()) { self.begin(f); }
    }
}

/// Say what there is to play on, touching nothing.
pub fn list() -> Result<(), String> {
    Alsa::load()?;
    let mut s = Alsas::new();
    s.look();
    println!("best now: {:?}", s.best());
    Ok(())
}

pub fn run(domid: u32) -> Result<(), String> {
    for s in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: the handler only stores to an atomic.
        unsafe { libc::signal(s, on_signal as *const () as libc::sighandler_t) };
    }
    let attached = soundserver::attach(domid, &mut log)?;
    let node = format!("/local/domain/{domid}/{}", rotten_apple_cockpit::SOUND_READY_NODE);
    RealXenStore::open().and_then(|mut xs| xs.write(&node, "1")).map_err(|e| e.0)?;
    attached.run(Alsas::new, || QUIT.load(Ordering::Relaxed), log)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn output(name: &str, jack: bool, usb: bool, priority: u32) -> Output {
        Output {
            card: 0, pcm: String::new(), device: Some(name.into()), jack: jack.then(|| "Jack".into()),
            hdmi: name.starts_with("HDMI"), usb, priority,
        }
    }

    #[test]
    fn headphones_win_and_monitors_come_last() {
        let speaker = output("Speaker", false, false, 100).score(None);
        assert!(output("Headphones", true, false, 200).score(Some(true)) > speaker);
        assert_eq!(output("Headphones", true, false, 200).score(Some(false)), None);
        assert!(output("Headset", false, true, 0).score(None) > speaker);
        assert!(output("HDMI1", true, false, 900).score(Some(true)) < speaker);
        assert!(output("HDMI1", true, false, 900).score(Some(true)).is_some(), "better than nothing");
    }

    #[test]
    fn a_profiles_private_names_are_made_public() {
        assert_eq!(public_name("_ucm0001.hw:sofsoundwire,2"), "plughw:sofsoundwire,2");
        assert_eq!(public_name("hw:Dock"), "plughw:Dock");
        assert_eq!(public_name("sysdefault:1"), "sysdefault:1");
    }

    #[test]
    fn without_a_card_sound_still_takes_its_time() {
        let mut s = Alsas { alsa: None, cards: vec![], listing: String::new(), outputs: vec![], format: None, playing: None, stopped: None };
        s.open(Format { rate: 48000, channels: 2, sample: 2 });
        let second = vec![0; 48000 * 4];
        let first = s.write(&second);
        assert!((48 * 60 * 4..48 * 500 * 4).contains(&first), "{first}");
        assert!(s.write(&second) < second.len() / 2);
    }
}
