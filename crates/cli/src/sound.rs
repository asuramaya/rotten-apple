//! `rotten-apple sound`: a guest's sound card. Its one output goes to
//! whatever dom0 finds best to play on: headphones once they are plugged in,
//! else the built-in speaker. Its input comes from the best microphone by the
//! same rules, which is open only while the guest records.

use crate::alsa::{Alsa, Pcm, Profile};
use rotten_apple_devmodel::sound::{Audio, Format, Way};
use rotten_apple_devmodel::soundserver;
use rotten_apple_presenter::metal::RealXenStore;
use rotten_apple_presenter::XenStore as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Sound kept in the card. More survives a busier dom0, and lags more.
const LATENCY: Duration = Duration::from_millis(60);
/// Room for what is recorded. It is fetched at once, so more costs nothing.
const RECORD_ROOM: Duration = Duration::from_millis(250);

/// A card that takes or gives nothing for this long is stuck. The guest's
/// programs would soon give up on it.
const STUCK: Duration = Duration::from_millis(700);

static QUIT: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    QUIT.store(true, Ordering::Relaxed);
}

fn log(l: &str) { println!("{l}"); }

/// Something to play on or to record from.
#[derive(Debug, Clone, PartialEq, Eq)]
struct End {
    way: Way,
    card: u32,
    pcm: String,
    /// Its name in the card's profile, if the card has one.
    device: Option<String>,
    jack: Option<String>,
    hdmi: bool,
    usb: bool,
    priority: u32,
}

impl End {
    /// Higher is better; none if there would be only silence.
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

fn ends(a: &'static Alsa, card: &Card) -> Vec<End> {
    let (n, usb) = (card.number, proc_card(card.number, "usbid").exists());
    let mut found = Vec::new();
    if let Some((p, verb)) = &card.profile {
        for device in p.list(&format!("_devices/{verb}")) { for way in [Way::Play, Way::Record] {
            let word = match way { Way::Play => "Playback", Way::Record => "Capture" };
            let get = |k: &str| p.get(&format!("{k}/{device}/{verb}")).filter(|v| !v.is_empty());
            let Some(pcm) = get(&format!("{word}PCM")) else { continue };
            found.push(End {
                way, card: n, pcm: public_name(&pcm), jack: get("JackControl"), hdmi: device.starts_with("HDMI"), usb,
                priority: get(&format!("{word}Priority")).and_then(|v| v.parse().ok()).unwrap_or(0), device: Some(device.clone()),
            });
        } }
    }
    if !found.is_empty() { return found; }
    // No profile: the first device is the analogue one, and the driver itself
    // switches between headphones and speaker. HDMI outputs start at 3.
    let plain = |way, d: u32, jack: Option<String>| End {
        way, card: n, pcm: format!("plughw:{n},{d}"), device: None, hdmi: jack.is_some(), jack, usb, priority: 0,
    };
    if proc_card(n, "pcm0p").exists() { found.push(plain(Way::Play, 0, None)); }
    if proc_card(n, "pcm0c").exists() { found.push(plain(Way::Record, 0, None)); }
    for d in 3..12 {
        let jack = format!("HDMI/DP,pcm={d} Jack");
        if proc_card(n, &format!("pcm{d}p")).exists() && a.jack(n, &jack).is_some() { found.push(plain(Way::Play, d, Some(jack))); }
    }
    found
}

/// Controls between a card and its sockets, by the names Linux
/// drivers use when no profile says which they are.
fn on_the_way(way: Way, name: &str) -> bool {
    if way == Way::Record { return matches!(name, "Capture" | "Mic" | "Headset") || name.starts_with("Digital"); }
    matches!(name, "Master" | "PCM" | "Front" | "Line Out" | "Desktop Speaker" | "Bass Speaker")
        || name.starts_with("Speaker") || name.starts_with("Headphone")
}

enum Going {
    Card(Pcm),
    /// No card: as fast as one would, swallow sound or give silence.
    Nowhere { since: Instant, frames: u64 },
}

fn nowhere() -> Going { Going::Nowhere { since: Instant::now(), frames: 0 } }

/// Frames such a card would have moved by now, but at most `room`.
fn due(since: Instant, frames: &mut u64, f: Format, ahead: Duration, room: usize) -> usize {
    let all = (since.elapsed() + ahead).as_micros() * u128::from(f.rate) / 1_000_000;
    let n = (all as u64).saturating_sub(*frames).min(room as u64);
    *frames += n;
    n as usize
}

/// One direction, between its start and its end.
struct Line { format: Format, going: Going, end: Option<End>, stopped: Option<Instant>, asked: Instant, moved: Instant }

struct Cards {
    alsa: Option<&'static Alsa>,
    cards: Vec<Card>,
    /// `/proc/asound/cards` as of the last look.
    listing: String,
    ends: Vec<End>,
    /// By [`Way`].
    lines: [Option<Line>; 2],
    /// Why something did not open. Tried every second, said once.
    trouble: String,
}

impl Cards {
    fn new() -> Self {
        let alsa = Alsa::load().map_err(|e| log(&format!("sound: {e}; the guest hears and records nothing"))).ok();
        Cards { alsa, cards: Vec::new(), listing: String::new(), ends: Vec::new(), lines: [None, None], trouble: String::new() }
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
        self.ends = self.cards.iter().flat_map(|c| ends(a, c)).collect();
        for o in &self.ends { log(&format!("sound: found {o:?}")); }
    }

    fn best(&self, way: Way) -> Option<End> {
        let a = self.alsa?;
        let score = |o: &End| o.score(o.jack.as_ref().and_then(|j| a.jack(o.card, j)));
        // The first of equals: `max_by_key` would take the last.
        self.ends.iter().rev().filter(|o| o.way == way).filter_map(|o| Some((score(o)?, o))).max_by_key(|(s, _)| *s).map(|(_, o)| o.clone())
    }

    /// Set the card's mixer so that sound gets to or from `o`.
    fn prepare(&mut self, o: &End) {
        let (Some(a), Some(card)) = (self.alsa, self.cards.iter_mut().find(|c| c.number == o.card)) else { return };
        let warn = |r: Result<(), String>| if let Err(e) = r { log(&format!("sound: {}: {e}", card.id.trim())) };
        match (&card.profile, &o.device) {
            (Some((p, verb)), Some(device)) => {
                if !card.ready {
                    let _ = p.set("_boot", None); // not every profile has this
                    warn(p.set("_verb", Some(verb)));
                }
                // Leave the other direction alone: it may be running.
                let rival = |d: &String| d != device
                    && self.ends.iter().any(|e| e.card == o.card && e.way == o.way && e.device.as_ref() == Some(d))
                    && !self.lines.iter().flatten().any(|l| l.end.as_ref().is_some_and(|e| e.card == o.card && e.device.as_ref() == Some(d)));
                for d in p.list("_enadevs").iter().filter(|d| rival(d)) { warn(p.set("_disdev", Some(d))); }
                warn(p.set("_enadev", Some(device)));
                let names: Vec<String> = match o.way {
                    Way::Play => ["PlaybackMixerElem", "PlaybackMasterElem"],
                    Way::Record => ["CaptureMixerElem", "CaptureMasterElem"],
                }.iter()
                    .filter_map(|k| p.get(&format!("{k}/{device}/{verb}"))).collect();
                if !names.is_empty() { a.unmute(o.card, o.way == Way::Record, |n| names.iter().any(|w| w == n)); }
            }
            _ => a.unmute(o.card, o.way == Way::Record, |n| on_the_way(o.way, n)),
        }
        card.ready = true;
    }

    /// Asked to move sound that has not moved for long: start over.
    fn unstick(&mut self, way: Way) {
        let Some(l) = &self.lines[way as usize] else { return };
        // Nothing asked of it for a while is not the card's fault.
        let (format, stuck) = (l.format, l.asked.elapsed() < STUCK / 2 && l.moved.elapsed() > STUCK);
        let idle = l.asked.elapsed() >= STUCK / 2;
        if stuck {
            log(&format!("sound: {way:?} is stuck, starting it again"));
            self.begin(way, format);
        }
        if let Some(l) = &mut self.lines[way as usize] {
            if idle { l.moved = Instant::now(); }
            l.asked = Instant::now();
        }
    }

    /// Begin on the best there is now.
    fn begin(&mut self, way: Way, format: Format) {
        // Close first: many devices can be open only once.
        self.lines[way as usize] = None;
        let end = self.best(way);
        let mut going = nowhere();
        if let (Some(a), Some(o)) = (self.alsa, &end) {
            self.prepare(o);
            let (record, room) = match way { Way::Play => (false, LATENCY), Way::Record => (true, RECORD_ROOM) };
            match a.open(&o.pcm, record, format.rate, format.channels, format.sample, room.as_micros() as u32) {
                Ok(p) => {
                    log(&format!("sound: {way:?} at {} Hz on {} ({})", format.rate, o.pcm, o.device.as_deref().unwrap_or("no profile")));
                    going = Going::Card(p);
                }
                Err(e) if e != self.trouble => {
                    log(&format!("sound: {e}"));
                    self.trouble = e;
                }
                Err(_) => {}
            }
        }
        self.lines[way as usize] = Some(Line { format, going, end, stopped: None, asked: Instant::now(), moved: Instant::now() });
    }
}

impl Audio for Cards {
    fn open(&mut self, way: Way, f: Format) {
        self.look();
        self.begin(way, f);
    }

    fn write(&mut self, data: &[u8]) -> usize {
        self.unstick(Way::Play);
        let Some(Line { format: f, going, moved, .. }) = &mut self.lines[Way::Play as usize] else { return data.len() };
        let frame = f.frame();
        let n = match going {
            Going::Card(p) => p.write(data, frame).unwrap_or_else(|e| {
                log(&format!("sound: {e}"));
                *going = nowhere();
                0
            }),
            Going::Nowhere { since, frames } => due(*since, frames, *f, LATENCY, data.len() / frame),
        };
        if n > 0 { *moved = Instant::now(); }
        n * frame
    }

    fn waiting(&mut self) -> usize {
        match &mut self.lines[Way::Play as usize] {
            Some(Line { format, going: Going::Card(p), .. }) => p.delay() * format.frame(),
            _ => 0,
        }
    }

    fn read(&mut self, data: &mut [u8]) -> usize {
        self.unstick(Way::Record);
        let Some(Line { format: f, going, moved, .. }) = &mut self.lines[Way::Record as usize] else { return 0 };
        let frame = f.frame();
        let n = match going {
            Going::Card(p) => p.read(data, frame).unwrap_or_else(|e| {
                log(&format!("sound: {e}"));
                *going = nowhere();
                0
            }),
            Going::Nowhere { since, frames } => {
                let n = due(*since, frames, *f, Duration::ZERO, data.len() / frame);
                data[..n * frame].fill(0);
                n
            }
        };
        if n > 0 { *moved = Instant::now(); }
        n * frame
    }

    fn stop(&mut self, way: Way) {
        let line = &mut self.lines[way as usize];
        if let Some(Line { going: Going::Card(p), stopped, .. }) = line {
            if p.gaps > 0 { log(&format!("sound: {way:?} had {} gaps", p.gaps)); }
            if way == Way::Play {
                p.finish();
                *stopped = Some(Instant::now());
                return;
            }
        }
        // A microphone must not listen a moment longer.
        if line.take().is_some() && way == Way::Record { log("sound: stopped recording"); }
    }

    fn tick(&mut self) {
        for way in [Way::Play, Way::Record] {
            let Some(line) = &self.lines[way as usize] else { continue };
            if let Some(t) = line.stopped {
                // Long since heard. A closed card can go to sleep.
                if t.elapsed() > Duration::from_secs(2) { self.lines[way as usize] = None; }
                continue;
            }
            // Something was plugged in or out.
            let f = line.format;
            self.look();
            let best = self.best(way);
            let Some(line) = &self.lines[way as usize] else { continue };
            if line.end != best || (matches!(line.going, Going::Nowhere { .. }) && best.is_some()) { self.begin(way, f); }
        }
    }
}

/// Say what there is to play on and record from, touching nothing.
pub fn list() -> Result<(), String> {
    Alsa::load()?;
    let mut s = Cards::new();
    s.look();
    for way in [Way::Play, Way::Record] { println!("best to {way:?} now: {:?}", s.best(way)); }
    Ok(())
}

pub fn run(domid: u32) -> Result<(), String> {
    for s in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: the handler only stores to an atomic.
        unsafe { libc::signal(s, on_signal as *const () as libc::sighandler_t) };
    }
    // Sound cannot wait for its turn, and dom0 has one CPU for everything. The
    // threads to come inherit this; the kernel keeps some time for the others.
    // SAFETY: plain data.
    let rc = unsafe { libc::sched_setscheduler(0, libc::SCHED_RR, &libc::sched_param { sched_priority: 5 }) };
    if rc != 0 { log(&format!("sound: no priority over others: {}", std::io::Error::last_os_error())); }
    let attached = soundserver::attach(domid, &mut log)?;
    let node = format!("/local/domain/{domid}/{}", rotten_apple_cockpit::SOUND_READY_NODE);
    RealXenStore::open().and_then(|mut xs| xs.write(&node, "1")).map_err(|e| e.0)?;
    attached.run(Cards::new, || QUIT.load(Ordering::Relaxed), log)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn output(name: &str, jack: bool, usb: bool, priority: u32) -> End {
        End {
            way: Way::Play, card: 0, pcm: String::new(), device: Some(name.into()), jack: jack.then(|| "Jack".into()),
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
        let mut s = Cards { alsa: None, cards: vec![], listing: String::new(), ends: vec![], lines: [None, None], trouble: String::new() };
        s.open(Way::Play, Format { rate: 48000, channels: 2, sample: 2 });
        let second = vec![0; 48000 * 4];
        let first = s.write(&second);
        assert!((48 * 60 * 4..48 * 500 * 4).contains(&first), "{first}");
        assert!(s.write(&second) < second.len() / 2);

        s.open(Way::Record, Format { rate: 48000, channels: 2, sample: 2 });
        let mut took = vec![7; 48000 * 4];
        std::thread::sleep(Duration::from_millis(20));
        let n = s.read(&mut took);
        assert!((48 * 20 * 4..48 * 500 * 4).contains(&n), "{n}");
        assert!(took[..n].iter().all(|b| *b == 0) && took[n] == 7);
        s.stop(Way::Record);
        assert_eq!(s.read(&mut took), 0);
    }

    #[test]
    fn a_stuck_card_is_started_again_but_not_an_idle_one() {
        let ago = |ms| Instant::now() - Duration::from_millis(ms);
        let started = |asked, moved| {
            let mut s = Cards { alsa: None, cards: vec![], listing: String::new(), ends: vec![], lines: [None, None], trouble: String::new() };
            let format = Format { rate: 48000, channels: 2, sample: 2 };
            let old = ago(5000);
            let going = Going::Nowhere { since: old, frames: 0 };
            s.lines[0] = Some(Line { format, going, end: None, stopped: None, asked: ago(asked), moved: ago(moved) });
            s.unstick(Way::Play);
            matches!(s.lines[0], Some(Line { going: Going::Nowhere { since, .. }, .. }) if since != old)
        };
        assert!(started(8, 900));
        assert!(!started(8, 100));
        assert!(!started(3000, 3000), "nobody asked");
    }
}
