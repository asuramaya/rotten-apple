//! The presenter's virtio-gpu half: the guest's screen on the panel, through
//! the same [`PanelSink`] (possession, escape chord, VT rules) as displif.

use rotten_apple_devmodel::gpu::{Display, Frame, Rect, Screen};
use rotten_apple_devmodel::gpuserver::{attach, Attached};
use rotten_apple_presenter::displif_backend::{PanelSink, Sink as _};
use rotten_apple_presenter::kms::{panels, Monitors, Panel, Region};
use rotten_apple_orchestratord::manage::Grants;
use rotten_apple_presenter::metal::RealXenStore;
use rotten_apple_presenter::note::Font;
use rotten_apple_presenter::XenStore as _;
use rotten_apple_usb::{Answer, Loans, Watch};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The question about a new USB device, between the thread that shows it and
/// the one that has the keyboard.
#[derive(Default)]
pub struct Question { asked: Option<Instant>, answer: Option<Answer> }
pub type Shared = Arc<Mutex<Question>>;

/// Ctrl+Alt with Y, N or A, while there is a question.
pub fn tap(q: &Shared, key: u16) -> bool {
    let a = match key { 21 => Answer::Yes, 49 => Answer::No, 30 => Answer::Always, _ => return false };
    let mut q = q.lock().unwrap_or_else(|e| e.into_inner());
    // Who answers must have had time to read this question, not the last one.
    let Some(t) = q.asked else { return false };
    if t.elapsed() >= Duration::from_millis(700) { (q.asked, q.answer) = (None, Some(a)); }
    true
}

/// New USB devices, and guests that want to manage the machine, while this
/// guest has the panel.
struct Questions { name: String, watch: Watch, grants: Grants, guest: Option<(String, Instant)>, question: Shared, shown: Option<[String; 2]>, looked: Instant, font: Option<Option<Font>> }

impl Questions {
    fn tick(&mut self, sink: &mut PanelSink, size: (u32, u32)) {
        let answer = {
            let mut q = self.question.lock().unwrap_or_else(|e| e.into_inner());
            q.answer.take()
        };
        let answered = answer.is_some();
        if let Some(a) = answer {
            if let Some((name, _)) = self.guest.take() {
                let yes = !matches!(a, Answer::No);
                let r = self.grants.answer(&name, yes);
                log(&format!("manage: {name} {}: {r:?}", if yes { "may" } else { "may not" }));
            } else if let Some(said) = self.watch.answer(a) { log(&format!("usb: {said}")); }
        }
        // Nobody can answer what is not on the panel.
        if !answered && (!sink.is_shown() || self.looked.elapsed() < Duration::from_millis(500)) { return; }
        self.looked = Instant::now();
        let devices = rotten_apple_usb::inventory(rotten_apple_usb::SYSFS.as_ref(), &rotten_apple_usb::InUse::now());
        for said in self.watch.look(&devices) { log(&format!("usb: {said}")); }
        // One question at a time, and no other in its place.
        self.guest = if self.watch.asking.is_some() { None } else {
            let asks = self.grants.asking();
            match self.guest.take() {
                Some((g, t)) if asks.as_ref() == Some(&g) && t.elapsed() >= Duration::from_secs(60) => { self.grants.withdraw(&g); None }
                Some((g, t)) if asks.as_ref() == Some(&g) => Some((g, t)),
                _ => asks.map(|g| (g, Instant::now())),
            }
        };
        let ask = match (&self.watch.asking, &self.guest) {
            (Some((d, _)), _) => Some([format!("{} was plugged in. Use it here?", d.label), "Ctrl+Alt+Y  yes     Ctrl+Alt+N  no     Ctrl+Alt+A  always".into()]),
            (_, Some((g, _))) => Some([format!("The guest {g} wants to manage this machine. Allow it?"), "Ctrl+Alt+Y  yes     Ctrl+Alt+N  no".into()]),
            _ => None,
        };
        let is_question = ask.is_some();
        let ask = ask.or_else(|| rotten_apple_presenter::front::just_came().map(|(n, all)| [format!("Desktop {n} of {all}: {}", self.name), format!("Ctrl+Alt+1 to {}  another desktop", all.min(9))]));
        if ask == self.shown { return; }
        self.question.lock().unwrap_or_else(|e| e.into_inner()).asked = is_question.then(Instant::now);
        let note = ask.as_ref().and_then(|text| {
            let font = self.font.get_or_insert_with(|| Font::load(size.1)).as_ref()?;
            Some(font.note(text, size.0))
        });
        if ask.is_some() && note.is_none() { log("usb: no font to ask with"); }
        sink.set_note(note);
        self.shown = ask;
    }
}

struct PanelScreen {
    questions: Questions,
    size: (u32, u32),
    sink: PanelSink,
    monitors: Monitors,
    /// What the guest was last told.
    told: Vec<Screen>,
    looked: Instant,
}

impl PanelScreen {
    /// Only those that can be lit: a window on a dark screen is lost.
    fn screens(&self) -> Vec<Screen> {
        self.monitors.places().iter().enumerate()
            .map(|(i, p)| p.as_ref().filter(|_| self.sink.usable(i)).map_or_else(Screen::default, screen))
            .collect()
    }
}

fn screen(p: &Panel) -> Screen {
    Screen { size: p.size, edid: p.edid.clone() }
}

impl Display for PanelScreen {
    fn show(&mut self, screen: usize, f: &Frame, d: Rect) {
        if screen == 0 { self.size = (f.width, f.height); }
        let dirty = Region { x: d.x, y: d.y, w: d.w, h: d.h };
        self.sink.present_region(screen, f.pixels, f.stride, f.width, f.height, f.fourcc, dirty);
    }
    fn blank(&mut self, screen: usize) {
        self.sink.blank(screen);
    }
    fn cursor(&mut self, screen: usize, argb: Option<&[u8]>) {
        self.sink.set_cursor(screen, argb);
    }
    fn move_cursor(&mut self, screen: usize, x: i32, y: i32) {
        self.sink.move_cursor(screen, x, y);
    }
    fn tick(&mut self) -> Option<Vec<Screen>> {
        self.sink.tick();
        self.questions.tick(&mut self.sink, self.size);
        if self.looked.elapsed() >= Duration::from_millis(500) {
            self.looked = Instant::now();
            if self.monitors.poll() {
                for (i, p) in self.monitors.places().iter().enumerate() {
                    if let Some(p) = p { log(&format!("virtio-gpu: screen {i} is {} {}x{}", p.name, p.size.0, p.size.1)); }
                }
                self.sink.set_panels(self.monitors.places());
            }
        }
        let now = self.screens();
        if now == self.told { return None; }
        self.told.clone_from(&now);
        Some(now)
    }
}

fn log(line: &str) {
    println!("    [presenter] {line}");
}

/// Attach the device to a guest that has not started, then tell the cockpit
/// it may start it. Forks, so call this before starting any thread.
pub fn prepare(domid: u32) -> Result<(Attached, Vec<Panel>), String> {
    let panels = panels();
    if panels.is_empty() { return Err("no connected panel with a known mode".into()); }
    for p in &panels {
        log(&format!("virtio-gpu: offering {} {}x{}{}", p.name, p.size.0, p.size.1,
            if p.edid.is_some() { " and its EDID" } else { "" }));
    }
    let attached = attach(domid, &mut log)?;
    let node = format!("/local/domain/{domid}/{}", rotten_apple_cockpit::VIRTIO_GPU_READY_NODE);
    RealXenStore::open().and_then(|mut xs| xs.write(&node, "1")).map_err(|e| e.0)?;
    Ok((attached, panels))
}

pub fn serve(
    (attached, panels): (Attached, Vec<Panel>), domid: u32, question: Shared, vt: i32, escape_armed: usize, want: Arc<AtomicBool>, quit: Arc<AtomicBool>,
) -> Result<(), String> {
    let monitors = Monitors::new(panels);
    let screens: Vec<Screen> = monitors.places().iter().map(|p| p.as_ref().map_or_else(Screen::default, screen)).collect();
    let told = screens.clone();
    let name = RealXenStore::open().ok().and_then(|xs| xs.read(&format!("/local/domain/{domid}/name"))).unwrap_or_default();
    let panel = move || {
        let main = monitors.places()[0].as_ref().ok_or("no main monitor")?;
        let mut sink = PanelSink::open_panel(vt, want, main, log).map_err(|e| format!("cannot open the panel (VT{vt}): {e}"))?;
        sink.arm_escape(escape_armed);
        sink.set_panels(monitors.places());
        let questions = Questions { name, watch: Watch::new(Loans::default(), domid), grants: Grants::default(), guest: None, question, shown: None, looked: Instant::now(), font: None };
        Ok(PanelScreen { questions, size: main.size, sink, monitors, told, looked: Instant::now() })
    };
    attached.run(screens, panel, || quit.load(Ordering::Relaxed), log)
}
