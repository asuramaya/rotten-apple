//! The presenter's virtio-gpu half: the guest's screen on the panel, through
//! the same [`PanelSink`] (possession, escape chord, VT rules) as displif.

use rotten_apple_devmodel::gpu::{Display, Frame, Rect, Screen};
use rotten_apple_devmodel::gpuserver::{attach, Attached};
use rotten_apple_presenter::displif_backend::{PanelSink, Sink as _};
use rotten_apple_presenter::kms::{panels, Monitors, Panel, Region};
use rotten_apple_presenter::metal::RealXenStore;
use rotten_apple_presenter::XenStore as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct PanelScreen {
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
    (attached, panels): (Attached, Vec<Panel>), vt: i32, escape_armed: usize, want: Arc<AtomicBool>, quit: Arc<AtomicBool>,
) -> Result<(), String> {
    let monitors = Monitors::new(panels);
    let screens: Vec<Screen> = monitors.places().iter().map(|p| p.as_ref().map_or_else(Screen::default, screen)).collect();
    let told = screens.clone();
    let panel = move || {
        let main = monitors.places()[0].as_ref().ok_or("no main monitor")?;
        let mut sink = PanelSink::open_panel(vt, want, main, log).map_err(|e| format!("cannot open the panel (VT{vt}): {e}"))?;
        sink.arm_escape(escape_armed);
        sink.set_panels(monitors.places());
        Ok(PanelScreen { sink, monitors, told, looked: Instant::now() })
    };
    attached.run(screens, panel, || quit.load(Ordering::Relaxed), log)
}
