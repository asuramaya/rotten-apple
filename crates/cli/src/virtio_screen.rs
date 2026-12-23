//! The presenter's virtio-gpu half: the guest's screen on the panel, through
//! the same [`PanelSink`] (possession, escape chord, VT rules) as displif.

use rotten_apple_devmodel::gpu::{Display, Frame, Rect, Screen};
use rotten_apple_devmodel::gpuserver::{attach, Attached};
use rotten_apple_presenter::displif_backend::{PanelSink, Sink as _};
use rotten_apple_presenter::kms::{panels, Panel, Region};
use rotten_apple_presenter::metal::RealXenStore;
use rotten_apple_presenter::XenStore as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

struct PanelScreen(PanelSink);

impl Display for PanelScreen {
    fn show(&mut self, screen: usize, f: &Frame, d: Rect) {
        let dirty = Region { x: d.x, y: d.y, w: d.w, h: d.h };
        self.0.present_region(screen, f.pixels, f.stride, f.width, f.height, f.fourcc, dirty);
    }
    fn blank(&mut self, screen: usize) {
        self.0.blank(screen);
    }
    fn cursor(&mut self, screen: usize, argb: Option<&[u8]>) {
        self.0.set_cursor(screen, argb);
    }
    fn move_cursor(&mut self, screen: usize, x: i32, y: i32) {
        self.0.move_cursor(screen, x, y);
    }
    fn tick(&mut self) {
        self.0.tick();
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
    let screens = panels.iter().map(|p| Screen { size: p.size, edid: p.edid.clone() }).collect();
    let panel = move || {
        let mut sink = PanelSink::open_panels(vt, want, &panels, log).map_err(|e| format!("cannot open the panel (VT{vt}): {e}"))?;
        sink.arm_escape(escape_armed);
        Ok(PanelScreen(sink))
    };
    attached.run(screens, panel, || quit.load(Ordering::Relaxed), log)
}
