//! The presenter's virtio-gpu half: the guest's screen on the panel, through
//! the same [`PanelSink`] (possession, escape chord, VT rules) as displif.

use rotten_apple_devmodel::gpu::{Display, Frame, Rect, Screen};
use rotten_apple_devmodel::gpuserver::{attach, Attached};
use rotten_apple_presenter::displif_backend::{PanelSink, Sink as _};
use rotten_apple_presenter::kms::{panel_identity, Region};
use rotten_apple_presenter::metal::RealXenStore;
use rotten_apple_presenter::XenStore as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

struct PanelScreen(PanelSink);

impl Display for PanelScreen {
    fn show(&mut self, f: &Frame, d: Rect) {
        let dirty = Region { x: d.x, y: d.y, w: d.w, h: d.h };
        self.0.present_region(f.pixels, f.stride, f.width, f.height, f.fourcc, dirty);
    }
    fn blank(&mut self) {
        self.0.blank();
    }
    fn cursor(&mut self, argb: Option<&[u8]>) {
        self.0.set_cursor(argb);
    }
    fn move_cursor(&mut self, x: i32, y: i32) {
        self.0.move_cursor(x, y);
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
pub fn prepare(domid: u32) -> Result<(Attached, Screen), String> {
    let (size, edid) = panel_identity().ok_or("no connected panel with a known mode")?;
    log(&format!("virtio-gpu: offering the panel's {}x{}{}", size.0, size.1,
        if edid.is_some() { " and its EDID" } else { "" }));
    let attached = attach(domid, &mut log)?;
    let node = format!("/local/domain/{domid}/{}", rotten_apple_cockpit::VIRTIO_GPU_READY_NODE);
    RealXenStore::open().and_then(|mut xs| xs.write(&node, "1")).map_err(|e| e.0)?;
    Ok((attached, Screen { size, edid }))
}

pub fn serve(
    (attached, screen): (Attached, Screen), vt: i32, escape_armed: usize, want: Arc<AtomicBool>, quit: Arc<AtomicBool>,
) -> Result<(), String> {
    let panel = move || {
        let mut sink = PanelSink::open(vt, want, log).map_err(|e| format!("cannot open the panel (VT{vt}): {e}"))?;
        sink.arm_escape(escape_armed);
        Ok(PanelScreen(sink))
    };
    attached.run(screen, panel, || quit.load(Ordering::Relaxed), log)
}
