//! dom0 displif presenter — puts a PV guest's framebuffer on the panel (#19 M3).
//!
//! # Why this exists
//! This is a muxless laptop: dom0 owns the iGPU that is physically wired to
//! the internal panel (the GPU topology doctrine — dom0 on the iGPU, the dGPU
//! leasable). So the ONLY path to pixels on the built-in screen is for the
//! guest to render into a paravirtual framebuffer and for **dom0** to grant-map
//! that buffer and flip it to the panel via KMS. That dom0-side backend is
//! what M2 (`backend-xen`'s `DisplayPlan::PvDisplif`) attaches a frontend to
//! but nothing yet answers; this crate is the backend.
//!
//! # Shape
//! The presenter is split so its logic is testable on a dev box with no Xen:
//!
//! * [`protocol`] — the displif xenstore keys + XenBus states (from the
//!   system `displif.h`), pure data.
//! * [`XenStore`] — the tiny slice of xenstore the handshake needs, as a
//!   trait. The metal impl wraps libxenstore; tests use [`FakeXenStore`].
//! * [`Handshake`] — the backend half of the XenBus state machine, driving
//!   `Initialising → InitWait → (frontend Initialised) → Connected` and
//!   reading each connector's ring-ref / event-channel / resolution. Pure
//!   over the `XenStore` trait — this is the part that is subtle and the part
//!   that is fully unit-tested here.
//! * [`FrameSink`] — where a mapped frame goes. [`HeadlessSink`] (counts
//!   frames) drives the sim/tests; the metal `KmsSink` (a DRM atomic flip on
//!   `/dev/dri/card0`) is the deferred increment, and it plugs in here without
//!   touching the handshake.
//!
//! # What is NOT here yet (the metal increment, explicit)
//! The FFI that turns a negotiated connector into actual pixels — a
//! libxenstore-backed [`XenStore`], a libxengnttab grant-map of the
//! frontend's framebuffer pages, a libxenevtchn wait on the connector event
//! channel, and a KMS `FrameSink` — is metal-verify-only (QEMU has no panel)
//! and is built once the handshake below is proven. The traits are the seam.

pub mod backlight;
pub mod displif_backend;
pub mod evclone;
pub mod front;
pub mod kbdif_backend;
pub mod kms;
pub mod metal;
pub mod note;
pub mod protocol;

use std::collections::BTreeMap;

use protocol::{Resolution, XenbusState};

/// The slice of xenstore the presenter needs. Deliberately tiny: read a
/// node, write a node, list a dir's children. The metal impl wraps
/// `xs_open`/`xs_read`/`xs_write`/`xs_directory`; [`FakeXenStore`] backs the
/// tests.
pub trait XenStore {
    /// Read a node's value, or `None` if absent.
    fn read(&self, path: &str) -> Option<String>;
    /// Write (create-or-replace) a node.
    fn write(&mut self, path: &str, value: &str) -> Result<(), XenStoreError>;
    /// The immediate child names of a directory node (not full paths).
    fn directory(&self, path: &str) -> Vec<String>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XenStoreError(pub String);

impl std::fmt::Display for XenStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "xenstore: {}", self.0)
    }
}
impl std::error::Error for XenStoreError {}

/// One connector the frontend published, ready to be grant-mapped + presented.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connector {
    pub index: u32,
    pub resolution: Resolution,
    /// Grant reference of the connector's request ring page.
    pub req_ring_ref: u32,
    /// The connector's request event-channel port.
    pub req_event_channel: u32,
}

/// Outcome of advancing the handshake one step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Backend advanced its own state; keep going (waiting on the frontend).
    Progressed(XenbusState),
    /// Still waiting on the frontend to reach the state we need. Idempotent —
    /// call again after the next frontend watch fires.
    WaitingForFrontend(XenbusState),
    /// Fully connected. The connectors are negotiated and ready to present.
    Connected(Vec<Connector>),
    /// The frontend is tearing down (Closing/Closed) — stop presenting.
    FrontendClosed,
}

/// Whether the toolstack has created a device for us to serve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevicePresence {
    /// Not attached yet. Write NOTHING under its backend dir: the toolstack
    /// creates both halves in one transaction and refuses a device whose
    /// nodes already exist.
    Absent,
    Ready,
    DomainGone,
}

/// Look for `kind` (`vdispl`, `vkbd`) on `domid`.
///
/// The presenter starts BEFORE its devices are attached, because
/// `xl vdispl-attach` blocks until a backend answers InitWait and gives up
/// after 10 s (`LIBXL_INIT_TIMEOUT`; measured in the sim 2026-12-22).
pub fn device_presence(
    xs: &impl XenStore, domid: u32, kind: &str, devid: u32,
) -> DevicePresence {
    let dom = format!("/local/domain/{domid}");
    let ready = xs
        .read(&format!("{dom}/device/{kind}/{devid}/backend"))
        .is_some_and(|be| xs.read(&format!("{}/state", be.trim())).is_some());
    if ready {
        DevicePresence::Ready
    } else if xs.directory(&dom).is_empty() {
        DevicePresence::DomainGone
    } else {
        DevicePresence::Absent
    }
}

/// Block until the device is attached. `false` = quit asked, or no domain.
pub fn wait_for_device(
    xs: &impl XenStore, domid: u32, kind: &str, devid: u32,
    should_quit: impl Fn() -> bool, log: impl Fn(&str),
) -> bool {
    let mut waited = false;
    loop {
        if should_quit() {
            return false;
        }
        match device_presence(xs, domid, kind, devid) {
            DevicePresence::Ready => {
                if waited { log(&format!("{kind}: attached")); }
                return true;
            }
            DevicePresence::DomainGone => {
                log(&format!("{kind}: domain {domid} does not exist"));
                return false;
            }
            DevicePresence::Absent => {
                if !waited {
                    log(&format!("{kind}: not attached yet, waiting for it"));
                    waited = true;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }
    }
}

/// The backend half of the displif XenBus handshake for one device.
///
/// Sequence (backend view), from the displif.h state diagram:
///   1. backend → InitWait  (advertise `versions`, wait)
///   2. frontend → Initialised  (publishes ring-refs / event-channels / res)
///   3. backend reads the connectors, then → Connected
///   4. frontend → Connected  → the link is live
pub struct Handshake {
    backend_dir: String,
    frontend_dir: String,
    backend_state: XenbusState,
}

impl Handshake {
    pub fn new(frontend_domid: u32, devid: u32) -> Self {
        Handshake {
            backend_dir: protocol::backend_dir(frontend_domid, devid),
            frontend_dir: protocol::frontend_dir(frontend_domid, devid),
            backend_state: XenbusState::Unknown,
        }
    }

    pub fn backend_state(&self) -> XenbusState {
        self.backend_state
    }

    /// Advance the handshake given the current xenstore contents. Call on
    /// each watch fire; idempotent at every stage.
    pub fn advance(&mut self, xs: &mut impl XenStore) -> Result<Step, XenStoreError> {
        // A frontend that has begun closing overrides everything.
        let fe_state = self.frontend_state(xs);
        if matches!(fe_state, Some(XenbusState::Closing) | Some(XenbusState::Closed)) {
            self.set_backend_state(xs, XenbusState::Closing)?;
            return Ok(Step::FrontendClosed);
        }

        match self.backend_state {
            // Advertise our versions and move to InitWait.
            XenbusState::Unknown | XenbusState::Initialising => {
                xs.write(&format!("{}/versions", self.backend_dir), protocol::SUPPORTED_VERSIONS)?;
                self.set_backend_state(xs, XenbusState::InitWait)?;
                Ok(Step::Progressed(XenbusState::InitWait))
            }
            // Wait for the frontend to publish its connectors (Initialised).
            XenbusState::InitWait => match fe_state {
                Some(XenbusState::Initialised) | Some(XenbusState::Connected) => {
                    let connectors = self.read_connectors(xs)?;
                    if connectors.is_empty() {
                        // Frontend says Initialised but published nothing usable
                        // yet — keep waiting rather than connecting a blank link.
                        return Ok(Step::WaitingForFrontend(XenbusState::Initialised));
                    }
                    self.set_backend_state(xs, XenbusState::Connected)?;
                    Ok(Step::Connected(connectors))
                }
                _ => Ok(Step::WaitingForFrontend(XenbusState::Initialised)),
            },
            // Already connected: re-report the connectors (a watch may have
            // fired for an unrelated reason).
            XenbusState::Connected => {
                let connectors = self.read_connectors(xs)?;
                Ok(Step::Connected(connectors))
            }
            // Terminal / transitional states we don't drive forward.
            other => Ok(Step::Progressed(other)),
        }
    }

    fn frontend_state(&self, xs: &impl XenStore) -> Option<XenbusState> {
        xs.read(&format!("{}/state", self.frontend_dir))
            .and_then(|s| XenbusState::from_wire(&s))
    }

    fn set_backend_state(
        &mut self,
        xs: &mut impl XenStore,
        state: XenbusState,
    ) -> Result<(), XenStoreError> {
        xs.write(&format!("{}/state", self.backend_dir), state.as_wire())?;
        self.backend_state = state;
        Ok(())
    }

    /// Read every connector the frontend published under its device dir.
    /// A connector dir is a numeric child (`0`, `1`, …) carrying at least a
    /// `resolution` and a `req-ring-ref`; a half-published one is skipped
    /// (the frontend is still writing it — we'll see it on the next watch).
    fn read_connectors(&self, xs: &impl XenStore) -> Result<Vec<Connector>, XenStoreError> {
        let mut by_index: BTreeMap<u32, Connector> = BTreeMap::new();
        for child in xs.directory(&self.frontend_dir) {
            let Ok(idx) = child.parse::<u32>() else { continue };
            let res = xs
                .read(&protocol::conn_resolution(&self.frontend_dir, idx))
                .and_then(|s| Resolution::parse(&s));
            let ring = xs
                .read(&protocol::conn_req_ring_ref(&self.frontend_dir, idx))
                .and_then(|s| s.trim().parse::<u32>().ok());
            let evt = xs
                .read(&protocol::conn_req_event_channel(&self.frontend_dir, idx))
                .and_then(|s| s.trim().parse::<u32>().ok());
            if let (Some(resolution), Some(req_ring_ref), Some(req_event_channel)) =
                (res, ring, evt)
            {
                by_index.insert(
                    idx,
                    Connector { index: idx, resolution, req_ring_ref, req_event_channel },
                );
            }
        }
        Ok(by_index.into_values().collect())
    }
}

// ---------------------------------------------------------------------------
// Frame sink — where a presented frame goes.

/// One frame's geometry as the sink receives it. (The pixel bytes come from
/// the grant-mapped buffer on metal; the sink contract is geometry + a byte
/// slice so `HeadlessSink` can verify the flow without a real mapping.)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    pub connector: u32,
    pub resolution: Resolution,
    pub bytes: &'a [u8],
}

/// Where presented frames land. The metal `KmsSink` does a DRM atomic flip;
/// [`HeadlessSink`] just counts, for the sim and tests.
pub trait FrameSink {
    /// Present one frame. Returns the running presented-frame count.
    fn present(&mut self, frame: Frame<'_>) -> Result<u64, PresentError>;
    /// A human name for logs (`"kms:/dev/dri/card0"`, `"headless"`).
    fn describe(&self) -> String;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentError(pub String);

impl std::fmt::Display for PresentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "present: {}", self.0)
    }
}
impl std::error::Error for PresentError {}

/// The no-panel sink: counts frames and remembers the last geometry. Drives
/// the sim's DISPLAY-VERIFY and every test; also the honest fallback on a
/// host with no usable KMS device (present succeeds, nothing is shown, dom0
/// keeps running — fail-safe, never a crash).
#[derive(Debug, Default)]
pub struct HeadlessSink {
    pub frames: u64,
    pub last: Option<(u32, Resolution)>,
}

impl FrameSink for HeadlessSink {
    fn present(&mut self, frame: Frame<'_>) -> Result<u64, PresentError> {
        self.frames += 1;
        self.last = Some((frame.connector, frame.resolution));
        Ok(self.frames)
    }
    fn describe(&self) -> String {
        "headless".into()
    }
}

// ---------------------------------------------------------------------------
// Test double for XenStore.

/// An in-memory xenstore for tests: a flat path→value map. `directory`
/// returns the distinct immediate children of a prefix.
#[derive(Debug, Default)]
pub struct FakeXenStore {
    pub nodes: BTreeMap<String, String>,
}

impl FakeXenStore {
    pub fn new() -> Self {
        Self::default()
    }
    /// Seed a node (test convenience).
    pub fn set(&mut self, path: &str, value: &str) -> &mut Self {
        self.nodes.insert(path.to_string(), value.to_string());
        self
    }
}

impl XenStore for FakeXenStore {
    fn read(&self, path: &str) -> Option<String> {
        self.nodes.get(path).cloned()
    }
    fn write(&mut self, path: &str, value: &str) -> Result<(), XenStoreError> {
        self.nodes.insert(path.to_string(), value.to_string());
        Ok(())
    }
    fn directory(&self, path: &str) -> Vec<String> {
        let prefix = format!("{path}/");
        let mut kids: Vec<String> = self
            .nodes
            .keys()
            .filter_map(|k| k.strip_prefix(&prefix))
            .filter_map(|rest| rest.split('/').next())
            .map(|s| s.to_string())
            .collect();
        kids.sort();
        kids.dedup();
        kids
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connected_frontend(xs: &mut FakeXenStore, domid: u32, devid: u32, state: XenbusState) {
        let fe = protocol::frontend_dir(domid, devid);
        xs.set(&format!("{fe}/state"), state.as_wire());
        // One connector, 1920x1080.
        xs.set(&format!("{fe}/0/resolution"), "1920x1080");
        xs.set(&format!("{fe}/0/req-ring-ref"), "2832");
        xs.set(&format!("{fe}/0/req-event-channel"), "15");
    }

    #[test]
    fn a_device_is_ready_only_once_the_toolstack_made_both_halves() {
        let mut xs = FakeXenStore::new();
        assert_eq!(device_presence(&xs, 3, "vkbd", 0), DevicePresence::DomainGone);
        xs.set("/local/domain/3/name", "user-desktop");
        assert_eq!(device_presence(&xs, 3, "vkbd", 0), DevicePresence::Absent);
        // vkbd's backend lives under `vinput`; follow the frontend's pointer.
        xs.set("/local/domain/3/device/vkbd/0/backend", "/local/domain/0/backend/vinput/3/0");
        assert_eq!(device_presence(&xs, 3, "vkbd", 0), DevicePresence::Absent);
        xs.set("/local/domain/0/backend/vinput/3/0/state", "1");
        assert_eq!(device_presence(&xs, 3, "vkbd", 0), DevicePresence::Ready);
        assert_eq!(device_presence(&xs, 3, "vdispl", 0), DevicePresence::Absent);
    }

    #[test]
    fn waiting_for_a_device_ends_on_quit_or_a_dead_domain() {
        let mut xs = FakeXenStore::new();
        assert!(!wait_for_device(&xs, 3, "vdispl", 0, || false, |_| {}));
        xs.set("/local/domain/3/name", "user-desktop");
        let polls = std::cell::Cell::new(0);
        let quit = || { polls.set(polls.get() + 1); polls.get() > 2 };
        assert!(!wait_for_device(&xs, 3, "vdispl", 0, quit, |_| {}));
    }

    #[test]
    fn full_handshake_reaches_connected() {
        let mut xs = FakeXenStore::new();
        let mut hs = Handshake::new(1, 0);

        // Step 1: nothing from the frontend yet → backend advertises + InitWait.
        let s = hs.advance(&mut xs).unwrap();
        assert_eq!(s, Step::Progressed(XenbusState::InitWait));
        assert_eq!(xs.read("backend/vdispl/1/0/versions").as_deref(), Some("1,2"));
        assert_eq!(xs.read("backend/vdispl/1/0/state").as_deref(), Some("2"));

        // Step 2: frontend still absent → we wait.
        assert_eq!(
            hs.advance(&mut xs).unwrap(),
            Step::WaitingForFrontend(XenbusState::Initialised)
        );

        // Step 3: frontend publishes connectors + Initialised → Connected.
        connected_frontend(&mut xs, 1, 0, XenbusState::Initialised);
        let s = hs.advance(&mut xs).unwrap();
        match s {
            Step::Connected(conns) => {
                assert_eq!(conns.len(), 1);
                assert_eq!(conns[0].resolution, Resolution { width: 1920, height: 1080 });
                assert_eq!(conns[0].req_ring_ref, 2832);
                assert_eq!(conns[0].req_event_channel, 15);
            }
            other => panic!("expected Connected, got {other:?}"),
        }
        assert_eq!(xs.read("backend/vdispl/1/0/state").as_deref(), Some("4"));
        assert_eq!(hs.backend_state(), XenbusState::Connected);
    }

    #[test]
    fn initialised_but_no_connectors_keeps_waiting() {
        let mut xs = FakeXenStore::new();
        let mut hs = Handshake::new(1, 0);
        hs.advance(&mut xs).unwrap(); // → InitWait
        // Frontend flips to Initialised but hasn't written any connector yet.
        xs.set("/local/domain/1/device/vdispl/0/state", "3");
        assert_eq!(
            hs.advance(&mut xs).unwrap(),
            Step::WaitingForFrontend(XenbusState::Initialised)
        );
        assert_ne!(hs.backend_state(), XenbusState::Connected, "must not connect a blank link");
    }

    #[test]
    fn half_published_connector_is_skipped_until_complete() {
        let mut xs = FakeXenStore::new();
        let mut hs = Handshake::new(1, 0);
        hs.advance(&mut xs).unwrap(); // InitWait
        let fe = protocol::frontend_dir(1, 0);
        xs.set(&format!("{fe}/state"), "3");
        // Connector 0 has resolution but no ring-ref yet.
        xs.set(&format!("{fe}/0/resolution"), "1920x1080");
        assert_eq!(
            hs.advance(&mut xs).unwrap(),
            Step::WaitingForFrontend(XenbusState::Initialised)
        );
        // Now the ring-ref + event-channel land → connects.
        xs.set(&format!("{fe}/0/req-ring-ref"), "2832");
        xs.set(&format!("{fe}/0/req-event-channel"), "15");
        assert!(matches!(hs.advance(&mut xs).unwrap(), Step::Connected(c) if c.len() == 1));
    }

    #[test]
    fn multiple_connectors_read_in_index_order() {
        let mut xs = FakeXenStore::new();
        let mut hs = Handshake::new(1, 0);
        hs.advance(&mut xs).unwrap();
        let fe = protocol::frontend_dir(1, 0);
        xs.set(&format!("{fe}/state"), "4");
        for (i, res, ring, evt) in [(0u32, "1920x1080", "2832", "15"), (1, "800x600", "2833", "17")] {
            xs.set(&format!("{fe}/{i}/resolution"), res);
            xs.set(&format!("{fe}/{i}/req-ring-ref"), ring);
            xs.set(&format!("{fe}/{i}/req-event-channel"), evt);
        }
        match hs.advance(&mut xs).unwrap() {
            Step::Connected(c) => {
                assert_eq!(c.len(), 2);
                assert_eq!(c[0].index, 0);
                assert_eq!(c[1].index, 1);
                assert_eq!(c[1].resolution, Resolution { width: 800, height: 600 });
            }
            other => panic!("got {other:?}"),
        }
    }

    #[test]
    fn frontend_closing_stops_the_link() {
        let mut xs = FakeXenStore::new();
        let mut hs = Handshake::new(1, 0);
        hs.advance(&mut xs).unwrap();
        connected_frontend(&mut xs, 1, 0, XenbusState::Connected);
        assert!(matches!(hs.advance(&mut xs).unwrap(), Step::Connected(_)));
        // Frontend begins teardown.
        xs.set("/local/domain/1/device/vdispl/0/state", "5");
        assert_eq!(hs.advance(&mut xs).unwrap(), Step::FrontendClosed);
        assert_eq!(xs.read("backend/vdispl/1/0/state").as_deref(), Some("5"));
    }

    #[test]
    fn headless_sink_counts_frames() {
        let mut sink = HeadlessSink::default();
        let res = Resolution { width: 1920, height: 1080 };
        let bytes = vec![0u8; 16];
        assert_eq!(sink.present(Frame { connector: 0, resolution: res, bytes: &bytes }).unwrap(), 1);
        assert_eq!(sink.present(Frame { connector: 0, resolution: res, bytes: &bytes }).unwrap(), 2);
        assert_eq!(sink.last, Some((0, res)));
        assert_eq!(sink.describe(), "headless");
    }

    #[test]
    fn fake_xenstore_directory_lists_immediate_children() {
        let mut xs = FakeXenStore::new();
        xs.set("/local/domain/1/device/vdispl/0/0/resolution", "1920x1080");
        xs.set("/local/domain/1/device/vdispl/0/1/resolution", "800x600");
        xs.set("/local/domain/1/device/vdispl/0/state", "4");
        let kids = xs.directory("/local/domain/1/device/vdispl/0");
        assert_eq!(kids, vec!["0", "1", "state"]);
    }
}
