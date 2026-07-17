//! The displif xenstore protocol — constants and paths, transcribed from
//! `/usr/include/xen/io/displif.h` (protocol v2) and `xen/io/xenbus.h`.
//!
//! Nothing here links Xen; these are the string keys and integer states the
//! backend reads/writes in the xenstore tree. Keeping them in one audited
//! place means the FFI XenStore impl and the tests speak the exact same
//! protocol.

/// XenBus device-state values (`xen/io/xenbus.h`). The frontend and backend
/// drive each other through these by writing their own `state` node and
/// watching the other's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum XenbusState {
    Unknown = 0,
    Initialising = 1,
    InitWait = 2,
    Initialised = 3,
    Connected = 4,
    Closing = 5,
    Closed = 6,
    Reconfiguring = 7,
    Reconfigured = 8,
}

impl XenbusState {
    /// Parse the integer a xenstore `state` node holds.
    pub fn from_wire(s: &str) -> Option<Self> {
        Some(match s.trim() {
            "0" => Self::Unknown,
            "1" => Self::Initialising,
            "2" => Self::InitWait,
            "3" => Self::Initialised,
            "4" => Self::Connected,
            "5" => Self::Closing,
            "6" => Self::Closed,
            "7" => Self::Reconfiguring,
            "8" => Self::Reconfigured,
            _ => return None,
        })
    }

    /// The wire string written to a `state` node.
    pub fn as_wire(self) -> &'static str {
        match self {
            Self::Unknown => "0",
            Self::Initialising => "1",
            Self::InitWait => "2",
            Self::Initialised => "3",
            Self::Connected => "4",
            Self::Closing => "5",
            Self::Closed => "6",
            Self::Reconfiguring => "7",
            Self::Reconfigured => "8",
        }
    }
}

/// displif protocol version this backend speaks (`XENDISPL_PROTOCOL_VERSION`).
pub const PROTOCOL_VERSION: &str = "2";
/// Advertised in the backend's `versions` node; the frontend picks one.
pub const SUPPORTED_VERSIONS: &str = "1,2";
/// Separator in a `resolution` value, e.g. `1920x1080`.
pub const RESOLUTION_SEPARATOR: char = 'x';

/// The backend's node for a device: `backend/vdispl/<frontend-domid>/<devid>`.
pub fn backend_dir(frontend_domid: u32, devid: u32) -> String {
    format!("backend/vdispl/{frontend_domid}/{devid}")
}

/// The frontend's node for a device, as the backend addresses it:
/// `/local/domain/<domid>/device/vdispl/<devid>`.
pub fn frontend_dir(frontend_domid: u32, devid: u32) -> String {
    format!("/local/domain/{frontend_domid}/device/vdispl/{devid}")
}

/// A connector's request-ring grant ref node under the frontend dir.
pub fn conn_req_ring_ref(frontend_dir: &str, conn: u32) -> String {
    format!("{frontend_dir}/{conn}/req-ring-ref")
}
/// A connector's request event-channel node.
pub fn conn_req_event_channel(frontend_dir: &str, conn: u32) -> String {
    format!("{frontend_dir}/{conn}/req-event-channel")
}
/// A connector's resolution node (`WxH`).
pub fn conn_resolution(frontend_dir: &str, conn: u32) -> String {
    format!("{frontend_dir}/{conn}/resolution")
}

/// A `WxH` resolution the frontend published or libxl seeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resolution {
    pub width: u32,
    pub height: u32,
}

impl Resolution {
    pub fn parse(s: &str) -> Option<Self> {
        let (w, h) = s.trim().split_once(RESOLUTION_SEPARATOR)?;
        Some(Resolution {
            width: w.parse().ok()?,
            height: h.parse().ok()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_roundtrips_through_wire() {
        for st in [
            XenbusState::Initialising,
            XenbusState::InitWait,
            XenbusState::Initialised,
            XenbusState::Connected,
            XenbusState::Closing,
        ] {
            assert_eq!(XenbusState::from_wire(st.as_wire()), Some(st));
        }
        assert_eq!(XenbusState::from_wire("4"), Some(XenbusState::Connected));
        assert_eq!(XenbusState::from_wire("nonsense"), None);
    }

    #[test]
    fn paths_match_the_displif_example() {
        // From the header's worked example: frontend domid 1, devid 0.
        assert_eq!(backend_dir(1, 0), "backend/vdispl/1/0");
        assert_eq!(frontend_dir(1, 0), "/local/domain/1/device/vdispl/0");
        let fe = frontend_dir(1, 0);
        assert_eq!(conn_req_ring_ref(&fe, 0), "/local/domain/1/device/vdispl/0/0/req-ring-ref");
        assert_eq!(
            conn_req_event_channel(&fe, 1),
            "/local/domain/1/device/vdispl/0/1/req-event-channel"
        );
    }

    #[test]
    fn resolution_parses_wxh() {
        assert_eq!(Resolution::parse("1920x1080"), Some(Resolution { width: 1920, height: 1080 }));
        assert_eq!(Resolution::parse("800x600"), Some(Resolution { width: 800, height: 600 }));
        assert_eq!(Resolution::parse("garbage"), None);
        assert_eq!(Resolution::parse("1920x"), None);
    }
}
