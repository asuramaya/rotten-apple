//! evdev <-> virtio-input event translation.
//!
//! Spec 1.2 §5.8.6. Both directions carry the same 8-byte struct:
//!
//! ```text
//!   struct virtio_input_event { le16 type; le16 code; le32 value; };
//! ```
//!
//! The eventq (queue 0) is device-to-driver — every `struct input_event`
//! the backing evdev node produces, minus its timestamp. The statusq
//! (queue 1) is driver-to-device — `EV_LED`, `EV_SND`, `EV_FF` writes the
//! guest wants applied to the real device.
//!
//! THREE THINGS THAT LOOK LIKE DETAILS AND ARE NOT:
//!
//! 1. **The timestamp is dropped, deliberately.** virtio-input has no
//!    field for it, and the guest's input core stamps its own on arrival.
//!    Trying to preserve it would mean inventing a channel the spec does
//!    not have.
//!
//! 2. **`EV_SYN`/`SYN_REPORT` must be forwarded.** It is tempting to
//!    filter the stream down to the event types DEVICE_CFG advertises —
//!    and that filter would drop EV_SYN, because a real evdev node has no
//!    `EVIOCGBIT(EV_SYN)` bitmap and so nothing advertises it (see
//!    `inputcfg::ev_syn_is_the_guests_job_not_ours`). A multitouch stream
//!    with no SYN_REPORT never commits a frame: the guest would enumerate
//!    a perfect touchpad that never moves a cursor. So this module does
//!    not filter by advertised type at all, and there is a test below
//!    pinning that.
//!
//! 3. **`value` is signed on the way in and unsigned on the wire.**
//!    `input_event.value` is `__s32`; `virtio_input_event.value` is
//!    `le32`. A relative wheel tick of -1 must arrive as `0xffffffff`,
//!    not saturate to 0. Kept as a bit-cast, with accessors on both sides.

#![allow(dead_code)]

/// `sizeof(struct virtio_input_event)`.
pub const VIRTIO_INPUT_EVENT_LEN: usize = 8;

/// `sizeof(struct input_event)` — `struct timeval` (two `__kernel_long_t`)
/// then `__u16 type`, `__u16 code`, `__s32 value`.
///
/// This is 24 on any 64-bit Linux and the crate is x86_64-only (the ioreq
/// FFI below it is not portable either), but deriving it from the target's
/// own word size rather than writing `24` means a build for some other
/// 64-bit target still reads the right stride instead of desynchronising
/// the whole stream by 8 bytes per event.
pub const EVDEV_EVENT_LEN: usize = 2 * std::mem::size_of::<libc::c_long>() + 8;

/// `struct virtio_input_event`, host-side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtioInputEvent {
    pub kind: u16,
    pub code: u16,
    /// Raw bits. Use [`Self::value_i32`] for the evdev-side reading.
    pub value: u32,
}

impl VirtioInputEvent {
    pub fn new(kind: u16, code: u16, value: i32) -> Self {
        VirtioInputEvent { kind, code, value: value as u32 }
    }

    pub fn value_i32(&self) -> i32 {
        self.value as i32
    }

    /// Wire form: three little-endian fields, no padding.
    pub fn to_le_bytes(self) -> [u8; VIRTIO_INPUT_EVENT_LEN] {
        let mut b = [0u8; VIRTIO_INPUT_EVENT_LEN];
        b[0..2].copy_from_slice(&self.kind.to_le_bytes());
        b[2..4].copy_from_slice(&self.code.to_le_bytes());
        b[4..8].copy_from_slice(&self.value.to_le_bytes());
        b
    }

    pub fn from_le_bytes(b: &[u8; VIRTIO_INPUT_EVENT_LEN]) -> Self {
        VirtioInputEvent {
            kind: u16::from_le_bytes([b[0], b[1]]),
            code: u16::from_le_bytes([b[2], b[3]]),
            value: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        }
    }

    /// True for `EV_SYN`/`SYN_REPORT` — the frame boundary. Exposed so a
    /// queue writer can decide where a batch may be cut, never so a
    /// filter can drop it.
    pub fn is_sync(&self) -> bool {
        self.kind == crate::evdev::EV_SYN && self.code == 0
    }
}

/// Decode one `struct input_event` read from an evdev node.
///
/// Returns `None` for a short buffer rather than reading past it. Kernel
/// evdev reads always deliver whole events, so a short buffer means the
/// caller's framing is wrong and silently guessing would desynchronise
/// every subsequent event.
pub fn from_evdev_bytes(buf: &[u8]) -> Option<VirtioInputEvent> {
    if buf.len() < EVDEV_EVENT_LEN {
        return None;
    }
    let off = EVDEV_EVENT_LEN - 8;
    Some(VirtioInputEvent {
        kind: u16::from_ne_bytes([buf[off], buf[off + 1]]),
        code: u16::from_ne_bytes([buf[off + 2], buf[off + 3]]),
        value: u32::from_ne_bytes([buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7]]),
    })
}

/// Encode a `struct input_event` to write back to an evdev node — the
/// statusq direction. The kernel ignores the timestamp on write, so it is
/// left zero rather than filled with a fabricated one.
pub fn to_evdev_bytes(ev: VirtioInputEvent) -> Vec<u8> {
    let mut b = vec![0u8; EVDEV_EVENT_LEN];
    let off = EVDEV_EVENT_LEN - 8;
    b[off..off + 2].copy_from_slice(&ev.kind.to_ne_bytes());
    b[off + 2..off + 4].copy_from_slice(&ev.code.to_ne_bytes());
    b[off + 4..off + 8].copy_from_slice(&ev.value.to_ne_bytes());
    b
}

/// Decode every whole event in `buf`, reporting how many bytes were
/// consumed so a caller can keep the remainder for the next read.
///
/// NO FILTERING. See the module header, point 2.
pub fn decode_stream(buf: &[u8]) -> (Vec<VirtioInputEvent>, usize) {
    let n = buf.len() / EVDEV_EVENT_LEN;
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let start = i * EVDEV_EVENT_LEN;
        if let Some(ev) = from_evdev_bytes(&buf[start..start + EVDEV_EVENT_LEN]) {
            out.push(ev);
        }
    }
    (out, n * EVDEV_EVENT_LEN)
}

/// The event types the guest may legitimately send back on the statusq.
///
/// The statusq is a write path into the operator's real hardware, so it
/// gets an allow-list rather than a deny-list: a guest that sends
/// `EV_ABS` down the status queue is either confused or hostile, and
/// either way handing it to `write()` on a live input node is not a thing
/// to do on the strength of "the spec probably means well".
pub fn status_event_is_acceptable(ev: &VirtioInputEvent) -> bool {
    matches!(ev.kind, crate::evdev::EV_LED | crate::evdev::EV_SND | crate::evdev::EV_FF)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evdev::{EV_ABS, EV_KEY, EV_LED, EV_REL, EV_SYN};

    /// Build a `struct input_event` the way the kernel lays one out, so
    /// the decoder is tested against the real memory image rather than
    /// against its own encoder.
    fn kernel_input_event(sec: i64, usec: i64, kind: u16, code: u16, value: i32) -> Vec<u8> {
        let mut b = Vec::with_capacity(EVDEV_EVENT_LEN);
        b.extend_from_slice(&(sec as libc::c_long).to_ne_bytes());
        b.extend_from_slice(&(usec as libc::c_long).to_ne_bytes());
        b.extend_from_slice(&kind.to_ne_bytes());
        b.extend_from_slice(&code.to_ne_bytes());
        b.extend_from_slice(&value.to_ne_bytes());
        assert_eq!(b.len(), EVDEV_EVENT_LEN);
        b
    }

    #[test]
    fn the_two_struct_sizes_are_what_the_abi_says() {
        assert_eq!(VIRTIO_INPUT_EVENT_LEN, 8);
        #[cfg(target_pointer_width = "64")]
        assert_eq!(EVDEV_EVENT_LEN, 24, "timeval(16) + type(2) + code(2) + value(4)");
    }

    #[test]
    fn the_wire_form_is_little_endian_in_spec_order() {
        let ev = VirtioInputEvent::new(EV_ABS, 0x35, 1770);
        assert_eq!(ev.to_le_bytes(), [0x03, 0x00, 0x35, 0x00, 0xea, 0x06, 0x00, 0x00]);
        assert_eq!(VirtioInputEvent::from_le_bytes(&ev.to_le_bytes()), ev);
    }

    #[test]
    fn a_negative_relative_delta_survives_as_twos_complement() {
        // A wheel tick or a mouse move of -1. Saturating or clamping here
        // would make the pointer only ever move right and down.
        let ev = VirtioInputEvent::new(EV_REL, 0x08, -1);
        assert_eq!(ev.value, 0xffff_ffff);
        assert_eq!(ev.to_le_bytes()[4..8], [0xff, 0xff, 0xff, 0xff]);
        assert_eq!(VirtioInputEvent::from_le_bytes(&ev.to_le_bytes()).value_i32(), -1);
    }

    #[test]
    fn a_kernel_event_decodes_with_the_timestamp_dropped() {
        let raw = kernel_input_event(1_760_000_000, 123_456, EV_KEY, 0x110, 1);
        let ev = from_evdev_bytes(&raw).expect("a whole event must decode");
        assert_eq!(ev, VirtioInputEvent::new(EV_KEY, 0x110, 1));
    }

    #[test]
    fn a_short_read_decodes_to_nothing_rather_than_to_garbage() {
        let raw = kernel_input_event(0, 0, EV_KEY, 0x110, 1);
        assert!(from_evdev_bytes(&raw[..EVDEV_EVENT_LEN - 1]).is_none());
        // ...and a stream keeps the partial tail for the next read.
        let mut stream = raw.clone();
        stream.extend_from_slice(&raw[..5]);
        let (evs, consumed) = decode_stream(&stream);
        assert_eq!(evs.len(), 1);
        assert_eq!(consumed, EVDEV_EVENT_LEN, "the 5 trailing bytes must be left alone");
    }

    /// The regression this module's header is mostly about.
    #[test]
    fn syn_report_is_forwarded_and_not_filtered_away() {
        // A realistic single-finger multitouch frame off the operator's
        // touchpad. If SYN_REPORT is dropped, the guest's input core never
        // commits the frame and the device looks enumerated but dead.
        let frame = [
            (EV_ABS, 0x2f, 0),    // ABS_MT_SLOT 0
            (EV_ABS, 0x39, 41),   // ABS_MT_TRACKING_ID
            (EV_ABS, 0x35, 885),  // ABS_MT_POSITION_X, mid-pad on a 0..1770 axis
            (EV_ABS, 0x36, 519),  // ABS_MT_POSITION_Y, mid-pad on a 0..1039 axis
            (EV_KEY, 0x14a, 1),   // BTN_TOUCH
            (EV_KEY, 0x145, 1),   // BTN_TOOL_FINGER
            (EV_SYN, 0x000, 0),   // SYN_REPORT
        ];
        let mut raw = Vec::new();
        for (k, c, v) in frame {
            raw.extend_from_slice(&kernel_input_event(1, 0, k, c, v));
        }
        let (evs, consumed) = decode_stream(&raw);
        assert_eq!(consumed, raw.len());
        assert_eq!(evs.len(), frame.len(), "every event, including SYN_REPORT");
        assert!(evs.last().unwrap().is_sync(), "the frame must end with SYN_REPORT");
        assert!(
            evs.iter().any(|e| e.kind == EV_SYN),
            "EV_SYN is advertised by NOBODY in DEVICE_CFG; a type-filter would eat it"
        );
    }

    #[test]
    fn the_evdev_encoder_round_trips_through_the_decoder() {
        let ev = VirtioInputEvent::new(EV_LED, 0x01, 1);
        let raw = to_evdev_bytes(ev);
        assert_eq!(raw.len(), EVDEV_EVENT_LEN);
        assert!(raw[..EVDEV_EVENT_LEN - 8].iter().all(|b| *b == 0), "timestamp left zero");
        assert_eq!(from_evdev_bytes(&raw), Some(ev));
    }

    #[test]
    fn the_status_queue_only_accepts_the_three_output_types() {
        for k in [EV_LED, crate::evdev::EV_SND, crate::evdev::EV_FF] {
            assert!(status_event_is_acceptable(&VirtioInputEvent::new(k, 0, 1)));
        }
        for k in [EV_SYN, EV_KEY, EV_REL, EV_ABS, crate::evdev::EV_MSC] {
            assert!(
                !status_event_is_acceptable(&VirtioInputEvent::new(k, 0, 1)),
                "a guest must not write EV type 0x{k:02x} into the operator's real device"
            );
        }
    }
}
