//! virtio-input DEVICE_CFG — the `select`/`subsel`/`size` window.
//!
//! Spec 1.2 §5.8.5. The device config space is not a flat struct: it is a
//! 136-byte *window* the driver aims by writing `select` and `subsel`,
//! after which the device fills in `size` and a 128-byte union. Every
//! answer is one evdev ioctl's worth of truth, so this module is a pure
//! function of an [`evdev::Descriptor`] — synthesis, never invention.
//!
//! ```text
//!   struct virtio_input_config {
//!       u8 select;          // offset 0   driver-written
//!       u8 subsel;          // offset 1   driver-written
//!       u8 size;            // offset 2   DEVICE-written: bytes valid in u
//!       u8 reserved[5];     // offset 3
//!       union {             // offset 8, 128 bytes
//!           char string[128];
//!           u8   bitmap[128];
//!           struct virtio_input_absinfo { le32 min,max,fuzz,flat,res; };
//!           struct virtio_input_devids  { le16 bustype,vendor,product,version; };
//!       } u;
//!   };
//! ```
//!
//! **`size == 0` means "not supported", and that is load-bearing.** The
//! guest's `virtio_input.c` discovers which event types the device has by
//! walking `subsel = 0..EV_MAX` and treating a zero size as absence —
//! there is no global EV bitmap query. So a bug that returns a plausible
//! non-zero size for an unsupported type does not produce a slightly-wrong
//! device, it produces a device claiming event types it will never emit.
//!
//! WHY THE TRIMMING RULE IS COPIED RATHER THAN INVENTED: `size` is the
//! count of MEANINGFUL bytes, trimmed to the last non-zero one. That is
//! what QEMU's `virtio-input-host` does when it forwards a real evdev node
//! (`virtio_input_bits_config`: scan for the last set byte, skip the whole
//! config entry if none). Matching it means the guest sees byte-identical
//! config from our backend and from the QEMU oracle — which is exactly
//! what makes the two-arm harness in `scripts/devmodel-vhost-input.sh` a
//! controlled experiment rather than two unrelated runs.

#![allow(dead_code)]

use crate::evdev::{AbsInfo, Descriptor, InputId, ABS_MAX, EV_MAX, EV_REP};

pub const VIRTIO_INPUT_CFG_UNSET: u8 = 0x00;
pub const VIRTIO_INPUT_CFG_ID_NAME: u8 = 0x01;
pub const VIRTIO_INPUT_CFG_ID_SERIAL: u8 = 0x02;
pub const VIRTIO_INPUT_CFG_ID_DEVIDS: u8 = 0x03;
pub const VIRTIO_INPUT_CFG_PROP_BITS: u8 = 0x10;
pub const VIRTIO_INPUT_CFG_EV_BITS: u8 = 0x11;
pub const VIRTIO_INPUT_CFG_ABS_INFO: u8 = 0x12;

/// Bytes in the union.
pub const CFG_UNION_LEN: usize = 128;
/// Offset of the union within the config space.
pub const CFG_UNION_OFFSET: usize = 8;
/// Total size of `struct virtio_input_config`. QEMU's `virtio-input`
/// realize computes exactly this (`sizeof_field(u) + 8`) and uses it as
/// the device's config length, so a mismatch here shows up as a truncated
/// or over-long `VHOST_USER_GET_CONFIG` rather than as wrong data.
pub const CFG_LEN: usize = CFG_UNION_OFFSET + CFG_UNION_LEN;

/// `struct virtio_input_absinfo` — 5 x le32.
pub const ABSINFO_LEN: usize = 20;
/// `struct virtio_input_devids` — 4 x le16.
pub const DEVIDS_LEN: usize = 8;

/// The device half of the config window: a descriptor plus the driver's
/// current aim.
///
/// Deliberately owns the descriptor by value. The alternative — borrowing
/// a live evdev node and re-running ioctls per read — would let the answer
/// change mid-negotiation, which the spec's stateful window has no way to
/// express to the driver.
#[derive(Debug, Clone)]
pub struct DeviceConfig {
    desc: Descriptor,
    /// `EVIOCGUNIQ`. Absent on both of the operator's devices, and absent
    /// is a legal answer (`size = 0`) — not a reason to synthesize one.
    serial: Option<String>,
    select: u8,
    subsel: u8,
}

/// One answer: how many bytes of the union are meaningful, and the union.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Answer {
    pub size: u8,
    pub union: [u8; CFG_UNION_LEN],
}

impl Answer {
    fn unset() -> Self {
        Answer { size: 0, union: [0u8; CFG_UNION_LEN] }
    }
    fn from_bytes(b: &[u8]) -> Self {
        // Callers below never exceed the union; the assert makes a future
        // caller that would fail here instead of truncating silently.
        assert!(b.len() <= CFG_UNION_LEN, "answer overruns the config union");
        let mut union = [0u8; CFG_UNION_LEN];
        union[..b.len()].copy_from_slice(b);
        Answer { size: b.len() as u8, union }
    }
    /// The meaningful prefix.
    pub fn bytes(&self) -> &[u8] {
        &self.union[..self.size as usize]
    }
}

/// Trim a bitmap to its last non-zero byte, QEMU's rule. An all-zero
/// bitmap yields `None` — "the device does not have this", which is the
/// same thing QEMU expresses by not adding the config entry at all.
fn trim(bits: &[u8]) -> Option<&[u8]> {
    let last = bits.iter().rposition(|b| *b != 0)?;
    Some(&bits[..=last])
}

impl DeviceConfig {
    pub fn new(desc: Descriptor) -> Self {
        DeviceConfig { desc, serial: None, select: VIRTIO_INPUT_CFG_UNSET, subsel: 0 }
    }

    pub fn with_serial(mut self, serial: Option<String>) -> Self {
        self.serial = serial;
        self
    }

    pub fn descriptor(&self) -> &Descriptor {
        &self.desc
    }

    pub fn aim(&self) -> (u8, u8) {
        (self.select, self.subsel)
    }

    /// Point the window. This is the only driver-visible mutation.
    pub fn set_aim(&mut self, select: u8, subsel: u8) {
        self.select = select;
        self.subsel = subsel;
    }

    /// What the device reports for the current aim.
    pub fn answer(&self) -> Answer {
        match self.select {
            VIRTIO_INPUT_CFG_ID_NAME => {
                let b = self.desc.name.as_bytes();
                Answer::from_bytes(&b[..b.len().min(CFG_UNION_LEN)])
            }
            VIRTIO_INPUT_CFG_ID_SERIAL => match &self.serial {
                Some(s) => {
                    let b = s.as_bytes();
                    Answer::from_bytes(&b[..b.len().min(CFG_UNION_LEN)])
                }
                // No EVIOCGUNIQ on this device. Absence is the truth.
                None => Answer::unset(),
            },
            VIRTIO_INPUT_CFG_ID_DEVIDS => {
                let id = self.desc.id;
                let mut b = [0u8; DEVIDS_LEN];
                b[0..2].copy_from_slice(&id.bustype.to_le_bytes());
                b[2..4].copy_from_slice(&id.vendor.to_le_bytes());
                b[4..6].copy_from_slice(&id.product.to_le_bytes());
                b[6..8].copy_from_slice(&id.version.to_le_bytes());
                Answer::from_bytes(&b)
            }
            VIRTIO_INPUT_CFG_PROP_BITS => match trim(&self.desc.prop_bits) {
                Some(b) => Answer::from_bytes(b),
                None => Answer::unset(),
            },
            VIRTIO_INPUT_CFG_EV_BITS => {
                let t = self.subsel as u16;
                if t > EV_MAX {
                    return Answer::unset();
                }
                match self
                    .desc
                    .code_bits
                    .iter()
                    .find(|(ty, _)| *ty == t)
                    .and_then(|(_, b)| trim(b))
                {
                    Some(b) => Answer::from_bytes(b),
                    // Includes EV_SYN: the descriptor has no code bitmap
                    // for it and neither does a real evdev node. See
                    // `ev_syn_is_the_guests_job` below.
                    None => Answer::unset(),
                }
            }
            VIRTIO_INPUT_CFG_ABS_INFO => {
                let a = self.subsel as u16;
                if a > ABS_MAX {
                    return Answer::unset();
                }
                match self.desc.abs_info.iter().find(|(x, _)| *x == a) {
                    Some((_, i)) => {
                        let mut b = [0u8; ABSINFO_LEN];
                        // `value` is deliberately NOT transported: it is a
                        // sample of where a finger was, not a property of
                        // the device, and the spec's absinfo has no field
                        // for it.
                        b[0..4].copy_from_slice(&i.minimum.to_le_bytes());
                        b[4..8].copy_from_slice(&i.maximum.to_le_bytes());
                        b[8..12].copy_from_slice(&i.fuzz.to_le_bytes());
                        b[12..16].copy_from_slice(&i.flat.to_le_bytes());
                        b[16..20].copy_from_slice(&i.resolution.to_le_bytes());
                        Answer::from_bytes(&b)
                    }
                    None => Answer::unset(),
                }
            }
            // VIRTIO_INPUT_CFG_UNSET and anything we do not implement.
            _ => Answer::unset(),
        }
    }

    /// The whole 136-byte config space as the driver would read it.
    pub fn window(&self) -> [u8; CFG_LEN] {
        let a = self.answer();
        let mut out = [0u8; CFG_LEN];
        out[0] = self.select;
        out[1] = self.subsel;
        out[2] = a.size;
        // out[3..8] reserved, stays zero.
        out[CFG_UNION_OFFSET..].copy_from_slice(&a.union);
        out
    }

    /// Read `len` bytes at `offset`, the shape both a PCI DEVICE_CFG BAR
    /// access and `VHOST_USER_GET_CONFIG` want. Out-of-range reads come
    /// back zero-filled rather than short: the transport has already
    /// promised the driver a fixed-size region.
    pub fn read(&self, offset: usize, len: usize) -> Vec<u8> {
        let w = self.window();
        let mut out = vec![0u8; len];
        if offset >= CFG_LEN {
            return out;
        }
        let n = len.min(CFG_LEN - offset);
        out[..n].copy_from_slice(&w[offset..offset + n]);
        out
    }

    /// Apply a driver write. Only `select` and `subsel` are writable; the
    /// rest of the space is device-owned and a write to it is ignored,
    /// which is what "read-only for the driver" means in practice.
    ///
    /// Returns true if the aim actually moved, so a caller can decide
    /// whether a config-generation bump is warranted.
    pub fn write(&mut self, offset: usize, data: &[u8]) -> bool {
        let (before_sel, before_sub) = (self.select, self.subsel);
        for (i, b) in data.iter().enumerate() {
            match offset + i {
                0 => self.select = *b,
                1 => self.subsel = *b,
                _ => {}
            }
        }
        (self.select, self.subsel) != (before_sel, before_sub)
    }
}

/// Replay the guest driver's probe sequence against a [`DeviceConfig`] and
/// rebuild the [`Descriptor`] it would end up with.
///
/// This is not a mock. It walks the same `select`/`subsel` sequence
/// `drivers/virtio/virtio_input.c` walks — `ID_NAME`, `ID_DEVIDS`,
/// `PROP_BITS`, then `EV_BITS` for every type `0..EV_MAX` treating a zero
/// size as absence, then `ABS_INFO` for every axis set in the EV_ABS
/// bitmap — through the real `answer()` code path. So a trimming bug, an
/// endianness flip or an off-by-one in the window shows up here as a
/// descriptor that no longer matches the measured one.
pub fn reconstruct_as_guest(cfg: &DeviceConfig) -> Descriptor {
    let mut cfg = cfg.clone();
    let mut out = Descriptor::default();

    cfg.set_aim(VIRTIO_INPUT_CFG_ID_NAME, 0);
    out.name = String::from_utf8_lossy(cfg.answer().bytes()).into_owned();

    cfg.set_aim(VIRTIO_INPUT_CFG_ID_DEVIDS, 0);
    let ids = cfg.answer();
    if ids.size as usize >= DEVIDS_LEN {
        let b = ids.bytes();
        let g = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
        out.id = InputId { bustype: g(0), vendor: g(2), product: g(4), version: g(6) };
    }

    cfg.set_aim(VIRTIO_INPUT_CFG_PROP_BITS, 0);
    out.prop_bits = vec![0u8; crate::fixture::PROP_BITMAP_BYTES];
    let props = cfg.answer();
    let n = (props.size as usize).min(out.prop_bits.len());
    out.prop_bits[..n].copy_from_slice(&props.bytes()[..n]);

    out.ev_bits = vec![0u8; crate::fixture::EV_BITMAP_BYTES];
    for t in 0..=EV_MAX {
        // The driver reads EV_REP out of order (before registering the
        // device) but through the identical query, so the result is the
        // same; replaying it in order keeps this readable.
        cfg.set_aim(VIRTIO_INPUT_CFG_EV_BITS, t as u8);
        let a = cfg.answer();
        if a.size == 0 {
            continue;
        }
        let (byte, off) = (t as usize / 8, t as usize % 8);
        out.ev_bits[byte] |= 1 << off;
        if t == EV_REP {
            // EV_REP's "bitmap" is a pair of rep parameters, not codes.
            continue;
        }
        let mut bits = vec![0u8; crate::fixture::CODE_BITMAP_BYTES];
        let n = (a.size as usize).min(bits.len());
        bits[..n].copy_from_slice(&a.bytes()[..n]);
        out.code_bits.push((t, bits));
    }

    if out.has_ev(crate::evdev::EV_ABS) {
        for a in 0..=ABS_MAX {
            if !out.has_code(crate::evdev::EV_ABS, a) {
                continue;
            }
            cfg.set_aim(VIRTIO_INPUT_CFG_ABS_INFO, a as u8);
            let ans = cfg.answer();
            if (ans.size as usize) < ABSINFO_LEN {
                continue;
            }
            let b = ans.bytes();
            let g = |i: usize| i32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
            out.abs_info.push((
                a,
                AbsInfo {
                    value: 0,
                    minimum: g(0),
                    maximum: g(4),
                    fuzz: g(8),
                    flat: g(12),
                    resolution: g(16),
                },
            ));
        }
    }
    out
}

/// systemd's `udev-builtin-input_id.c` verdict, as far as it bears on us.
///
/// The real builtin is longer, but the touchpad-vs-touchscreen fork is
/// one expression: a device with `BTN_TOOL_FINGER` and no `BTN_TOOL_PEN`
/// is a touchpad when `INPUT_PROP_DIRECT` is clear and a touchscreen when
/// it is set. Ruling `a5ed17ac` proved that empirically on this hardware
/// through real udev; this is the same rule written down so a unit test
/// can fail in milliseconds instead of waiting for a boot.
///
/// It is a PREDICTION, not the verdict. The harness gets the verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PredictedClass {
    Touchpad,
    Touchscreen,
    Other,
}

pub fn predict_udev_class(d: &Descriptor) -> PredictedClass {
    const BTN_TOOL_FINGER: u16 = 0x145;
    const BTN_TOOL_PEN: u16 = 0x140;
    const BTN_TOUCH: u16 = 0x14a;
    const INPUT_PROP_DIRECT: u16 = 1;
    const ABS_MT_POSITION_X: u16 = 0x35;

    let ev_abs = crate::evdev::EV_ABS;
    let ev_key = crate::evdev::EV_KEY;
    if !d.has_ev(ev_abs) {
        return PredictedClass::Other;
    }
    let has_mt = d.has_code(ev_abs, ABS_MT_POSITION_X);
    let finger_no_pen = d.has_code(ev_key, BTN_TOOL_FINGER) && !d.has_code(ev_key, BTN_TOOL_PEN);
    let direct = d.has_prop(INPUT_PROP_DIRECT);

    if finger_no_pen && !direct {
        PredictedClass::Touchpad
    } else if direct && (has_mt || d.has_code(ev_key, BTN_TOUCH)) {
        PredictedClass::Touchscreen
    } else {
        PredictedClass::Other
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evdev::{EV_ABS, EV_KEY, EV_MSC, EV_SYN};
    use crate::fixture;

    fn touchpad() -> DeviceConfig {
        DeviceConfig::new(fixture::precision_5770_touchpad())
    }

    #[test]
    fn the_config_space_is_exactly_136_bytes() {
        // QEMU's virtio-input computes cfg_size as sizeof(union) + 8 and
        // uses it verbatim for VHOST_USER_GET_CONFIG. If this drifts, the
        // frontend and the backend disagree about the length of every
        // config message.
        assert_eq!(CFG_LEN, 136);
        assert_eq!(CFG_UNION_OFFSET, 8);
        assert_eq!(std::mem::size_of_val(&touchpad().window()), CFG_LEN);
    }

    #[test]
    fn an_unaimed_window_reports_nothing() {
        let c = touchpad();
        let w = c.window();
        assert_eq!(w[0], VIRTIO_INPUT_CFG_UNSET);
        assert_eq!(w[2], 0, "size must be 0 until the driver aims the window");
        assert!(w[8..].iter().all(|b| *b == 0), "the union must be zero when unset");
    }

    #[test]
    fn the_name_comes_back_unterminated_and_measured() {
        let mut c = touchpad();
        c.set_aim(VIRTIO_INPUT_CFG_ID_NAME, 0);
        let a = c.answer();
        assert_eq!(a.bytes(), b"VEN_06CB:00 06CB:CE7E Touchpad");
        assert_eq!(a.size as usize, "VEN_06CB:00 06CB:CE7E Touchpad".len());
        assert_eq!(
            a.union[a.size as usize], 0,
            "the spec carries a length, not a NUL — but the tail must still be clean"
        );
    }

    #[test]
    fn a_device_with_no_serial_says_so_instead_of_inventing_one() {
        let mut c = touchpad();
        c.set_aim(VIRTIO_INPUT_CFG_ID_SERIAL, 0);
        assert_eq!(c.answer().size, 0);

        let mut c = touchpad().with_serial(Some("ABC123".into()));
        c.set_aim(VIRTIO_INPUT_CFG_ID_SERIAL, 0);
        assert_eq!(c.answer().bytes(), b"ABC123");
    }

    #[test]
    fn devids_are_little_endian_in_spec_order() {
        let mut c = touchpad();
        c.set_aim(VIRTIO_INPUT_CFG_ID_DEVIDS, 0);
        let a = c.answer();
        assert_eq!(a.size as usize, DEVIDS_LEN);
        // bustype BUS_I2C=0x18, vendor Synaptics 0x06cb, product 0xce7e,
        // version 0x0100 — byte order matters: a big-endian slip here
        // hands the guest vendor 0xcb06, which no hwdb entry matches.
        assert_eq!(a.bytes(), &[0x18, 0x00, 0xcb, 0x06, 0x7e, 0xce, 0x00, 0x01]);
    }

    #[test]
    fn prop_bits_carry_pointer_and_buttonpad_and_not_direct() {
        let mut c = touchpad();
        c.set_aim(VIRTIO_INPUT_CFG_PROP_BITS, 0);
        let a = c.answer();
        assert_eq!(a.size, 1, "0x05 fits in one byte; trailing zeros are trimmed");
        assert_eq!(a.bytes(), &[0x05]);
        assert_eq!(a.bytes()[0] & 0b10, 0, "INPUT_PROP_DIRECT must not be set");
    }

    #[test]
    fn ev_bits_answers_zero_for_every_type_the_device_lacks() {
        let mut c = touchpad();
        // The touchpad has KEY, ABS, MSC. Everything else must be zero —
        // the guest's ONLY way to learn a type is absent.
        let present = [EV_KEY, EV_ABS, EV_MSC];
        for t in 0..=EV_MAX {
            c.set_aim(VIRTIO_INPUT_CFG_EV_BITS, t as u8);
            let size = c.answer().size;
            if present.contains(&t) {
                assert!(size > 0, "EV type 0x{t:02x} must be advertised");
            } else {
                assert_eq!(size, 0, "EV type 0x{t:02x} must report absent");
            }
        }
    }

    #[test]
    fn ev_syn_is_the_guests_job_not_ours() {
        // A real evdev node has no EVIOCGBIT(EV_SYN) code bitmap, so we
        // report size 0 — exactly as QEMU's virtio-input-host does. The
        // guest still gets EV_SYN because input_register_device() sets it
        // unconditionally for every device.
        //
        // BELIEVED FROM SOURCE, NOT VERIFIED HERE: the harness checks it
        // for real by reading the guest's /proc/bus/input/devices EV= mask
        // and asserting bit 0. If that ever comes back clear, SYN_REPORT
        // would be filtered and the device would look frozen.
        let mut c = touchpad();
        c.set_aim(VIRTIO_INPUT_CFG_EV_BITS, EV_SYN as u8);
        assert_eq!(c.answer().size, 0);
    }

    #[test]
    fn absinfo_replays_the_measured_ranges_and_only_real_axes() {
        let mut c = touchpad();
        c.set_aim(VIRTIO_INPUT_CFG_ABS_INFO, 0x00);
        let a = c.answer();
        assert_eq!(a.size as usize, ABSINFO_LEN);
        let b = a.bytes();
        let g = |i: usize| i32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        assert_eq!((g(0), g(4)), (0, 1770), "ABS_X 0..1770 — MEASURED, not 1224");
        assert_eq!(g(16), 12, "resolution 12 units/mm");

        c.set_aim(VIRTIO_INPUT_CFG_ABS_INFO, 0x01);
        let b = c.answer();
        let y_max = i32::from_le_bytes([b.bytes()[4], b.bytes()[5], b.bytes()[6], b.bytes()[7]]);
        assert_eq!(y_max, 1039, "ABS_Y 0..1039 — MEASURED, not 704");

        // ABS_PRESSURE (0x18) is not on this touchpad.
        c.set_aim(VIRTIO_INPUT_CFG_ABS_INFO, 0x18);
        assert_eq!(c.answer().size, 0, "an axis the device lacks must report absent");
        // ...and neither is an out-of-range subsel.
        c.set_aim(VIRTIO_INPUT_CFG_ABS_INFO, 0xff);
        assert_eq!(c.answer().size, 0);
    }

    #[test]
    fn five_multitouch_slots_survive_the_window() {
        let mut c = touchpad();
        c.set_aim(VIRTIO_INPUT_CFG_ABS_INFO, 0x2f); // ABS_MT_SLOT
        let b = c.answer();
        let max = i32::from_le_bytes([b.bytes()[4], b.bytes()[5], b.bytes()[6], b.bytes()[7]]);
        assert_eq!(max, 4, "slots 0..=4 is five contacts");
    }

    #[test]
    fn the_driver_can_only_move_the_aim() {
        let mut c = touchpad();
        assert!(c.write(0, &[VIRTIO_INPUT_CFG_ABS_INFO, 0x35]));
        assert_eq!(c.aim(), (VIRTIO_INPUT_CFG_ABS_INFO, 0x35));
        // Writing the same aim again is not a change.
        assert!(!c.write(0, &[VIRTIO_INPUT_CFG_ABS_INFO, 0x35]));
        // A write into size/reserved/union is device-owned and ignored.
        let before = c.window();
        assert!(!c.write(2, &[0xff; 8]));
        assert_eq!(c.window(), before, "only select and subsel are driver-writable");
    }

    #[test]
    fn reads_outside_the_window_are_zero_filled_not_short() {
        let c = touchpad();
        assert_eq!(c.read(0, CFG_LEN).len(), CFG_LEN);
        assert_eq!(c.read(CFG_LEN - 2, 8), vec![0u8; 8]);
        assert_eq!(c.read(9999, 4), vec![0u8; 4]);
    }

    /// The one that matters: drive the REAL window through the REAL
    /// answer path exactly as `virtio_input.c` does, and check the device
    /// the guest ends up holding is the device the operator measured.
    #[test]
    fn a_guest_reconstructs_the_measured_touchpad_byte_for_byte() {
        let measured = fixture::precision_5770_touchpad();
        let got = reconstruct_as_guest(&DeviceConfig::new(measured.clone()));

        assert_eq!(got.name, measured.name);
        assert_eq!(got.id, measured.id);
        assert_eq!(got.prop_bits, measured.prop_bits, "PROP bits are the whole pivot");
        assert_eq!(got.abs_info, measured.abs_info, "every axis range, verbatim");

        // Code bitmaps must match for every type the device really has.
        for (t, bits) in &measured.code_bits {
            let mine = got.code_bits.iter().find(|(x, _)| x == t).map(|(_, b)| b);
            assert_eq!(mine, Some(bits), "code bitmap for EV type 0x{t:02x}");
        }

        // ev_bits differ in exactly one bit, EV_SYN, and only because the
        // guest's input core sets that one itself. Assert the difference
        // is EXACTLY that — anything else is a real loss.
        let mut expected = measured.ev_bits.clone();
        expected[0] &= !(1 << EV_SYN);
        assert_eq!(
            got.ev_bits, expected,
            "the config window must carry every event type except EV_SYN"
        );
    }

    #[test]
    fn the_reconstructed_touchpad_predicts_touchpad_and_the_direct_variant_does_not() {
        // Arm 1: the measured touchpad, through the window.
        let pad = reconstruct_as_guest(&DeviceConfig::new(fixture::precision_5770_touchpad()));
        assert_eq!(predict_udev_class(&pad), PredictedClass::Touchpad);

        // Arm 2: the SAME device with INPUT_PROP_DIRECT added — kbdif's
        // forced shape. Without this control the test proves nothing
        // about our bits and everything about a permissive predicate.
        let mut direct = fixture::precision_5770_touchpad();
        direct.prop_bits[0] |= 1 << 1;
        let via_window = reconstruct_as_guest(&DeviceConfig::new(direct));
        assert_eq!(predict_udev_class(&via_window), PredictedClass::Touchscreen);

        // Arm 3: the operator's real touchscreen, unmodified.
        let ts = reconstruct_as_guest(&DeviceConfig::new(fixture::precision_5770_touchscreen()));
        assert_eq!(predict_udev_class(&ts), PredictedClass::Touchscreen);
    }

    #[test]
    fn the_measured_touchscreen_also_survives_the_window() {
        let measured = fixture::precision_5770_touchscreen();
        let got = reconstruct_as_guest(&DeviceConfig::new(measured.clone()));
        assert_eq!(got.abs_info, measured.abs_info, "11 axes including TOOL_X/Y");
        assert_eq!(got.prop_bits, measured.prop_bits);
        assert_eq!(got.name, "ELAN2097:00 04F3:2A15");
    }
}
