//! Parse a measured evdev fixture back into a [`Descriptor`].
//!
//! WHY THIS EXISTS, and it is not a convenience. `evdev::render_fixture`
//! is a one-way door: it turns a real device into reviewable text, and
//! then every consumer that wants those numbers has to retype them.
//! `uinput-verdict.rs` retyped them, and the first attempt at Phase D's
//! ranges was **1224x704 when the real panel is 1770x1039** (ruling
//! `786583c7`). A test built on retyped numbers passes against a fiction.
//!
//! So the fixture file is the single source of truth and this is the only
//! way in. `render_fixture(parse(text)) == text` is asserted below, which
//! makes the pair a lossless round trip: if the parser ever drifts from
//! the renderer, the round-trip test fails rather than a device model
//! silently advertising something nobody measured.
//!
//! The format is deliberately not JSON — see `evdev::render_fixture`.
//! It is line-oriented, `#` comments and blank lines ignored, with
//! `# ---- /dev/input/eventN ----` starting a new device section.

#![allow(dead_code)]

use crate::evdev::{AbsInfo, Descriptor, ABS_MAX, EV_MAX, INPUT_PROP_MAX};

/// Bytes in a per-type code bitmap. `0x300` codes covers `KEY_MAX`
/// (`0x2ff`), the largest of any event type — the same width
/// `evdev::read_descriptor` allocates, and the round trip depends on the
/// two agreeing.
pub const CODE_BITMAP_BYTES: usize = 0x300 / 8;
/// Bytes in the `INPUT_PROP_*` bitmap.
pub const PROP_BITMAP_BYTES: usize = (INPUT_PROP_MAX as usize / 8) + 1;
/// Bytes in the `EV_*` bitmap.
pub const EV_BITMAP_BYTES: usize = (EV_MAX as usize / 8) + 1;

/// The measured Precision-5770 fixture, compiled in so tests are hermetic
/// and need neither the operator's hardware nor a working `$CWD`.
pub const PRECISION_5770: &str = include_str!("../fixtures/precision-5770-input.txt");

/// One device section of a fixture file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixtureDevice {
    /// The `/dev/input/eventN` path the section was captured from, when
    /// the `# ---- path ----` banner named one.
    pub node: Option<String>,
    pub descriptor: Descriptor,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ParseError {
    pub line_no: usize,
    pub line: String,
    pub why: String,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "fixture line {}: {} — {:?}", self.line_no, self.why, self.line)
    }
}

fn err<T>(line_no: usize, line: &str, why: impl Into<String>) -> Result<T, ParseError> {
    Err(ParseError { line_no, line: line.to_string(), why: why.into() })
}

/// `# ---- /dev/input/event8 ----` -> `/dev/input/event8`.
fn section_banner(line: &str) -> Option<String> {
    let t = line.trim_start_matches('#').trim();
    let t = t.strip_prefix("----")?.trim_end_matches('-').trim();
    if t.is_empty() { None } else { Some(t.to_string()) }
}

/// Undo `format!("{:?}")` on a `String` — only the escapes Rust's Debug
/// impl can actually emit for a device name.
fn unquote(s: &str, line_no: usize, line: &str) -> Result<String, ParseError> {
    let body = match s.strip_prefix('"').and_then(|b| b.strip_suffix('"')) {
        Some(b) => b,
        None => return err(line_no, line, "name must be a quoted string"),
    };
    let mut out = String::with_capacity(body.len());
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some(other) => return err(line_no, line, format!("unsupported escape \\{other}")),
            None => return err(line_no, line, "trailing backslash"),
        }
    }
    Ok(out)
}

fn parse_u16_hex(s: &str, line_no: usize, line: &str) -> Result<u16, ParseError> {
    let t = s.trim().trim_start_matches("0x");
    u16::from_str_radix(t, 16).or_else(|_| err(line_no, line, "expected a 16-bit hex value"))
}

fn parse_i32(s: &str, line_no: usize, line: &str) -> Result<i32, ParseError> {
    s.trim().parse::<i32>().or_else(|_| err(line_no, line, "expected a decimal i32"))
}

/// Inverse of `evdev::render_fixture`'s `hex()`, which prints the byte
/// array REVERSED (most significant byte first, like a number) — so
/// `prop_bits = [0x05, 0, 0, 0]` renders as `0x00000005`. Reading it as a
/// plain byte stream would put `INPUT_PROP_POINTER` in the wrong byte and
/// hand the guest a device with no properties at all.
fn parse_bitmap_hex(
    s: &str,
    want_len: usize,
    line_no: usize,
    line: &str,
) -> Result<Vec<u8>, ParseError> {
    let t = s.trim();
    let t = match t.strip_prefix("0x") {
        Some(t) => t,
        None => return err(line_no, line, "bitmap must start with 0x"),
    };
    if t.is_empty() || t.len() % 2 != 0 {
        return err(line_no, line, "bitmap needs an even, non-zero number of hex digits");
    }
    let mut bytes = Vec::with_capacity(t.len() / 2);
    for pair in t.as_bytes().chunks(2) {
        let pair = std::str::from_utf8(pair).unwrap_or("");
        match u8::from_str_radix(pair, 16) {
            Ok(b) => bytes.push(b),
            Err(_) => return err(line_no, line, "bitmap contains a non-hex digit"),
        }
    }
    bytes.reverse();
    if bytes.len() != want_len {
        return err(
            line_no,
            line,
            format!("bitmap is {} bytes, expected {want_len}", bytes.len()),
        );
    }
    Ok(bytes)
}

fn set_bit(bits: &mut [u8], n: u16) -> bool {
    let (byte, off) = (n as usize / 8, n as usize % 8);
    match bits.get_mut(byte) {
        Some(b) => {
            *b |= 1 << off;
            true
        }
        None => false,
    }
}

/// `codes[ev=0x01] (7 set) = 0x110 0x145 ...` -> `(EV_KEY, bitmap)`.
///
/// The declared count is CHECKED against the codes that follow, not
/// trusted: a hand-edited fixture that drops a code is exactly the kind of
/// silent truncation this whole module exists to prevent.
fn parse_codes(
    key: &str,
    value: &str,
    line_no: usize,
    line: &str,
) -> Result<(u16, Vec<u8>), ParseError> {
    // key looks like `codes[ev=0x01] (7 set)`
    let (bracket, rest) = match key.strip_prefix("codes[ev=").and_then(|r| r.split_once(']')) {
        Some(p) => p,
        None => return err(line_no, line, "malformed codes[] key"),
    };
    let ev = parse_u16_hex(bracket, line_no, line)?;

    let declared: Option<usize> = rest
        .trim()
        .strip_prefix('(')
        .and_then(|r| r.strip_suffix("set)"))
        .and_then(|n| n.trim().parse().ok());

    let mut bits = vec![0u8; CODE_BITMAP_BYTES];
    let mut count = 0usize;
    for tok in value.split_whitespace() {
        let c = parse_u16_hex(tok, line_no, line)?;
        if !set_bit(&mut bits, c) {
            return err(line_no, line, format!("code 0x{c:x} is past the {CODE_BITMAP_BYTES}-byte bitmap"));
        }
        count += 1;
    }
    if let Some(d) = declared
        && d != count
    {
        return err(line_no, line, format!("header says {d} codes set, {count} listed"));
    }
    Ok((ev, bits))
}

/// `abs[0x00] min=0 max=1770 fuzz=0 flat=0 res=12` -> `(ABS_X, AbsInfo)`.
///
/// `value` (the axis's CURRENT position) is deliberately not in the
/// fixture and stays zero: it is a sample, not a property, and replaying
/// one machine's instantaneous finger position onto a guest would be
/// noise dressed as configuration.
fn parse_abs(key: &str, value: &str, line_no: usize, line: &str) -> Result<(u16, AbsInfo), ParseError> {
    let inner = match key.strip_prefix("abs[").and_then(|r| r.strip_suffix(']')) {
        Some(i) => i,
        None => return err(line_no, line, "malformed abs[] key"),
    };
    let axis = parse_u16_hex(inner, line_no, line)?;
    if axis > ABS_MAX {
        return err(line_no, line, format!("axis 0x{axis:x} exceeds ABS_MAX"));
    }

    let mut info = AbsInfo::default();
    let mut seen = 0u8;
    for tok in value.split_whitespace() {
        let (k, v) = match tok.split_once('=') {
            Some(kv) => kv,
            None => return err(line_no, line, format!("expected key=value, got {tok:?}")),
        };
        let n = parse_i32(v, line_no, line)?;
        match k {
            "min" => { info.minimum = n; seen |= 1 }
            "max" => { info.maximum = n; seen |= 2 }
            "fuzz" => { info.fuzz = n; seen |= 4 }
            "flat" => { info.flat = n; seen |= 8 }
            "res" => { info.resolution = n; seen |= 16 }
            other => return err(line_no, line, format!("unknown absinfo field {other:?}")),
        }
    }
    if seen != 31 {
        return err(line_no, line, "absinfo needs all of min/max/fuzz/flat/res");
    }
    Ok((axis, info))
}

/// Parse a whole fixture file into its device sections, in file order.
pub fn parse(text: &str) -> Result<Vec<FixtureDevice>, ParseError> {
    let mut out: Vec<FixtureDevice> = Vec::new();
    let mut node: Option<String> = None;
    let mut cur: Option<Descriptor> = None;

    // A section ends when the next banner or EOF arrives; `flush` is the
    // single place that decides a device is complete, so an unterminated
    // last section is not silently dropped.
    macro_rules! flush {
        () => {
            if let Some(d) = cur.take() {
                out.push(FixtureDevice { node: node.take(), descriptor: d });
            }
        };
    }

    for (i, raw) in text.lines().enumerate() {
        let line_no = i + 1;
        let line = raw.trim_end();
        if line.trim().is_empty() {
            continue;
        }
        if line.trim_start().starts_with('#') {
            if let Some(banner) = section_banner(line) {
                // Only a banner that names a device node opens a section;
                // the file's prose header uses plain `#` comments.
                if banner.starts_with('/') {
                    flush!();
                    node = Some(banner);
                    cur = Some(Descriptor::default());
                }
            }
            continue;
        }

        // Key/value splitting is per-shape, because `=` is NOT a reliable
        // separator in this format:
        //   `codes[ev=0x01] (7 set) = ...`  has an `=` inside the key
        //   `abs[0x00] min=0 max=1770 ...`  has no separator `=` at all;
        //                                   the value is itself key=value
        // A naive `split_once('=')` produces the keys `codes[ev` and
        // `abs[0x00] min`, both of which fail — but only after the file
        // has been half-read, which is the worst place to notice.
        let trimmed = line.trim_start();
        let (key, value) = if trimmed.starts_with("abs[") {
            match trimmed.find(']') {
                Some(i) => (trimmed[..=i].trim(), trimmed[i + 1..].trim()),
                None => return err(line_no, line, "abs[ key is not closed"),
            }
        } else {
            // First TOP-LEVEL `=`, i.e. one outside any `[...]`.
            let mut depth = 0i32;
            let mut split = None;
            for (i, b) in trimmed.as_bytes().iter().enumerate() {
                match b {
                    b'[' => depth += 1,
                    b']' => depth -= 1,
                    b'=' if depth == 0 => {
                        split = Some(i);
                        break;
                    }
                    _ => {}
                }
            }
            match split {
                Some(i) => (trimmed[..i].trim(), trimmed[i + 1..].trim()),
                None => return err(line_no, line, "expected key = value"),
            }
        };

        // A field with no banner ahead of it still describes a device —
        // accept it so a single-device fixture needs no ceremony.
        if cur.is_none() {
            cur = Some(Descriptor::default());
        }
        let d = cur.as_mut().expect("just ensured");

        if key.starts_with("codes[") {
            let (ev, bits) = parse_codes(key, value, line_no, line)?;
            if d.code_bits.iter().any(|(t, _)| *t == ev) {
                return err(line_no, line, format!("duplicate codes[ev=0x{ev:02x}]"));
            }
            d.code_bits.push((ev, bits));
        } else if key.starts_with("abs[") {
            let (axis, info) = parse_abs(key, value, line_no, line)?;
            if d.abs_info.iter().any(|(a, _)| *a == axis) {
                return err(line_no, line, format!("duplicate abs[0x{axis:02x}]"));
            }
            d.abs_info.push((axis, info));
        } else {
            match key {
                "name" => d.name = unquote(value, line_no, line)?,
                "bustype" => d.id.bustype = parse_u16_hex(value, line_no, line)?,
                "vendor" => d.id.vendor = parse_u16_hex(value, line_no, line)?,
                "product" => d.id.product = parse_u16_hex(value, line_no, line)?,
                "version" => d.id.version = parse_u16_hex(value, line_no, line)?,
                "prop" => d.prop_bits = parse_bitmap_hex(value, PROP_BITMAP_BYTES, line_no, line)?,
                "ev" => d.ev_bits = parse_bitmap_hex(value, EV_BITMAP_BYTES, line_no, line)?,
                other => return err(line_no, line, format!("unknown field {other:?}")),
            }
        }
    }
    flush!();

    for dev in &out {
        if dev.descriptor.prop_bits.is_empty() || dev.descriptor.ev_bits.is_empty() {
            return Err(ParseError {
                line_no: 0,
                line: dev.node.clone().unwrap_or_default(),
                why: "device section is missing prop or ev — a descriptor without them \
                      would advertise a device with no properties and no event types"
                    .to_string(),
            });
        }
    }
    Ok(out)
}

/// The one device Phase D is about: the section whose node ends in
/// `event8`, i.e. the operator's real touchpad.
pub fn precision_5770_touchpad() -> Descriptor {
    let devs = parse(PRECISION_5770).expect("the compiled-in fixture must parse");
    devs.into_iter()
        .find(|d| d.node.as_deref() == Some("/dev/input/event8"))
        .expect("the compiled-in fixture must contain the event8 touchpad")
        .descriptor
}

/// The measured touchscreen (`event4`) — the control arm.
pub fn precision_5770_touchscreen() -> Descriptor {
    let devs = parse(PRECISION_5770).expect("the compiled-in fixture must parse");
    devs.into_iter()
        .find(|d| d.node.as_deref() == Some("/dev/input/event4"))
        .expect("the compiled-in fixture must contain the event4 touchscreen")
        .descriptor
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evdev::{render_fixture, InputId, EV_ABS, EV_KEY, EV_MSC};

    #[test]
    fn the_measured_fixture_parses_into_three_devices() {
        let devs = parse(PRECISION_5770).expect("fixture must parse");
        let nodes: Vec<_> = devs.iter().map(|d| d.node.as_deref().unwrap_or("?")).collect();
        assert_eq!(
            nodes,
            ["/dev/input/event8", "/dev/input/event7", "/dev/input/event4"],
            "sections must come back in file order, with their node banners"
        );
    }

    /// THE test this module exists for. If the parser and the renderer
    /// ever disagree — a reversed bitmap, a dropped axis, a truncated
    /// bitmap width — the device model would advertise something nobody
    /// measured, and every downstream test would pass against it.
    #[test]
    fn parse_then_render_is_a_lossless_round_trip() {
        let devs = parse(PRECISION_5770).expect("fixture must parse");

        // Rebuild the file's non-comment body, section by section, in
        // order, and compare against the original's non-comment lines.
        let mut rendered = String::new();
        for d in &devs {
            rendered.push_str(&render_fixture(&d.descriptor));
        }
        let original: String = PRECISION_5770
            .lines()
            .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
            .map(|l| format!("{}\n", l.trim_end()))
            .collect();

        assert_eq!(rendered, original, "render(parse(fixture)) must equal the fixture");
    }

    #[test]
    fn the_touchpad_carries_the_measured_values_not_placeholders() {
        let d = precision_5770_touchpad();
        assert_eq!(d.name, "VEN_06CB:00 06CB:CE7E Touchpad");
        assert_eq!(d.id, InputId { bustype: 0x0018, vendor: 0x06cb, product: 0xce7e, version: 0x0100 });

        // The bit the whole pivot turns on.
        assert!(d.has_prop(0), "INPUT_PROP_POINTER");
        assert!(d.has_prop(2), "INPUT_PROP_BUTTONPAD");
        assert!(!d.has_prop(1), "INPUT_PROP_DIRECT must be ABSENT — this is a touchpad");

        assert!(d.has_ev(EV_KEY) && d.has_ev(EV_ABS) && d.has_ev(EV_MSC));
        assert!(d.has_code(EV_KEY, 0x145), "BTN_TOOL_FINGER");
        assert!(!d.has_code(EV_KEY, 0x140), "BTN_TOOL_PEN must be ABSENT");

        // MEASURED. Ra's placeholders were 1224x704; the panel is not.
        let abs = |a: u16| d.abs_info.iter().find(|(x, _)| *x == a).map(|(_, i)| *i)
            .unwrap_or_else(|| panic!("axis 0x{a:02x} missing"));
        assert_eq!((abs(0x00).maximum, abs(0x00).resolution), (1770, 12), "ABS_X");
        assert_eq!((abs(0x01).maximum, abs(0x01).resolution), (1039, 12), "ABS_Y");
        assert_eq!(abs(0x2f).maximum, 4, "ABS_MT_SLOT — 5 contacts, slots 0..=4");
        assert_eq!((abs(0x35).maximum, abs(0x36).maximum), (1770, 1039), "ABS_MT_POSITION_X/Y");
        assert_eq!(abs(0x39).maximum, 65535, "ABS_MT_TRACKING_ID");
    }

    #[test]
    fn the_touchscreen_control_arm_is_direct() {
        let d = precision_5770_touchscreen();
        assert!(d.has_prop(1), "INPUT_PROP_DIRECT — this one really is a touchscreen");
        assert!(!d.has_code(EV_KEY, 0x145), "no BTN_TOOL_FINGER");
        assert!(d.has_code(EV_KEY, 0x14a), "BTN_TOUCH");
        assert_eq!(d.abs_info.len(), 11);
    }

    #[test]
    fn a_reversed_bitmap_would_be_caught() {
        // 0x00000005 must land in byte 0, not byte 3. Byte 3 would mean
        // INPUT_PROP_* bits 24 and 26 — a device with no POINTER and no
        // BUTTONPAD, which udev would refuse to call a touchpad.
        let bits = parse_bitmap_hex("0x00000005", 4, 1, "").unwrap();
        assert_eq!(bits, vec![0x05, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn a_miscounted_codes_line_is_rejected_not_silently_truncated() {
        let text = "\
name    = \"x\"
bustype = 0x0000
vendor  = 0x0000
product = 0x0000
version = 0x0000
prop    = 0x00000000
ev      = 0x00000003
codes[ev=0x01] (3 set) = 0x110 0x145
";
        let e = parse(text).expect_err("count mismatch must fail");
        assert!(e.why.contains("3 codes set, 2 listed"), "{e}");
    }

    #[test]
    fn a_section_without_prop_or_ev_is_rejected() {
        let text = "# ---- /dev/input/event0 ----\nname = \"x\"\n";
        assert!(parse(text).is_err(), "a descriptor with no bitmaps is not a device");
    }

    #[test]
    fn unknown_fields_fail_loudly_rather_than_being_ignored() {
        let text = "name = \"x\"\nwibble = 0x01\n";
        let e = parse(text).expect_err("unknown key must fail");
        assert!(e.why.contains("wibble"), "{e}");
    }
}
