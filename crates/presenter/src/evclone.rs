//! evclone — dom0's pointer devices, cloned FAITHFULLY into the guest.
//!
//! libinput lives in the guest, and it can only give stock Ubuntu touchpad
//! behaviour (tap-to-click, two-finger scroll, gestures, acceleration) if
//! the guest sees a real touchpad: same identity, same capability bits,
//! same absinfo, same INPUT_PROP — so dom0 must never translate touchpad
//! events. kbdif cannot express a touchpad at all (no INPUT_PROP, no
//! absinfo), so the pad was dropped and the forwarded mouse node never
//! emitted. This module ships each pointer/touchpad/touchscreen's
//! descriptor plus its raw evdev events over TCP; the guest re-creates
//! them through uinput (`rotten-apple input-clone`). dom0 keeps ownership
//! (EVIOCGRAB follows panel possession) and the keyboard stays on kbdif,
//! which carries the Super+Shift+Esc escape. virtio-input will later
//! replace the TCP transport; the descriptor and event shapes carry over.
//!
//! # Wire format (version 2)
//! A byte stream of frames, all integers little-endian:
//! ```text
//! frame   := u32 payload_len | payload          (payload_len <= MAX_FRAME)
//! payload := u8 kind | body
//! AUTH    (kind 4) := b"RAEV" | 64 hex bytes    -- client's first and ONLY frame
//! HELLO   (kind 1) := b"RAEV" | u16 version     -- server's first frame
//! DEVICE  (kind 2) := u8 dev_id
//!                     u16 name_len | name (UTF-8, lossy)
//!                     u16 bustype | u16 vendor | u16 product | u16 version
//!                     7 x ( u16 len | bytes )   -- bitmaps, in this order:
//!                           EV, KEY, REL, ABS, MSC, SW, PROP
//!                           (kernel layout: bit n = byte n/8, bit n%8)
//!                     u8 abs_count
//!                     abs_count x ( u16 code | i32 value, min, max,
//!                                   fuzz, flat, resolution )
//! EVENTS  (kind 3) := u8 dev_id | u16 count
//!                     count x ( u16 type | u16 code | i32 value )
//! ```
//! Timestamps are not carried: the guest's kernel stamps events on write.
//! The client sends AUTH; the server answers with HELLO, then one DEVICE per
//! cloned node, then EVENTS for as long as the panel is possessed.
//!
//! # Who may connect
//! Every guest on the bridge can reach the port, so reaching it proves
//! nothing. The presenter puts a fresh random token in its own guest's
//! xenstore area, readable by that domain and dom0 only
//! ([`TOKEN_NODE`]), and says nothing at all to a peer that cannot
//! repeat it. This identifies the guest; it does not encrypt the link, so a
//! guest able to intercept its neighbour's bridge traffic is out of scope.
//!
//! # Transport
//! TCP [`EVCLONE_PORT`] on the bridge address [`EVCLONE_BIND_ADDR`]
//! (the guest reaches dom0 there; verified on metal). Bound to the bridge
//! address, never 0.0.0.0: the bridge is the guest's only path in.

use std::io::{self, Read, Write};

// ------------------------------------------------------------- policy

/// Master switch for evclone. When true the presenter serves pointer and
/// touch devices over [`serve`] AND kbdif forwards keyboards only (so the
/// guest never gets double input). Flip to false to revert to the old
/// all-over-kbdif behaviour; nothing else needs to change.
pub const EVCLONE_ENABLED: bool = true;

/// TCP port the dom0 evclone server listens on.
pub const EVCLONE_PORT: u16 = 7845;

/// The dom0 side of the Xen bridge, where the guest reaches us.
pub const EVCLONE_BIND_ADDR: &str = "10.42.0.1";

/// Wire protocol version, carried in HELLO.
pub const WIRE_VERSION: u16 = 2;

/// Token node, relative to the guest's own `/local/domain/<id>`: exactly the
/// path a guest-side xenstore client resolves by itself.
pub const TOKEN_NODE: &str = "data/rotten-apple/evclone-token";
/// Where to connect to, if not [`EVCLONE_PORT`]: every desktop has its own.
pub const PORT_NODE: &str = "data/rotten-apple/evclone-port";

/// Hex characters in a token (256 bits).
pub const TOKEN_LEN: usize = 64;

/// A peer gets this long to authenticate; it blocks the next one meanwhile.
const AUTH_DEADLINE: std::time::Duration = std::time::Duration::from_secs(1);

const MAGIC: &[u8; 4] = b"RAEV";

/// Upper bound on a frame's payload. A descriptor is well under 2 KiB and
/// an event batch is bounded by `MAX_BATCH`; anything bigger is corruption.
pub const MAX_FRAME: usize = 64 * 1024;

/// Events per EVENTS frame (also keeps frames far below `MAX_FRAME`).
const MAX_BATCH: usize = 1024;

const KIND_HELLO: u8 = 1;
const KIND_DEVICE: u8 = 2;
const KIND_EVENTS: u8 = 3;
const KIND_AUTH: u8 = 4;

// linux/input-event-codes.h
pub const EV_SYN: u16 = 0x00;
pub const EV_KEY: u16 = 0x01;
pub const EV_REL: u16 = 0x02;
pub const EV_ABS: u16 = 0x03;
pub const EV_MSC: u16 = 0x04;
pub const EV_SW: u16 = 0x05;
pub const REL_X: u16 = 0x00;
pub const ABS_X: u16 = 0x00;
pub const ABS_MT_SLOT: u16 = 0x2f;
pub const ABS_MT_POSITION_X: u16 = 0x35;
pub const ABS_MT_TRACKING_ID: u16 = 0x39;
pub const SYN_REPORT: u16 = 0x00;
pub const INPUT_PROP_ACCELEROMETER: u16 = 0x06;

// ------------------------------------------------------------- types

/// `struct input_absinfo` (linux/input.h), field order preserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AbsInfo {
    pub value: i32,
    pub minimum: i32,
    pub maximum: i32,
    pub fuzz: i32,
    pub flat: i32,
    pub resolution: i32,
}

/// Everything the guest needs to re-create one evdev node.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeviceDescriptor {
    /// Multiplexing id, unique within one connection.
    pub id: u8,
    pub name: String,
    /// `struct input_id`.
    pub bustype: u16,
    pub vendor: u16,
    pub product: u16,
    pub version: u16,
    /// Kernel-layout bitmaps (bit n = byte n/8, bit n%8).
    pub ev: Vec<u8>,
    pub key: Vec<u8>,
    pub rel: Vec<u8>,
    pub abs: Vec<u8>,
    pub msc: Vec<u8>,
    pub sw: Vec<u8>,
    pub prop: Vec<u8>,
    /// One entry per bit set in `abs`, ascending by code.
    pub absinfo: Vec<(u16, AbsInfo)>,
}

/// One raw evdev event (no timestamp).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawEvent {
    pub etype: u16,
    pub code: u16,
    pub value: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Hello { version: u16 },
    Device(DeviceDescriptor),
    Events { dev: u8, events: Vec<RawEvent> },
}

#[derive(Debug)]
pub enum WireError {
    Io(io::Error),
    BadMagic,
    BadVersion(u16),
    BadKind(u8),
    Truncated,
    TooLarge(usize),
}

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WireError::Io(e) => write!(f, "evclone io: {e}"),
            WireError::BadMagic => write!(f, "evclone: bad magic (not an evclone peer)"),
            WireError::BadVersion(v) => write!(f, "evclone: unsupported wire version {v}"),
            WireError::BadKind(k) => write!(f, "evclone: unknown frame kind {k}"),
            WireError::Truncated => write!(f, "evclone: truncated frame"),
            WireError::TooLarge(n) => write!(f, "evclone: frame of {n} bytes exceeds the cap"),
        }
    }
}
impl std::error::Error for WireError {}
impl From<io::Error> for WireError {
    fn from(e: io::Error) -> Self { WireError::Io(e) }
}

// ------------------------------------------------------------- bit helpers

/// Is bit `n` set in a kernel-layout bitmap? Out-of-range reads as clear.
pub fn bit(map: &[u8], n: u16) -> bool {
    map.get((n / 8) as usize).is_some_and(|b| b & (1 << (n % 8)) != 0)
}

/// Every set bit of a bitmap, ascending.
pub fn set_bits(map: &[u8]) -> Vec<u16> {
    (0..(map.len() * 8) as u16).filter(|&n| bit(map, n)).collect()
}

// ------------------------------------------------------------- encode

fn put_u16(o: &mut Vec<u8>, v: u16) { o.extend_from_slice(&v.to_le_bytes()); }
fn put_i32(o: &mut Vec<u8>, v: i32) { o.extend_from_slice(&v.to_le_bytes()); }

fn put_bytes(o: &mut Vec<u8>, b: &[u8]) {
    let b = &b[..b.len().min(u16::MAX as usize)];
    put_u16(o, b.len() as u16);
    o.extend_from_slice(b);
}

/// Encode one frame, length prefix included.
pub fn encode_frame(frame: &Frame) -> Vec<u8> {
    let mut p = Vec::new();
    match frame {
        Frame::Hello { version } => {
            p.push(KIND_HELLO);
            p.extend_from_slice(MAGIC);
            put_u16(&mut p, *version);
        }
        Frame::Device(d) => {
            p.push(KIND_DEVICE);
            p.push(d.id);
            put_bytes(&mut p, d.name.as_bytes());
            for v in [d.bustype, d.vendor, d.product, d.version] {
                put_u16(&mut p, v);
            }
            for m in [&d.ev, &d.key, &d.rel, &d.abs, &d.msc, &d.sw, &d.prop] {
                put_bytes(&mut p, m);
            }
            p.push(d.absinfo.len().min(255) as u8);
            for (code, a) in d.absinfo.iter().take(255) {
                put_u16(&mut p, *code);
                for v in [a.value, a.minimum, a.maximum, a.fuzz, a.flat, a.resolution] {
                    put_i32(&mut p, v);
                }
            }
        }
        Frame::Events { dev, events } => {
            p.push(KIND_EVENTS);
            p.push(*dev);
            let n = events.len().min(MAX_BATCH);
            put_u16(&mut p, n as u16);
            for e in &events[..n] {
                put_u16(&mut p, e.etype);
                put_u16(&mut p, e.code);
                put_i32(&mut p, e.value);
            }
        }
    }
    let mut out = Vec::with_capacity(4 + p.len());
    out.extend_from_slice(&(p.len() as u32).to_le_bytes());
    out.extend_from_slice(&p);
    out
}

// ------------------------------------------------------------- auth

/// The client's opening frame, length prefix included.
pub fn encode_auth(token: &str) -> Vec<u8> {
    let mut out = ((1 + MAGIC.len() + token.len()) as u32).to_le_bytes().to_vec();
    out.push(KIND_AUTH);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(token.as_bytes());
    out
}

/// Equal without an early exit, so timing does not leak a prefix.
fn same_bytes(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// Did the peer open with the right AUTH frame, inside the deadline? The
/// deadline covers the whole frame: trickled bytes do not extend it.
fn authenticate(stream: &mut std::net::TcpStream, token: &str) -> Result<(), String> {
    let want = encode_auth(token);
    let mut got = vec![0u8; want.len()];
    let (start, mut n) = (std::time::Instant::now(), 0);
    while n < got.len() {
        let left = AUTH_DEADLINE.saturating_sub(start.elapsed());
        if left.is_zero() {
            return Err("no token in time".into());
        }
        stream.set_read_timeout(Some(left)).map_err(|e| e.to_string())?;
        match stream.read(&mut got[n..]) {
            Ok(0) => return Err("hung up before sending a token".into()),
            Ok(k) => n += k,
            Err(e) if matches!(e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                | io::ErrorKind::Interrupted) => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    if token.len() == TOKEN_LEN && same_bytes(&got, &want) {
        Ok(())
    } else {
        Err("wrong token".into())
    }
}

/// Make a fresh token and publish it to `domid` alone.
fn publish_token(domid: u32) -> Result<String, String> {
    let mut raw = [0u8; TOKEN_LEN / 2];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut raw))
        .map_err(|e| format!("/dev/urandom: {e}"))?;
    let token: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    crate::metal::RealXenStore::open()
        .and_then(|mut xs| xs.write_private(
            &format!("/local/domain/{domid}/{TOKEN_NODE}"), &token, domid))
        .map_err(|e| e.to_string())?;
    Ok(token)
}

// ------------------------------------------------------------- decode

struct Cur<'a>(&'a [u8]);

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        if self.0.len() < n {
            return Err(WireError::Truncated);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, WireError> { Ok(self.take(1)?[0]) }
    fn u16(&mut self) -> Result<u16, WireError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn i32(&mut self) -> Result<i32, WireError> {
        let b = self.take(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn bytes(&mut self) -> Result<Vec<u8>, WireError> {
        let n = self.u16()? as usize;
        Ok(self.take(n)?.to_vec())
    }
}

/// Decode one frame's PAYLOAD (the bytes after the length prefix).
pub fn decode_payload(payload: &[u8]) -> Result<Frame, WireError> {
    let mut c = Cur(payload);
    match c.u8()? {
        KIND_HELLO => {
            if c.take(4)? != MAGIC {
                return Err(WireError::BadMagic);
            }
            let version = c.u16()?;
            Ok(Frame::Hello { version })
        }
        KIND_DEVICE => {
            let id = c.u8()?;
            let name = String::from_utf8_lossy(&c.bytes()?).into_owned();
            let (bustype, vendor, product, version) = (c.u16()?, c.u16()?, c.u16()?, c.u16()?);
            let (ev, key, rel, abs) = (c.bytes()?, c.bytes()?, c.bytes()?, c.bytes()?);
            let (msc, sw, prop) = (c.bytes()?, c.bytes()?, c.bytes()?);
            let n = c.u8()?;
            let mut absinfo = Vec::with_capacity(n as usize);
            for _ in 0..n {
                let code = c.u16()?;
                let a = AbsInfo {
                    value: c.i32()?, minimum: c.i32()?, maximum: c.i32()?,
                    fuzz: c.i32()?, flat: c.i32()?, resolution: c.i32()?,
                };
                absinfo.push((code, a));
            }
            Ok(Frame::Device(DeviceDescriptor {
                id, name, bustype, vendor, product, version,
                ev, key, rel, abs, msc, sw, prop, absinfo,
            }))
        }
        KIND_EVENTS => {
            let dev = c.u8()?;
            let n = c.u16()? as usize;
            let mut events = Vec::with_capacity(n);
            for _ in 0..n {
                events.push(RawEvent { etype: c.u16()?, code: c.u16()?, value: c.i32()? });
            }
            Ok(Frame::Events { dev, events })
        }
        k => Err(WireError::BadKind(k)),
    }
}

/// Read one whole frame from a stream. A clean EOF before any byte is an
/// `Io(UnexpectedEof)` like any other short read; callers treat every error
/// as "connection over".
pub fn read_frame<R: Read>(r: &mut R) -> Result<Frame, WireError> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let n = u32::from_le_bytes(len) as usize;
    if n > MAX_FRAME {
        return Err(WireError::TooLarge(n));
    }
    let mut payload = vec![0u8; n];
    r.read_exact(&mut payload)?;
    decode_payload(&payload)
}

/// Validate the first frame of a connection.
pub fn check_hello(f: &Frame) -> Result<(), WireError> {
    match f {
        Frame::Hello { version } if *version == WIRE_VERSION => Ok(()),
        Frame::Hello { version } => Err(WireError::BadVersion(*version)),
        _ => Err(WireError::BadMagic),
    }
}

// ------------------------------------------------------------- selection

/// Should this node be cloned? By CAPABILITY, never by name: a relative
/// pointer (EV_REL with REL_X) or an absolute device (EV_ABS with ABS_X or
/// ABS_MT_POSITION_X) — mouse, trackpoint, touchpad, touchscreen. Keyboards
/// (KEY+REP, no REL/ABS) are NOT selected: they stay on kbdif, which carries
/// the Super+Shift+Esc escape. Accelerometers also report ABS_X; the kernel
/// marks them INPUT_PROP_ACCELEROMETER and cloning them would be noise.
pub fn select_device(d: &DeviceDescriptor) -> bool {
    if bit(&d.prop, INPUT_PROP_ACCELEROMETER) {
        return false;
    }
    let rel = bit(&d.ev, EV_REL) && bit(&d.rel, REL_X);
    let abs = bit(&d.ev, EV_ABS) && (bit(&d.abs, ABS_X) || bit(&d.abs, ABS_MT_POSITION_X));
    rel || abs
}

/// Synthetic events that return a device to rest when possession is lost
/// mid-gesture, so the guest is not left with a finger down or a button
/// held: every MT slot lifted, every key that is set released (the kernel
/// drops no-op releases), then a SYN_REPORT.
pub fn release_all_events(d: &DeviceDescriptor) -> Vec<RawEvent> {
    let mut out = Vec::new();
    if bit(&d.abs, ABS_MT_SLOT) {
        let max = d.absinfo.iter().find(|(c, _)| *c == ABS_MT_SLOT)
            .map(|(_, a)| a.maximum).unwrap_or(0).clamp(0, 63);
        for s in 0..=max {
            out.push(RawEvent { etype: EV_ABS, code: ABS_MT_SLOT, value: s });
            out.push(RawEvent { etype: EV_ABS, code: ABS_MT_TRACKING_ID, value: -1 });
        }
    }
    for k in set_bits(&d.key) {
        out.push(RawEvent { etype: EV_KEY, code: k, value: 0 });
    }
    out.push(RawEvent { etype: EV_SYN, code: SYN_REPORT, value: 0 });
    out
}

/// kbdif's side of the switch: with evclone on, kbdif forwards keyboards
/// only; with it off, everything it could always forward.
pub fn kbdif_should_forward(is_keyboard: bool, evclone_enabled: bool) -> bool {
    is_keyboard || !evclone_enabled
}

// ------------------------------------------------------------- evdev ioctls

/// `_IOC(dir, type, nr, size)` from asm-generic/ioctl.h.
const fn ioc(dir: u32, ty: u32, nr: u32, size: u32) -> libc::c_ulong {
    ((dir << 30) | (size << 16) | (ty << 8) | nr) as libc::c_ulong
}
const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

// linux/input.h
const fn eviocgname(len: u32) -> libc::c_ulong { ioc(IOC_READ, b'E' as u32, 0x06, len) }
const fn eviocgprop(len: u32) -> libc::c_ulong { ioc(IOC_READ, b'E' as u32, 0x09, len) }
const fn eviocgbit(ev: u32, len: u32) -> libc::c_ulong { ioc(IOC_READ, b'E' as u32, 0x20 + ev, len) }
const fn eviocgabs(abs: u32) -> libc::c_ulong { ioc(IOC_READ, b'E' as u32, 0x40 + abs, 24) }
const EVIOCGID: libc::c_ulong = ioc(IOC_READ, b'E' as u32, 0x02, 8); // struct input_id
const EVIOCGRAB: libc::c_ulong = ioc(IOC_WRITE, b'E' as u32, 0x90, 4); // int

// Bitmap sizes in bytes: (MAX/8)+1 for EV_MAX 0x1f, KEY_MAX 0x2ff, REL_MAX
// 0x0f, ABS_MAX 0x3f, MSC_MAX 0x07, SW_MAX 0x10, INPUT_PROP_MAX 0x1f.
const LEN_EV: usize = 4;
const LEN_KEY: usize = 96;
const LEN_REL: usize = 2;
const LEN_ABS: usize = 8;
const LEN_MSC: usize = 1;
const LEN_SW: usize = 3;
const LEN_PROP: usize = 4;

fn ioctl_buf(fd: i32, req: libc::c_ulong, buf: &mut [u8]) -> io::Result<()> {
    // Safety: the request encodes a read of at most buf.len() bytes.
    let r = unsafe { libc::ioctl(fd, req, buf.as_mut_ptr()) };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// Read a node's full descriptor via EVIOCGNAME/GID/GBIT/GABS/GPROP.
pub fn read_descriptor(fd: i32, id: u8) -> io::Result<DeviceDescriptor> {
    let mut d = DeviceDescriptor { id, ..Default::default() };

    let mut name = [0u8; 256];
    ioctl_buf(fd, eviocgname(256), &mut name)?;
    let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
    d.name = String::from_utf8_lossy(&name[..end]).into_owned();

    let mut idb = [0u8; 8];
    ioctl_buf(fd, EVIOCGID, &mut idb)?;
    d.bustype = u16::from_ne_bytes([idb[0], idb[1]]);
    d.vendor = u16::from_ne_bytes([idb[2], idb[3]]);
    d.product = u16::from_ne_bytes([idb[4], idb[5]]);
    d.version = u16::from_ne_bytes([idb[6], idb[7]]);

    let mut get = |ev: u32, len: usize| -> io::Result<Vec<u8>> {
        let mut b = vec![0u8; len];
        ioctl_buf(fd, eviocgbit(ev, len as u32), &mut b)?;
        Ok(b)
    };
    d.ev = get(0, LEN_EV)?;
    // Subordinate bitmaps are only meaningful (and only guaranteed
    // readable) when their EV bit is set.
    let sub = |g: &mut dyn FnMut(u32, usize) -> io::Result<Vec<u8>>, ev: u16, len: usize|
        -> io::Result<Vec<u8>> {
        if bit(&d.ev, ev) { g(ev as u32, len) } else { Ok(Vec::new()) }
    };
    d.key = sub(&mut get, EV_KEY, LEN_KEY)?;
    d.rel = sub(&mut get, EV_REL, LEN_REL)?;
    d.abs = sub(&mut get, EV_ABS, LEN_ABS)?;
    d.msc = sub(&mut get, EV_MSC, LEN_MSC)?;
    d.sw = sub(&mut get, EV_SW, LEN_SW)?;

    let mut prop = vec![0u8; LEN_PROP];
    // Pre-3.x kernels lack EVIOCGPROP; an absent prop map reads as empty.
    if ioctl_buf(fd, eviocgprop(LEN_PROP as u32), &mut prop).is_err() {
        prop.clear();
    }
    d.prop = prop;

    for code in set_bits(&d.abs) {
        let mut a = [0u8; 24];
        ioctl_buf(fd, eviocgabs(code as u32), &mut a)?;
        let v = |i: usize| i32::from_ne_bytes([a[i * 4], a[i * 4 + 1], a[i * 4 + 2], a[i * 4 + 3]]);
        d.absinfo.push((code, AbsInfo {
            value: v(0), minimum: v(1), maximum: v(2), fuzz: v(3), flat: v(4), resolution: v(5),
        }));
    }
    Ok(d)
}

// ------------------------------------------------------------- server

struct Cloned {
    desc: DeviceDescriptor,
    file: std::fs::File,
    path: std::path::PathBuf,
    /// Unplugged. Its number goes to the next device.
    gone: bool,
}

fn open_device(path: std::path::PathBuf, id: u8, log: &impl Fn(&str)) -> Option<Cloned> {
    use std::os::unix::io::AsRawFd;
    let file = std::fs::File::open(&path).ok()?;
    let fd = file.as_raw_fd();
    // NON-BLOCKING IS LOAD-BEARING for the same reason as in kbdif:
    // the drain loop reads until EAGAIN and must never park.
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL, 0);
        libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
    }
    match read_descriptor(fd, id) {
        Ok(desc) if select_device(&desc) => {
            log(&format!("evclone: cloning {} ({}) as dev {id}", path.display(), desc.name));
            Some(Cloned { desc, file, path, gone: false })
        }
        Ok(_) => None,
        Err(e) => {
            log(&format!("evclone: cannot describe {}: {e}", path.display()));
            None
        }
    }
}

/// Every evdev node there is now.
pub(crate) fn event_nodes() -> std::collections::BTreeSet<std::path::PathBuf> {
    std::fs::read_dir("/dev/input").into_iter().flatten().flatten().map(|e| e.path())
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("event")))
        .collect()
}

/// Open what appeared since `seen`. Returns the places in `devs` that are new.
fn scan_devices(devs: &mut Vec<Cloned>, seen: &mut std::collections::BTreeSet<std::path::PathBuf>, log: &impl Fn(&str)) -> Vec<usize> {
    let now = event_nodes();
    let mut new = Vec::new();
    for path in now.difference(seen) {
        let at = devs.iter().position(|d| d.gone).unwrap_or(devs.len());
        let Ok(id) = u8::try_from(at) else { break };
        let Some(d) = open_device(path.clone(), id, log) else { continue };
        if at < devs.len() { devs[at] = d } else { devs.push(d) }
        new.push(at);
    }
    *seen = now;
    new
}

fn send(stream: &mut std::net::TcpStream, f: &Frame) -> io::Result<()> {
    stream.write_all(&encode_frame(f))
}

/// Serve one connected client until it disconnects or `quit`. Grab/forward
/// follows `want` exactly as kbdif does: while set the nodes are
/// EVIOCGRAB'd and forwarded; when it clears they are released (with
/// synthetic lift-offs to the guest) and events are not forwarded.
fn serve_client(
    mut stream: std::net::TcpStream,
    want: &std::sync::atomic::AtomicBool,
    quit: &std::sync::atomic::AtomicBool,
    log: &impl Fn(&str),
) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;
    use std::sync::atomic::Ordering;
    stream.set_nodelay(true)?;
    // A stuck guest must only ever stall THIS thread, and not forever.
    stream.set_write_timeout(Some(std::time::Duration::from_secs(5)))?;

    let (mut devs, mut seen) = (Vec::new(), std::collections::BTreeSet::new());
    let mut scanned: Option<std::time::Instant> = None;
    send(&mut stream, &Frame::Hello { version: WIRE_VERSION })?;

    let mut grabbed = false;
    // While the devices are grabbed.
    let mut _held = None;
    let mut buf = [0u8; 24 * 64];
    let isz = std::mem::size_of::<libc::input_event>();

    let result = loop {
        if quit.load(Ordering::Relaxed) {
            break Ok(());
        }
        if scanned.is_none_or(|t| t.elapsed() >= std::time::Duration::from_secs(1)) {
            scanned = Some(std::time::Instant::now());
            // The client replaces whatever it had under the same number.
            for at in scan_devices(&mut devs, &mut seen, log) {
                send(&mut stream, &Frame::Device(devs[at].desc.clone()))?;
                if grabbed { unsafe { libc::ioctl(devs[at].file.as_raw_fd(), EVIOCGRAB, 1 as libc::c_long) }; }
            }
        }
        let pass = crate::front::pass(want);
        let want_now = pass.is_some();
        if want_now != grabbed {
            for d in devs.iter().filter(|d| !d.gone) {
                let arg: libc::c_long = if want_now { 1 } else { 0 };
                unsafe { libc::ioctl(d.file.as_raw_fd(), EVIOCGRAB, arg) };
                if !want_now {
                    let evs = release_all_events(&d.desc);
                    if let Err(e) = send(&mut stream,
                        &Frame::Events { dev: d.desc.id, events: evs }) {
                        return Err(e);
                    }
                }
            }
            log(if want_now { "evclone: devices grabbed — forwarding to the guest" }
                else { "evclone: devices released to the console" });
            grabbed = want_now;
            _held = pass;
        }
        let mut pfds: Vec<libc::pollfd> = devs.iter()
            .map(|d| libc::pollfd { fd: if d.gone { -1 } else { d.file.as_raw_fd() }, events: libc::POLLIN, revents: 0 })
            .collect();
        // The client never speaks after AUTH, so its socket turning readable
        // (or HUP) means it is gone.
        let sock_idx = pfds.len();
        pfds.push(libc::pollfd { fd: stream.as_raw_fd(), events: libc::POLLIN | libc::POLLRDHUP, revents: 0 });
        // 100 ms: bounds the latency of noticing a `want` flip.
        let n = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, 100) };
        if n <= 0 {
            continue;
        }
        if pfds[sock_idx].revents != 0 {
            break Ok(());
        }
        for (i, d) in devs.iter_mut().enumerate() {
            if pfds[i].revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP) == 0 {
                continue;
            }
            let mut events = Vec::new();
            loop {
                let got = unsafe {
                    libc::read(pfds[i].fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
                };
                if got <= 0 {
                    break; // EAGAIN (drained) or the node vanished
                }
                for ch in buf[..got as usize].chunks_exact(isz) {
                    // struct input_event: timeval, then type, code, value.
                    let o = isz - 8;
                    events.push(RawEvent {
                        etype: u16::from_ne_bytes([ch[o], ch[o + 1]]),
                        code: u16::from_ne_bytes([ch[o + 2], ch[o + 3]]),
                        value: i32::from_ne_bytes([ch[o + 4], ch[o + 5], ch[o + 6], ch[o + 7]]),
                    });
                }
                if events.len() >= MAX_BATCH {
                    break;
                }
            }
            // Drained either way; forwarded only while possessed.
            if grabbed && !events.is_empty() {
                for chunk in events.chunks(MAX_BATCH) {
                    if let Err(e) = send(&mut stream,
                        &Frame::Events { dev: d.desc.id, events: chunk.to_vec() }) {
                        return Err(e);
                    }
                }
            }
            if pfds[i].revents & (libc::POLLERR | libc::POLLHUP) != 0 {
                // Unplugged. A button or finger it held must not stay down.
                if grabbed { send(&mut stream, &Frame::Events { dev: d.desc.id, events: release_all_events(&d.desc) })?; }
                log(&format!("evclone: {} was unplugged", d.desc.name));
                d.gone = true;
                seen.remove(&d.path); // the next one may get the same name
            }
        }
    };
    // Grabs die with the fds, but be explicit.
    if grabbed {
        for d in &devs {
            unsafe { libc::ioctl(d.file.as_raw_fd(), EVIOCGRAB, 0 as libc::c_long) };
        }
    }
    result
}

/// Run the evclone server until `quit`. Meant for its own thread: it never
/// touches the display, and every failure (no bridge yet, no client, client
/// gone) is logged and retried rather than propagated.
///
/// Serves `domid` only: without a published token it does not listen.
pub fn serve(
    domid: u32,
    want: std::sync::Arc<std::sync::atomic::AtomicBool>,
    quit: std::sync::Arc<std::sync::atomic::AtomicBool>,
    log: impl Fn(&str),
) {
    use std::sync::atomic::Ordering;
    let addr = format!("{EVCLONE_BIND_ADDR}:{EVCLONE_PORT}");
    let token = match publish_token(domid) {
        Ok(t) => t,
        Err(e) => {
            log(&format!("evclone: no token for domain {domid}, not serving pointers: {e}"));
            return;
        }
    };
    let listener = loop {
        if quit.load(Ordering::Relaxed) {
            return;
        }
        let bound = std::net::TcpListener::bind(&addr).or_else(|e| match e.kind() {
            std::io::ErrorKind::AddrInUse => std::net::TcpListener::bind((EVCLONE_BIND_ADDR, 0)),
            _ => Err(e),
        });
        match bound {
            Ok(l) => break l,
            Err(e) => {
                // The bridge may simply not be up yet.
                log(&format!("evclone: cannot bind {addr}: {e} — retrying"));
                std::thread::sleep(std::time::Duration::from_secs(3));
            }
        }
    };
    if listener.set_nonblocking(true).is_err() {
        log("evclone: cannot make the listener non-blocking — not serving");
        return;
    }
    let port = listener.local_addr().map_or(EVCLONE_PORT, |a| a.port());
    use crate::XenStore as _;
    if let Err(e) = crate::metal::RealXenStore::open().and_then(|mut xs| xs.write(&format!("/local/domain/{domid}/{PORT_NODE}"), &port.to_string())) {
        log(&format!("evclone: cannot tell the guest the port: {e}"));
    }
    log(&format!("evclone: listening on {EVCLONE_BIND_ADDR}:{port}"));
    while !quit.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((mut stream, peer)) => {
                let _ = stream.set_nonblocking(false);
                if let Err(why) = authenticate(&mut stream, &token) {
                    log(&format!("evclone: refused {peer}: {why}"));
                    continue;
                }
                log(&format!("evclone: client {peer} connected"));
                match serve_client(stream, &want, &quit, &log) {
                    Ok(()) => log("evclone: client done"),
                    Err(e) => log(&format!("evclone: client dropped: {e}")),
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            Err(e) => {
                log(&format!("evclone: accept failed: {e}"));
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
        }
    }
}

// ------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    fn bm(len: usize, bits: &[u16]) -> Vec<u8> {
        let mut v = vec![0u8; len];
        for &b in bits {
            v[(b / 8) as usize] |= 1 << (b % 8);
        }
        v
    }

    fn touchpad() -> DeviceDescriptor {
        DeviceDescriptor {
            id: 1,
            name: "VEN_06CB:00 06CB:CE7E Touchpad".into(),
            bustype: 0x18, vendor: 0x06cb, product: 0xce7e, version: 0x0100,
            ev: bm(4, &[EV_SYN, EV_KEY, EV_ABS]),
            key: bm(96, &[0x110, 0x145, 0x14a, 0x14d]),
            rel: vec![],
            abs: bm(8, &[0x00, 0x01, ABS_MT_SLOT, 0x35, 0x36, ABS_MT_TRACKING_ID]),
            msc: vec![], sw: vec![],
            prop: bm(4, &[0, 2]), // POINTER | BUTTONPAD = 0x5
            absinfo: vec![
                (0x00, AbsInfo { value: 0, minimum: 0, maximum: 1215, fuzz: 0, flat: 0, resolution: 12 }),
                (ABS_MT_SLOT, AbsInfo { value: 0, minimum: 0, maximum: 4, ..Default::default() }),
                (ABS_MT_TRACKING_ID, AbsInfo { minimum: 0, maximum: 65535, ..Default::default() }),
            ],
        }
    }

    fn keyboard() -> DeviceDescriptor {
        DeviceDescriptor {
            name: "AT Translated Set 2 keyboard".into(),
            ev: bm(4, &[EV_SYN, EV_KEY, EV_MSC, 0x11, 0x14]),
            key: bm(96, &[1, 30, 57]),
            msc: bm(1, &[4]),
            ..Default::default()
        }
    }

    #[test]
    fn frames_round_trip() {
        let frames = [
            Frame::Hello { version: WIRE_VERSION },
            Frame::Device(touchpad()),
            Frame::Events { dev: 1, events: vec![
                RawEvent { etype: EV_ABS, code: 0x35, value: -7 },
                RawEvent { etype: EV_SYN, code: 0, value: 0 },
            ] },
        ];
        let mut stream = Vec::new();
        for f in &frames {
            stream.extend(encode_frame(f));
        }
        let mut r = &stream[..];
        for f in &frames {
            assert_eq!(&read_frame(&mut r).unwrap(), f);
        }
        assert!(read_frame(&mut r).is_err(), "EOF after the last frame");
    }

    fn auth_outcome(sent: &[u8], close: bool) -> Result<(), String> {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (mut s, _) = l.accept().unwrap();
        c.write_all(sent).unwrap();
        if close { c.shutdown(std::net::Shutdown::Write).unwrap(); }
        authenticate(&mut s, &"a1".repeat(TOKEN_LEN / 2))
    }

    #[test]
    fn only_the_right_token_authenticates() {
        let good = encode_auth(&"a1".repeat(TOKEN_LEN / 2));
        assert_eq!(auth_outcome(&good, false), Ok(()));
        let mut bad = good.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(auth_outcome(&bad, false), Err("wrong token".into()));
        assert!(auth_outcome(&[], true).is_err(), "says nothing, hangs up");
        assert!(auth_outcome(&good[..good.len() - 1], true).is_err(), "truncated");
    }

    #[test]
    fn a_silent_peer_is_dropped_at_the_deadline() {
        let t = std::time::Instant::now();
        assert_eq!(auth_outcome(&[1, 2, 3], false), Err("no token in time".into()));
        assert!(t.elapsed() < AUTH_DEADLINE * 5);
    }

    #[test]
    fn hello_layout_is_documented() {
        assert_eq!(encode_frame(&Frame::Hello { version: 1 }),
                   [7, 0, 0, 0, 1, b'R', b'A', b'E', b'V', 1, 0]);
    }

    #[test]
    fn corrupt_frames_are_rejected() {
        assert!(matches!(decode_payload(&[9]), Err(WireError::BadKind(9))));
        assert!(matches!(decode_payload(&[1, b'X', b'X', b'X', b'X', 1, 0]),
                         Err(WireError::BadMagic)));
        assert!(matches!(decode_payload(&[3, 0, 5, 0]), Err(WireError::Truncated)));
        let mut huge = (MAX_FRAME as u32 + 1).to_le_bytes().to_vec();
        huge.push(0);
        assert!(matches!(read_frame(&mut &huge[..]), Err(WireError::TooLarge(_))));
        assert!(check_hello(&Frame::Hello { version: WIRE_VERSION + 1 }).is_err());
        assert!(check_hello(&Frame::Hello { version: WIRE_VERSION }).is_ok());
    }

    #[test]
    fn selection_is_by_capability_not_name() {
        assert!(select_device(&touchpad()), "ABS_MT touchpad");
        assert!(!select_device(&keyboard()), "KEY+REP, no REL/ABS");
        let touchscreen = DeviceDescriptor {
            name: "ELAN2097:00 04F3:2A15".into(),
            ev: bm(4, &[EV_SYN, EV_KEY, EV_ABS]),
            abs: bm(8, &[ABS_MT_SLOT, ABS_MT_POSITION_X, 0x36]),
            prop: bm(4, &[1]), // DIRECT
            ..Default::default()
        };
        assert!(select_device(&touchscreen));
        let mouse = DeviceDescriptor {
            name: "VEN_06CB Mouse".into(),
            ev: bm(4, &[EV_SYN, EV_KEY, EV_REL]),
            rel: bm(2, &[REL_X, 1, 8]),
            ..Default::default()
        };
        assert!(select_device(&mouse));
        let lid = DeviceDescriptor {
            name: "Lid Switch".into(), ev: bm(4, &[EV_SYN, EV_SW]), sw: bm(3, &[0]),
            ..Default::default()
        };
        assert!(!select_device(&lid));
        let accel = DeviceDescriptor {
            ev: bm(4, &[EV_ABS]), abs: bm(8, &[ABS_X]), prop: bm(4, &[INPUT_PROP_ACCELEROMETER]),
            ..Default::default()
        };
        assert!(!select_device(&accel), "accelerometers are not pointers");
        // EV_REL set but no REL_X (a lone wheel) is not a pointer.
        let wheel = DeviceDescriptor {
            ev: bm(4, &[EV_REL]), rel: bm(2, &[8]), ..Default::default()
        };
        assert!(!select_device(&wheel));
    }

    #[test]
    fn possession_loss_lifts_every_finger_and_button() {
        let evs = release_all_events(&touchpad());
        // 5 slots (0..=4) lifted, 4 keys released, one SYN.
        let lifts = evs.iter().filter(|e| e.code == ABS_MT_TRACKING_ID && e.value == -1).count();
        assert_eq!(lifts, 5);
        assert_eq!(evs.iter().filter(|e| e.etype == EV_KEY && e.value == 0).count(), 4);
        assert_eq!(*evs.last().unwrap(), RawEvent { etype: EV_SYN, code: 0, value: 0 });
    }

    #[test]
    fn kbdif_forwards_keyboards_only_when_evclone_is_on() {
        assert!(kbdif_should_forward(true, true));
        assert!(!kbdif_should_forward(false, true));
        assert!(kbdif_should_forward(false, false), "off = the old behaviour");
    }

    #[test]
    fn ioctl_numbers_match_linux_input_h() {
        assert_eq!(EVIOCGRAB, 0x4004_4590);
        assert_eq!(EVIOCGID, 0x8008_4502);
        assert_eq!(eviocgname(256), 0x8100_4506);
        assert_eq!(eviocgabs(0x35), 0x8018_4575);
        assert_eq!(eviocgbit(1, 96), 0x8060_4521);
    }
}
