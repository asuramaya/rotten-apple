//! fbview — the interim guest-desktop presenter (#24).
//!
//! A minimal VNC (RFB 3.8) client that paints straight onto dom0's
//! framebuffer (`/dev/fb0`) and injects input harvested from dom0's own
//! keyboard (grabbed evdev) and mouse (`/dev/input/mice`). The guest runs
//! a headless Wayland compositor + wayvnc bound to its NAT vif; dom0 runs
//! this. Net effect: a real desktop on the laptop panel with **no reboot,
//! no qemu in dom0, no X anywhere in dom0** — the whole dom0-side stack is
//! this file plus a TCP socket.
//!
//! Why this shape: the product path is the displif/vfb presenter (#19),
//! but its metal half (gnttab grant-map + KMS flips) is unbuilt and the
//! operator's guest kernel ships no `xen_drm_front` anyway. fbview trades
//! elegance for existence: RFB raw encoding over the vif does ~memory-speed
//! transfers on 10.42.0.0/24, which is plenty for a desktop.
//!
//! Operational notes:
//! * The panel is flipped to VT2 (`VT_ACTIVATE`) so the cockpit's tty1
//!   fbcon never scribbles over the desktop; Super+Shift+Esc (the same
//!   break-glass chord the presenter's kbdif_backend/displif_backend use,
//!   ruling 58b0d7e3) flips back to VT1 and exits. `xl console`'s own
//!   Ctrl+] detach is unrelated and unchanged — that chord belongs to
//!   xenconsole's own binary, not to us, until dom0 grows a global
//!   escape-watcher. If fbview is ever killed uncleanly, `ssh root@dom0
//!   chvt 1` recovers the cockpit.
//! * The keyboard is EVIOCGRAB'd for the duration — the cockpit on tty1
//!   sees nothing while the desktop has the keys. The grab dies with the
//!   process (fd close), so a crash cannot wedge the keyboard.
//! * `--probe` performs only the handshake and prints the server's
//!   geometry — a desk-side smoke test that needs no framebuffer.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{mpsc, Arc, Mutex};

static QUIT: AtomicBool = AtomicBool::new(false);

// ---------------------------------------------------------------- RFB wire

fn rd_u8(s: &mut impl Read) -> io::Result<u8> {
    let mut b = [0u8; 1];
    s.read_exact(&mut b)?;
    Ok(b[0])
}
fn rd_u16(s: &mut impl Read) -> io::Result<u16> {
    let mut b = [0u8; 2];
    s.read_exact(&mut b)?;
    Ok(u16::from_be_bytes(b))
}
fn rd_u32(s: &mut impl Read) -> io::Result<u32> {
    let mut b = [0u8; 4];
    s.read_exact(&mut b)?;
    Ok(u32::from_be_bytes(b))
}

/// Server geometry + name from a completed RFB 3.8 handshake. The pixel
/// format we NEGOTIATE (not the server's native one) is fixed to the only
/// thing an x86 fbdev wants: 32bpp little-endian BGRX — so a raw rect off
/// the wire is a straight row-copy into the framebuffer.
pub struct ServerInit {
    pub width: u32,
    pub height: u32,
    pub name: String,
}

fn handshake(s: &mut TcpStream) -> io::Result<ServerInit> {
    let mut ver = [0u8; 12];
    s.read_exact(&mut ver)?;
    if &ver[..4] != b"RFB " {
        return Err(io::Error::other("not an RFB server"));
    }
    s.write_all(b"RFB 003.008\n")?;
    let nsec = rd_u8(s)?;
    if nsec == 0 {
        let len = rd_u32(s)? as usize;
        let mut msg = vec![0u8; len];
        s.read_exact(&mut msg)?;
        return Err(io::Error::other(format!(
            "server refused: {}", String::from_utf8_lossy(&msg))));
    }
    let mut types = vec![0u8; nsec as usize];
    s.read_exact(&mut types)?;
    if !types.contains(&1) {
        return Err(io::Error::other(
            "server demands VNC auth; run wayvnc without auth on the vif \
             (the 10.42.0.0/24 subnet is dom0-local)"));
    }
    s.write_all(&[1u8])?; // security type: None
    let result = rd_u32(s)?;
    if result != 0 {
        return Err(io::Error::other("security handshake failed"));
    }
    s.write_all(&[1u8])?; // ClientInit: shared
    let width = rd_u16(s)? as u32;
    let height = rd_u16(s)? as u32;
    let mut pixfmt = [0u8; 16];
    s.read_exact(&mut pixfmt)?;
    let namelen = rd_u32(s)? as usize;
    let mut name = vec![0u8; namelen.min(4096)];
    s.read_exact(&mut name)?;

    // SetPixelFormat: 32bpp, depth 24, little-endian, true colour,
    // max 255/255/255, shifts R=16 G=8 B=0 (i.e. bytes on the wire are
    // B,G,R,X — exactly the fbdev layout, no per-pixel work ever).
    let mut msg = vec![0u8, 0, 0, 0];
    msg.extend_from_slice(&[32, 24, 0, 1]);
    msg.extend_from_slice(&255u16.to_be_bytes());
    msg.extend_from_slice(&255u16.to_be_bytes());
    msg.extend_from_slice(&255u16.to_be_bytes());
    msg.extend_from_slice(&[16, 8, 0, 0, 0, 0]);
    s.write_all(&msg)?;

    // SetEncodings: raw only. Simplicity beats bandwidth on a local vif.
    let mut enc = vec![2u8, 0];
    enc.extend_from_slice(&1u16.to_be_bytes());
    enc.extend_from_slice(&0i32.to_be_bytes());
    s.write_all(&enc)?;

    Ok(ServerInit {
        width,
        height,
        name: String::from_utf8_lossy(&name).into_owned(),
    })
}

fn update_request(incremental: bool, w: u32, h: u32) -> Vec<u8> {
    let mut m = vec![3u8, incremental as u8, 0, 0, 0, 0];
    m.extend_from_slice(&(w as u16).to_be_bytes());
    m.extend_from_slice(&(h as u16).to_be_bytes());
    m
}

fn key_event(down: bool, keysym: u32) -> Vec<u8> {
    let mut m = vec![4u8, down as u8, 0, 0];
    m.extend_from_slice(&keysym.to_be_bytes());
    m
}

fn pointer_event(mask: u8, x: u32, y: u32) -> Vec<u8> {
    let mut m = vec![5u8, mask];
    m.extend_from_slice(&(x as u16).to_be_bytes());
    m.extend_from_slice(&(y as u16).to_be_bytes());
    m
}

// ---------------------------------------------------------------- fbdev

struct Fb {
    mem: *mut u8,
    len: usize,
    width: u32,
    height: u32,
    stride: u32,
}
// The mapping is written from the socket thread and the cursor path; all
// writes are independent u8 stores into a WC mapping — a visual-only race.
unsafe impl Send for Fb {}
unsafe impl Sync for Fb {}

impl Fb {
    fn open() -> io::Result<Fb> {
        let read1 = |p: &str| -> io::Result<String> {
            Ok(std::fs::read_to_string(p)?.trim().to_string())
        };
        let vs = read1("/sys/class/graphics/fb0/virtual_size")?;
        let (w, h) = vs
            .split_once(',')
            .ok_or_else(|| io::Error::other("bad fb0 virtual_size"))?;
        let width: u32 = w.trim().parse().map_err(io::Error::other)?;
        let height: u32 = h.trim().parse().map_err(io::Error::other)?;
        let bpp: u32 = read1("/sys/class/graphics/fb0/bits_per_pixel")?
            .parse()
            .map_err(io::Error::other)?;
        if bpp != 32 {
            return Err(io::Error::other(format!(
                "fb0 is {bpp}bpp; fbview only speaks 32bpp BGRX")));
        }
        // stride: modern kernels export it; fall back to width*4.
        let stride: u32 = read1("/sys/class/graphics/fb0/stride")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(width * 4);
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/fb0")?;
        use std::os::unix::io::AsRawFd;
        let len = (stride * height) as usize;
        let mem = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if mem == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Fb { mem: mem as *mut u8, len, width, height, stride })
    }

    /// Copy one raw BGRX rect (already in fb byte order) to (x,y),
    /// clipping to the panel.
    fn blit(&self, x: u32, y: u32, w: u32, h: u32, data: &[u8]) {
        let src_stride = (w * 4) as usize;
        for row in 0..h {
            let dy = y + row;
            if dy >= self.height {
                break;
            }
            let visible_w = w.min(self.width.saturating_sub(x));
            if visible_w == 0 {
                break;
            }
            let src = &data[row as usize * src_stride
                ..row as usize * src_stride + (visible_w * 4) as usize];
            let dst_off = (dy * self.stride + x * 4) as usize;
            if dst_off + src.len() > self.len {
                break;
            }
            unsafe {
                std::ptr::copy_nonoverlapping(
                    src.as_ptr(),
                    self.mem.add(dst_off),
                    src.len(),
                );
            }
        }
    }

    fn put_px(&self, x: u32, y: u32, bgrx: [u8; 4]) {
        if x >= self.width || y >= self.height {
            return;
        }
        let off = (y * self.stride + x * 4) as usize;
        if off + 4 <= self.len {
            unsafe {
                std::ptr::copy_nonoverlapping(bgrx.as_ptr(), self.mem.add(off), 4)
            }
        }
    }

    fn get_px(&self, x: u32, y: u32) -> [u8; 4] {
        let mut px = [0u8; 4];
        if x < self.width && y < self.height {
            let off = (y * self.stride + x * 4) as usize;
            if off + 4 <= self.len {
                unsafe {
                    std::ptr::copy_nonoverlapping(self.mem.add(off), px.as_mut_ptr(), 4)
                }
            }
        }
        px
    }
}

impl Drop for Fb {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.mem as *mut libc::c_void, self.len);
        }
    }
}

// ------------------------------------------------------------- cursor

/// Client-drawn cursor: a 9px crosshair with saved-under restore. wayvnc
/// only paints the pointer with the cursor pseudo-encoding negotiated;
/// rather than implement that, draw our own — it can never desync from
/// the pointer position WE are reporting.
struct Cursor {
    saved: Vec<(u32, u32, [u8; 4])>,
}

const CURSOR_ARM: i32 = 5;

impl Cursor {
    fn new() -> Self {
        Cursor { saved: Vec::with_capacity(4 * CURSOR_ARM as usize + 2) }
    }
    fn erase(&mut self, fb: &Fb) {
        for (x, y, px) in self.saved.drain(..) {
            fb.put_px(x, y, px);
        }
    }
    fn draw(&mut self, fb: &Fb, cx: u32, cy: u32) {
        self.erase(fb);
        for d in -CURSOR_ARM..=CURSOR_ARM {
            for (px, py) in [
                (cx as i32 + d, cy as i32),
                (cx as i32, cy as i32 + d),
            ] {
                if px < 0 || py < 0 {
                    continue;
                }
                let (ux, uy) = (px as u32, py as u32);
                let old = fb.get_px(ux, uy);
                self.saved.push((ux, uy, old));
                // Invert, don't paint: visible on any background.
                fb.put_px(ux, uy, [!old[0], !old[1], !old[2], 0]);
            }
        }
    }
}

// ------------------------------------------------------------- VT switch

fn vt_activate(n: i32) -> io::Result<()> {
    const VT_ACTIVATE: libc::c_ulong = 0x5606;
    const VT_WAITACTIVE: libc::c_ulong = 0x5607;
    let tty = std::fs::OpenOptions::new().write(true).open("/dev/tty0")?;
    use std::os::unix::io::AsRawFd;
    unsafe {
        if libc::ioctl(tty.as_raw_fd(), VT_ACTIVATE, n as libc::c_long) != 0 {
            return Err(io::Error::last_os_error());
        }
        let _ = libc::ioctl(tty.as_raw_fd(), VT_WAITACTIVE, n as libc::c_long);
    }
    Ok(())
}

/// Park VT2 for the desktop: hide its cursor and disable console blanking
/// so fbcon neither blinks over the pixels nor blacks the panel mid-use.
fn quiesce_vt2() {
    if let Ok(mut t) = std::fs::OpenOptions::new().write(true).open("/dev/tty2") {
        let _ = t.write_all(b"\x1b[?25l\x1b[9;0]\x1b[2J");
    }
}

// ------------------------------------------------------------- keyboard

/// Locate the keyboard evdev node: the /proc/bus/input/devices block whose
/// EV mask is the classic full-keyboard 120013 (SYN|KEY|MSC|LED|REP).
/// Power buttons and lid switches also claim the `kbd` handler, so the
/// handler list alone is not enough.
fn find_keyboard() -> Option<String> {
    let text = std::fs::read_to_string("/proc/bus/input/devices").ok()?;
    for block in text.split("\n\n") {
        let ev_ok = block
            .lines()
            .any(|l| l.starts_with("B: EV=") && l.trim_end().ends_with("120013"));
        if !ev_ok {
            continue;
        }
        for line in block.lines() {
            if let Some(handlers) = line.strip_prefix("H: Handlers=") {
                for h in handlers.split_whitespace() {
                    if let Some(n) = h.strip_prefix("event") {
                        return Some(format!("/dev/input/event{n}"));
                    }
                }
            }
        }
    }
    None
}

/// Linux keycode → (keysym, shifted keysym), US layout. 0 = unmapped.
fn keysym_for(code: u16) -> (u32, u32) {
    macro_rules! ch {
        ($a:expr, $b:expr) => {
            ($a as u32, $b as u32)
        };
    }
    match code {
        1 => (0xff1b, 0xff1b),           // Esc
        2 => ch!('1', '!'),
        3 => ch!('2', '@'),
        4 => ch!('3', '#'),
        5 => ch!('4', '$'),
        6 => ch!('5', '%'),
        7 => ch!('6', '^'),
        8 => ch!('7', '&'),
        9 => ch!('8', '*'),
        10 => ch!('9', '('),
        11 => ch!('0', ')'),
        12 => ch!('-', '_'),
        13 => ch!('=', '+'),
        14 => (0xff08, 0xff08),          // Backspace
        15 => (0xff09, 0xff09),          // Tab
        16 => ch!('q', 'Q'),
        17 => ch!('w', 'W'),
        18 => ch!('e', 'E'),
        19 => ch!('r', 'R'),
        20 => ch!('t', 'T'),
        21 => ch!('y', 'Y'),
        22 => ch!('u', 'U'),
        23 => ch!('i', 'I'),
        24 => ch!('o', 'O'),
        25 => ch!('p', 'P'),
        26 => ch!('[', '{'),
        27 => ch!(']', '}'),
        28 => (0xff0d, 0xff0d),          // Enter
        29 => (0xffe3, 0xffe3),          // Ctrl_L
        30 => ch!('a', 'A'),
        31 => ch!('s', 'S'),
        32 => ch!('d', 'D'),
        33 => ch!('f', 'F'),
        34 => ch!('g', 'G'),
        35 => ch!('h', 'H'),
        36 => ch!('j', 'J'),
        37 => ch!('k', 'K'),
        38 => ch!('l', 'L'),
        39 => ch!(';', ':'),
        40 => ch!('\'', '"'),
        41 => ch!('`', '~'),
        42 => (0xffe1, 0xffe1),          // Shift_L
        43 => ch!('\\', '|'),
        44 => ch!('z', 'Z'),
        45 => ch!('x', 'X'),
        46 => ch!('c', 'C'),
        47 => ch!('v', 'V'),
        48 => ch!('b', 'B'),
        49 => ch!('n', 'N'),
        50 => ch!('m', 'M'),
        51 => ch!(',', '<'),
        52 => ch!('.', '>'),
        53 => ch!('/', '?'),
        54 => (0xffe2, 0xffe2),          // Shift_R
        56 => (0xffe9, 0xffe9),          // Alt_L
        57 => ch!(' ', ' '),
        58 => (0xffe5, 0xffe5),          // CapsLock
        59..=68 => (0xffbe + (code as u32 - 59), 0xffbe + (code as u32 - 59)), // F1..F10
        87 => (0xffc8, 0xffc8),          // F11
        88 => (0xffc9, 0xffc9),          // F12
        96 => (0xff0d, 0xff0d),          // KP Enter
        97 => (0xffe4, 0xffe4),          // Ctrl_R
        100 => (0xffea, 0xffea),         // Alt_R
        102 => (0xff50, 0xff50),         // Home
        103 => (0xff52, 0xff52),         // Up
        104 => (0xff55, 0xff55),         // PgUp
        105 => (0xff51, 0xff51),         // Left
        106 => (0xff53, 0xff53),         // Right
        107 => (0xff57, 0xff57),         // End
        108 => (0xff54, 0xff54),         // Down
        109 => (0xff56, 0xff56),         // PgDn
        110 => (0xff63, 0xff63),         // Insert
        111 => (0xffff, 0xffff),         // Delete
        125 => (0xffeb, 0xffeb),         // Super_L
        _ => (0, 0),
    }
}

const EVIOCGRAB: libc::c_ulong = 0x4004_4590;

// The break-glass chord (ruling 58b0d7e3): Super+Shift+Esc, shared with the
// presenter's kbdif_backend/displif_backend. Ctrl+] is deliberately NOT this
// chord — it's a real escape inside guest terminals (telnet/screen) and a
// grabbed forwarder stealing it takes it from the operator's own sessions.
const KEY_ESC: u16 = 1;
const KEY_LEFTSHIFT: u16 = 42;
const KEY_RIGHTSHIFT: u16 = 54;
const KEY_LEFTMETA: u16 = 125;
const KEY_RIGHTMETA: u16 = 126;

fn kbd_thread(dev: String, tx: mpsc::Sender<Vec<u8>>) {
    let file = match std::fs::File::open(&dev) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("fbview: keyboard {dev}: {e}");
            return;
        }
    };
    use std::os::unix::io::AsRawFd;
    unsafe {
        libc::ioctl(file.as_raw_fd(), EVIOCGRAB, 1 as libc::c_long);
    }
    let mut f = io::BufReader::new(file);
    let mut ev = [0u8; 24]; // struct input_event on 64-bit
    let mut shift = false;
    let mut meta = false;
    while !QUIT.load(Ordering::Relaxed) {
        if f.read_exact(&mut ev).is_err() {
            break;
        }
        let etype = u16::from_ne_bytes([ev[16], ev[17]]);
        let code = u16::from_ne_bytes([ev[18], ev[19]]);
        let value = i32::from_ne_bytes([ev[20], ev[21], ev[22], ev[23]]);
        if etype != 1 || value == 2 {
            continue; // not a key, or autorepeat (server repeats itself)
        }
        let down = value == 1;
        match code {
            KEY_LEFTSHIFT | KEY_RIGHTSHIFT => shift = down,
            KEY_LEFTMETA | KEY_RIGHTMETA => meta = down,
            _ => {}
        }
        if meta && shift && down && code == KEY_ESC {
            // Super+Shift+Esc — the break-glass chord (ruling 58b0d7e3).
            // Ctrl+] used to be honored here too; retired in favor of this
            // single escape everywhere WE control. `xl console`'s own
            // Ctrl+] detach is xenconsole's own binary and untouched.
            QUIT.store(true, Ordering::Relaxed);
            let _ = tx.send(Vec::new()); // wake the writer so it notices
            break;
        }
        let (base, shifted) = keysym_for(code);
        let sym = if shift { shifted } else { base };
        if sym != 0 && tx.send(key_event(down, sym)).is_err() {
            break;
        }
    }
    // Grab is released when `file` drops.
}

// ------------------------------------------------------------- mouse

/// One parsed PS/2-ish mouse report.
#[derive(Debug, PartialEq, Eq)]
struct MouseReport {
    buttons_vnc: u8,
    dx: i32,
    dy: i32,
    wheel: i32,
}

/// Parse a 4-byte ImPS/2 packet (3-byte PS/2 + wheel). Returns None when
/// the sync bit is absent — caller should resync by one byte.
fn parse_imps2(p: &[u8; 4]) -> Option<MouseReport> {
    if p[0] & 0x08 == 0 {
        return None;
    }
    let mut dx = p[1] as i32;
    let mut dy = p[2] as i32;
    if p[0] & 0x10 != 0 {
        dx -= 256;
    }
    if p[0] & 0x20 != 0 {
        dy -= 256;
    }
    // PS/2 buttons: bit0 L, bit1 R, bit2 M → VNC mask bit0 L, bit1 M, bit2 R.
    let b = p[0];
    let buttons_vnc = (b & 1) | ((b >> 1) & 1) << 2 | ((b >> 2) & 1) << 1;
    Some(MouseReport {
        buttons_vnc,
        dx,
        dy: -dy, // PS/2 y grows upward; screens grow downward
        wheel: (p[3] as i8) as i32,
    })
}

#[allow(clippy::too_many_arguments)]
fn mouse_thread(
    tx: mpsc::Sender<Vec<u8>>,
    max_x: u32,
    max_y: u32,
    pos_x: Arc<AtomicU32>,
    pos_y: Arc<AtomicU32>,
    fb: Arc<Fb>,
    cursor: Arc<Mutex<Cursor>>,
    off_x: u32,
    off_y: u32,
) {
    let mut dev = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/input/mice")
    {
        Ok(d) => d,
        Err(e) => {
            eprintln!("fbview: /dev/input/mice: {e} (desktop is view+keyboard only)");
            return;
        }
    };
    // ImPS/2 magic: sample-rate 200,100,80 — mousedev answers with wheel
    // packets afterwards. ACK bytes (0xfa) show up in the read stream and
    // are skipped by the sync check.
    let _ = dev.write_all(&[0xf3, 200, 0xf3, 100, 0xf3, 80]);
    let mut x = (max_x / 2) as i32;
    let mut y = (max_y / 2) as i32;
    let mut pkt = [0u8; 4];
    while !QUIT.load(Ordering::Relaxed) {
        if dev.read_exact(&mut pkt).is_err() {
            break;
        }
        let Some(rep) = parse_imps2(&pkt) else {
            // Lost sync (ACK byte or partial packet): shift one byte.
            let mut one = [0u8; 1];
            if dev.read_exact(&mut one).is_err() {
                break;
            }
            pkt = [pkt[1], pkt[2], pkt[3], one[0]];
            continue;
        };
        x = (x + rep.dx).clamp(0, max_x as i32 - 1);
        y = (y + rep.dy).clamp(0, max_y as i32 - 1);
        pos_x.store(x as u32, Ordering::Relaxed);
        pos_y.store(y as u32, Ordering::Relaxed);
        let mut mask = rep.buttons_vnc;
        if tx.send(pointer_event(mask, x as u32, y as u32)).is_err() {
            break;
        }
        // Wheel: VNC models it as button 4/5 press+release.
        if rep.wheel != 0 {
            let btn = if rep.wheel < 0 { 1u8 << 3 } else { 1u8 << 4 };
            for m in [mask | btn, mask] {
                if tx.send(pointer_event(m, x as u32, y as u32)).is_err() {
                    return;
                }
            }
            mask = rep.buttons_vnc;
            let _ = mask;
        }
        // Move the crosshair immediately — never wait for server damage.
        if let Ok(mut c) = cursor.lock() {
            c.draw(&fb, x as u32 + off_x, y as u32 + off_y);
        }
    }
}

// ------------------------------------------------------------- entry

extern "C" fn on_term(_: libc::c_int) {
    QUIT.store(true, Ordering::Relaxed);
}

/// Run the viewer. `probe` = handshake only, print, exit (no fb, no VT
/// switch, no input) — the desk-side smoke test.
pub fn run(addr: &str, probe: bool) -> io::Result<()> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_nodelay(true).ok();
    let init = handshake(&mut stream)?;
    println!(
        "fbview: server \"{}\" {}x{}",
        init.name.trim(), init.width, init.height
    );
    if probe {
        return Ok(());
    }

    let fb = Arc::new(Fb::open()?);
    if init.width > fb.width || init.height > fb.height {
        eprintln!(
            "fbview: server {}x{} exceeds panel {}x{} — edges will clip; \
             set the guest output to the panel size",
            init.width, init.height, fb.width, fb.height
        );
    }
    // Center a smaller desktop on the panel.
    let off_x = fb.width.saturating_sub(init.width) / 2;
    let off_y = fb.height.saturating_sub(init.height) / 2;

    unsafe {
        let handler = on_term as *const () as libc::sighandler_t;
        libc::signal(libc::SIGTERM, handler);
        libc::signal(libc::SIGINT, handler);
    }

    quiesce_vt2();
    vt_activate(2)?;

    // Input → socket writer. One channel, one writer thread: RFB client
    // messages are tiny and interleaving must be atomic per message.
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    let mut wstream = stream.try_clone()?;
    let writer = std::thread::spawn(move || {
        for msg in rx {
            if QUIT.load(Ordering::Relaxed) && msg.is_empty() {
                break;
            }
            if !msg.is_empty() && wstream.write_all(&msg).is_err() {
                QUIT.store(true, Ordering::Relaxed);
                break;
            }
        }
        let _ = wstream.shutdown(std::net::Shutdown::Both);
    });

    let pos_x = Arc::new(AtomicU32::new(init.width / 2));
    let pos_y = Arc::new(AtomicU32::new(init.height / 2));
    let cursor = Arc::new(Mutex::new(Cursor::new()));

    if let Some(kbd) = find_keyboard() {
        let ktx = tx.clone();
        std::thread::spawn(move || kbd_thread(kbd, ktx));
    } else {
        eprintln!("fbview: no keyboard evdev found — view-only + mouse");
    }
    {
        let mtx = tx.clone();
        let (px, py) = (pos_x.clone(), pos_y.clone());
        let (mfb, mcur) = (fb.clone(), cursor.clone());
        let (w, h) = (init.width, init.height);
        std::thread::spawn(move || {
            mouse_thread(mtx, w, h, px, py, mfb, mcur, off_x, off_y)
        });
    }

    // Prime the pump: one full frame, then damage-driven increments.
    tx.send(update_request(false, init.width, init.height)).ok();

    let mut rect = Vec::new();
    let result: io::Result<()> = (|| {
        loop {
            if QUIT.load(Ordering::Relaxed) {
                return Ok(());
            }
            match rd_u8(&mut stream)? {
                0 => {
                    // FramebufferUpdate
                    rd_u8(&mut stream)?;
                    let nrects = rd_u16(&mut stream)?;
                    // The crosshair must not be captured into saved-under
                    // state that a blit then overwrites — lift it first.
                    if let Ok(mut c) = cursor.lock() {
                        c.erase(&fb);
                    }
                    for _ in 0..nrects {
                        let x = rd_u16(&mut stream)? as u32;
                        let y = rd_u16(&mut stream)? as u32;
                        let w = rd_u16(&mut stream)? as u32;
                        let h = rd_u16(&mut stream)? as u32;
                        let enc = rd_u32(&mut stream)? as i32;
                        if enc != 0 {
                            return Err(io::Error::other(format!(
                                "server sent encoding {enc}, only raw negotiated")));
                        }
                        let need = (w * h * 4) as usize;
                        rect.resize(need, 0);
                        stream.read_exact(&mut rect)?;
                        fb.blit(x + off_x, y + off_y, w, h, &rect);
                    }
                    if let Ok(mut c) = cursor.lock() {
                        c.draw(
                            &fb,
                            pos_x.load(Ordering::Relaxed) + off_x,
                            pos_y.load(Ordering::Relaxed) + off_y,
                        );
                    }
                    if tx.send(update_request(true, init.width, init.height)).is_err() {
                        return Ok(());
                    }
                }
                1 => {
                    // SetColourMapEntries — impossible in true-colour, drain.
                    rd_u8(&mut stream)?;
                    rd_u16(&mut stream)?;
                    let n = rd_u16(&mut stream)? as usize;
                    let mut skip = vec![0u8; n * 6];
                    stream.read_exact(&mut skip)?;
                }
                2 => {} // Bell
                3 => {
                    // ServerCutText
                    let mut pad = [0u8; 3];
                    stream.read_exact(&mut pad)?;
                    let len = rd_u32(&mut stream)? as usize;
                    let mut skip = vec![0u8; len];
                    stream.read_exact(&mut skip)?;
                }
                t => {
                    return Err(io::Error::other(format!(
                        "unknown server message type {t}")));
                }
            }
        }
    })();

    QUIT.store(true, Ordering::Relaxed);
    let _ = stream.shutdown(std::net::Shutdown::Both);
    drop(tx);
    let _ = writer.join();
    let _ = vt_activate(1);
    println!("fbview: detached; panel back on VT1 (cockpit).");
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imps2_packets_parse_and_desync_is_detected() {
        // sync bit set, left button, dx=+5, dy up 3 (screen -3... PS/2 +3
        // becomes screen dy=-3), wheel 0.
        let rep = parse_imps2(&[0x09, 5, 3, 0]).unwrap();
        assert_eq!(rep, MouseReport { buttons_vnc: 1, dx: 5, dy: -3, wheel: 0 });
        // ACK byte (0xfa) leading a packet has bit3 set... 0xfa & 0x08 =
        // 0x08 — the sync bit alone cannot reject it, which is why the
        // resync path shifts a single byte on parse failures elsewhere;
        // a genuine desync byte like 0x00 IS rejected here:
        assert!(parse_imps2(&[0x00, 1, 2, 3]).is_none());
        // negative dx via sign bit
        let rep = parse_imps2(&[0x18, 0xff, 0, 0]).unwrap();
        assert_eq!(rep.dx, -1);
        // right button maps to VNC bit2, middle to bit1
        assert_eq!(parse_imps2(&[0x0a, 0, 0, 0]).unwrap().buttons_vnc, 0b100);
        assert_eq!(parse_imps2(&[0x0c, 0, 0, 0]).unwrap().buttons_vnc, 0b010);
        // wheel byte is signed
        assert_eq!(parse_imps2(&[0x08, 0, 0, 0xff]).unwrap().wheel, -1);
    }

    #[test]
    fn keymap_covers_the_working_set_and_shift_shifts() {
        assert_eq!(keysym_for(30).0, 'a' as u32);
        assert_eq!(keysym_for(30).1, 'A' as u32);
        assert_eq!(keysym_for(2), ('1' as u32, '!' as u32));
        assert_eq!(keysym_for(28).0, 0xff0d); // Enter
        assert_eq!(keysym_for(103).0, 0xff52); // Up
        assert_eq!(keysym_for(59).0, 0xffbe); // F1
        assert_eq!(keysym_for(88).0, 0xffc9); // F12
        assert_eq!(keysym_for(0), (0, 0)); // reserved stays unmapped
    }

    #[test]
    fn rfb_client_messages_are_wire_exact() {
        assert_eq!(key_event(true, 0xff0d), vec![4, 1, 0, 0, 0, 0, 0xff, 0x0d]);
        assert_eq!(
            pointer_event(0b001, 5, 7),
            vec![5, 1, 0, 5, 0, 7]
        );
        let r = update_request(true, 3840, 2400);
        assert_eq!(r[0], 3);
        assert_eq!(r[1], 1);
        assert_eq!(&r[6..8], &3840u16.to_be_bytes());
        assert_eq!(&r[8..10], &2400u16.to_be_bytes());
    }
}
