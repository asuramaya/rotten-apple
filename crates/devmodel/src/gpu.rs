//! virtio-gpu, 2D only (VIRTIO 1.x section 5.7): the command set and nothing
//! about how a frame reaches the panel, which is [`Display`]'s job.
//!
//! The guest draws into its own memory. TRANSFER_TO_HOST would normally copy
//! that into a host-side resource and RESOURCE_FLUSH would copy it again to
//! the screen. We keep the guest's pages mapped and do one copy, at FLUSH, of
//! only the rectangle that changed. The guest waits for the flush to
//! complete, so the pixels are still its finished frame.

use crate::guestmem::{GuestMem, Region, PAGE};
use std::collections::HashMap;

pub const VIRTIO_ID_GPU: u16 = 16;
pub const VIRTIO_GPU_F_EDID: u64 = 1 << 1;
pub const CONFIG_LEN: usize = 16;

const GET_DISPLAY_INFO: u32 = 0x0100;
const RESOURCE_CREATE_2D: u32 = 0x0101;
const RESOURCE_UNREF: u32 = 0x0102;
const SET_SCANOUT: u32 = 0x0103;
const RESOURCE_FLUSH: u32 = 0x0104;
const TRANSFER_TO_HOST_2D: u32 = 0x0105;
const RESOURCE_ATTACH_BACKING: u32 = 0x0106;
const RESOURCE_DETACH_BACKING: u32 = 0x0107;
const GET_EDID: u32 = 0x010a;
const UPDATE_CURSOR: u32 = 0x0300;
const MOVE_CURSOR: u32 = 0x0301;

const OK_NODATA: u32 = 0x1100;
const OK_DISPLAY_INFO: u32 = 0x1101;
const OK_EDID: u32 = 0x1104;
const ERR_UNSPEC: u32 = 0x1200;
const ERR_OUT_OF_MEMORY: u32 = 0x1201;
const ERR_INVALID_SCANOUT: u32 = 0x1202;
const ERR_INVALID_RESOURCE: u32 = 0x1203;
const ERR_INVALID_PARAMETER: u32 = 0x1205;

const FLAG_FENCE: u32 = 1;
const HDR: usize = 24;
const MAX_SCANOUTS: usize = 16;
/// What a guest may make us keep. Mapping is the cost here, not memory.
const MAX_RESOURCES: usize = 256;
const MAX_BACKED_PAGES: usize = 512 * 1024 * 1024 / PAGE as usize;
const MAX_DIM: u32 = 16384;

pub const CURSOR_SIZE: u32 = 64;

pub const DRM_FORMAT_XRGB8888: u32 = 0x3432_5258;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

impl Rect {
    fn parse(b: &[u8]) -> Self {
        Rect { x: le32(b, 0), y: le32(b, 4), w: le32(b, 8), h: le32(b, 12) }
    }

    fn fits(&self, w: u32, h: u32) -> bool {
        self.x.checked_add(self.w).is_some_and(|e| e <= w) && self.y.checked_add(self.h).is_some_and(|e| e <= h)
    }

    pub fn intersect(&self, o: &Rect) -> Rect {
        let (x, y) = (self.x.max(o.x), self.y.max(o.y));
        let r = (self.x + self.w).min(o.x + o.w);
        let b = (self.y + self.h).min(o.y + o.h);
        if r <= x || b <= y { Rect::default() } else { Rect { x, y, w: r - x, h: b - y } }
    }

    pub fn union(&self, o: &Rect) -> Rect {
        if self.is_empty() { return *o; }
        if o.is_empty() { return *self; }
        let (x, y) = (self.x.min(o.x), self.y.min(o.y));
        let r = (self.x + self.w).max(o.x + o.w);
        let b = (self.y + self.h).max(o.y + o.h);
        Rect { x, y, w: r - x, h: b - y }
    }

    pub fn is_empty(&self) -> bool {
        self.w == 0 || self.h == 0
    }
}

/// What the guest is showing. `pixels` starts at the screen's top-left corner.
pub struct Frame<'a> {
    pub pixels: &'a [u8],
    pub stride: usize,
    pub width: u32,
    pub height: u32,
    pub fourcc: u32,
}

/// A monitor the guest is told it has. The default is a socket with none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Screen {
    pub size: (u32, u32),
    /// Its own description, from which the guest takes modes and pixel density.
    pub edid: Option<Vec<u8>>,
}

/// Lives on the device thread; it does not have to be `Send`. `screen` counts
/// from 0, in the order of the [`Screen`]s given to [`Gpu::new`].
pub trait Display {
    /// `dirty` changed since the last call. Returning paces the guest: it
    /// draws its next frame only after this does.
    fn show(&mut self, screen: usize, frame: &Frame, dirty: Rect);
    fn blank(&mut self, _screen: usize) {}
    /// 64x64 premultiplied ARGB, or none to hide it.
    fn cursor(&mut self, _screen: usize, _argb: Option<&[u8]>) {}
    /// Where its top-left corner is. (Linux sends that, not the hotspot.)
    fn move_cursor(&mut self, _screen: usize, _x: i32, _y: i32) {}
    /// Called a few times a second whether or not the guest draws. Returns the
    /// monitors if they changed; as many as there were.
    fn tick(&mut self) -> Option<Vec<Screen>> { None }
}

struct Resource {
    w: u32,
    h: u32,
    fourcc: u32,
    backing: Option<Region>,
}

pub struct Gpu<D> {
    pub display: D,
    screens: Vec<Screen>,
    resources: HashMap<u32, Resource>,
    backed_pages: usize,
    /// Per screen: the picture it shows, and which part of it.
    scanouts: Vec<Option<(u32, Rect)>>,
    /// Per screen: the pointer's picture (0 is none) and position.
    cursors: Vec<(u32, i32, i32)>,
    pub flushes: u64,
    pub pixels_copied: u64,
}

/// `struct virtio_gpu_config`: the number of screens, no 3D capabilities.
pub fn config(screens: &[Screen]) -> [u8; CONFIG_LEN] {
    let mut c = [0u8; CONFIG_LEN];
    c[8] = screens.len().min(MAX_SCANOUTS) as u8;
    c
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn le64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

fn fourcc(virtio_format: u32) -> Option<u32> {
    match virtio_format {
        1 | 2 => Some(DRM_FORMAT_XRGB8888), // B8G8R8A8, B8G8R8X8: all Linux uses
        _ => None,
    }
}

impl<D: Display> Gpu<D> {
    pub fn new(mut screens: Vec<Screen>, display: D) -> Self {
        screens.truncate(MAX_SCANOUTS);
        let (scanouts, cursors) = (vec![None; screens.len()], vec![(0, 0, 0); screens.len()]);
        Gpu { display, screens, resources: HashMap::new(), backed_pages: 0, scanouts, cursors, flushes: 0, pixels_copied: 0 }
    }

    /// Monitors came or went. True if the guest must be told.
    pub fn set_screens(&mut self, mut screens: Vec<Screen>) -> bool {
        screens.resize(self.screens.len(), Screen::default());
        if screens == self.screens { return false; }
        self.screens = screens;
        // A monitor may have been replaced under a picture. The guest would
        // send it only what changes next, so draw all of it now.
        for i in 0..self.screens.len() {
            let Some((_, all)) = self.scanouts[i].filter(|_| self.screens[i] != Screen::default()) else { continue };
            let _ = self.draw(i, all);
            let (id, x, y) = self.cursors[i];
            self.display.cursor(i, cursor_image(&self.resources, id));
            self.display.move_cursor(i, x, y);
        }
        true
    }

    /// Show the part of screen `i`'s picture that lies in `rect` of it.
    fn draw(&mut self, i: usize, rect: Rect) -> Result<(), u32> {
        let Some((id, screen)) = self.scanouts[i] else { return Ok(()) };
        let r = self.resources.get(&id).ok_or(ERR_INVALID_RESOURCE)?;
        let stride = r.w as usize * 4;
        let start = screen.y as usize * stride + screen.x as usize * 4;
        let end = (screen.y + screen.h) as usize * stride;
        let pixels = r.backing.as_ref().map(Region::pixels).filter(|p| p.len() >= end).ok_or(ERR_INVALID_PARAMETER)?;
        let hit = rect.intersect(&screen);
        if !hit.is_empty() {
            self.flushes += 1;
            self.pixels_copied += u64::from(hit.w) * u64::from(hit.h);
            let dirty = Rect { x: hit.x - screen.x, y: hit.y - screen.y, ..hit };
            let frame = Frame { pixels: &pixels[start..], stride, width: screen.w, height: screen.h, fourcc: r.fourcc };
            self.display.show(i, &frame, dirty);
        }
        Ok(())
    }

    fn turn_off(&mut self, screen: usize) {
        if self.scanouts[screen].take().is_some() { self.display.blank(screen); }
    }

    /// The driver reset the device: forget everything it told us.
    pub fn reset(&mut self) {
        self.resources.clear();
        self.backed_pages = 0;
        for i in 0..self.scanouts.len() {
            self.turn_off(i);
            self.display.cursor(i, None);
            self.cursors[i] = (0, 0, 0);
        }
    }

    /// Answer one control request.
    pub fn control(&mut self, mem: &impl GuestMem, req: &[u8]) -> Vec<u8> {
        if req.len() < HDR {
            return reply(&[0; HDR], ERR_UNSPEC, &[]);
        }
        let (hdr, body) = req.split_at(HDR);
        let mut data = Vec::new();
        let code = match self.command(mem, le32(hdr, 0), body, &mut data) {
            Ok(c) | Err(c) => c,
        };
        reply(hdr, code, &data)
    }

    fn command(&mut self, mem: &impl GuestMem, cmd: u32, b: &[u8], out: &mut Vec<u8>) -> Result<u32, u32> {
        let need = |n: usize| if b.len() < n { Err(ERR_INVALID_PARAMETER) } else { Ok(()) };
        match cmd {
            GET_DISPLAY_INFO => {
                out.resize(MAX_SCANOUTS * 24, 0);
                // Side by side: a suggestion, the guest's desktop decides.
                let mut left = 0u32;
                for (s, o) in self.screens.iter().zip(out.chunks_exact_mut(24)) {
                    let (w, h) = s.size;
                    for (at, v) in [(0, left), (8, w), (12, h), (16, u32::from(w > 0) /* enabled */)] {
                        o[at..at + 4].copy_from_slice(&v.to_le_bytes());
                    }
                    left = left.saturating_add(w);
                }
                Ok(OK_DISPLAY_INFO)
            }
            GET_EDID => {
                need(8)?;
                let screen = self.screens.get(le32(b, 0) as usize).ok_or(ERR_INVALID_SCANOUT)?;
                let mut edid = screen.edid.clone().unwrap_or_default();
                edid.truncate(1024);
                out.extend((edid.len() as u32).to_le_bytes());
                out.extend([0; 4]);
                edid.resize(1024, 0);
                out.extend(edid);
                Ok(OK_EDID)
            }
            RESOURCE_CREATE_2D => {
                need(16)?;
                let (id, w, h) = (le32(b, 0), le32(b, 8), le32(b, 12));
                if id == 0 || self.resources.contains_key(&id) {
                    return Err(ERR_INVALID_RESOURCE);
                }
                let fourcc = fourcc(le32(b, 4)).ok_or(ERR_INVALID_PARAMETER)?;
                if w == 0 || h == 0 || w > MAX_DIM || h > MAX_DIM {
                    return Err(ERR_INVALID_PARAMETER);
                }
                if self.resources.len() >= MAX_RESOURCES {
                    return Err(ERR_OUT_OF_MEMORY);
                }
                self.resources.insert(id, Resource { w, h, fourcc, backing: None });
                Ok(OK_NODATA)
            }
            RESOURCE_UNREF => {
                need(4)?;
                let id = le32(b, 0);
                self.detach(id)?;
                self.resources.remove(&id);
                for i in 0..self.scanouts.len() {
                    if self.scanouts[i].is_some_and(|s| s.0 == id) { self.turn_off(i); }
                }
                Ok(OK_NODATA)
            }
            RESOURCE_ATTACH_BACKING => {
                need(8)?;
                self.attach(mem, le32(b, 0), le32(b, 4) as usize, &b[8..])
            }
            RESOURCE_DETACH_BACKING => {
                need(4)?;
                self.detach(le32(b, 0))?;
                Ok(OK_NODATA)
            }
            // The copy happens at FLUSH, straight from the guest's pages.
            TRANSFER_TO_HOST_2D => {
                need(32)?;
                let r = self.resources.get(&le32(b, 24)).ok_or(ERR_INVALID_RESOURCE)?;
                if !Rect::parse(b).fits(r.w, r.h) {
                    return Err(ERR_INVALID_PARAMETER);
                }
                Ok(OK_NODATA)
            }
            SET_SCANOUT => {
                need(24)?;
                let (rect, scanout, id) = (Rect::parse(b), le32(b, 16) as usize, le32(b, 20));
                if scanout >= self.scanouts.len() {
                    return Err(ERR_INVALID_SCANOUT);
                }
                if id == 0 {
                    self.turn_off(scanout);
                    return Ok(OK_NODATA);
                }
                let r = self.resources.get(&id).ok_or(ERR_INVALID_RESOURCE)?;
                if rect.is_empty() || !rect.fits(r.w, r.h) {
                    return Err(ERR_INVALID_PARAMETER);
                }
                self.scanouts[scanout] = Some((id, rect));
                Ok(OK_NODATA)
            }
            RESOURCE_FLUSH => {
                need(24)?;
                let (rect, id) = (Rect::parse(b), le32(b, 16));
                let r = self.resources.get(&id).ok_or(ERR_INVALID_RESOURCE)?;
                if !rect.fits(r.w, r.h) {
                    return Err(ERR_INVALID_PARAMETER);
                }
                // One picture may span several screens.
                for i in 0..self.scanouts.len() {
                    if self.scanouts[i].is_some_and(|s| s.0 == id) { self.draw(i, rect)?; }
                }
                Ok(OK_NODATA)
            }
            _ => Err(ERR_UNSPEC),
        }
    }

    fn attach(&mut self, mem: &impl GuestMem, id: u32, n: usize, entries: &[u8]) -> Result<u32, u32> {
        let r = self.resources.get_mut(&id).ok_or(ERR_INVALID_RESOURCE)?;
        if r.backing.is_some() || n == 0 || entries.len() / 16 < n {
            return Err(ERR_INVALID_PARAMETER);
        }
        // Whole pages only, so the image is contiguous once mapped. The last
        // piece may end part-way through its page.
        let mut gfns = Vec::new();
        for (k, e) in entries.chunks_exact(16).take(n).enumerate() {
            let (addr, len) = (le64(e, 0), u64::from(le32(e, 8)));
            if addr % PAGE != 0 || len == 0 || (len % PAGE != 0 && k + 1 != n) {
                return Err(ERR_INVALID_PARAMETER);
            }
            let first = addr / PAGE;
            let pages = len.div_ceil(PAGE);
            if self.backed_pages + gfns.len() + pages as usize > MAX_BACKED_PAGES {
                return Err(ERR_OUT_OF_MEMORY);
            }
            gfns.extend(first..first + pages);
        }
        r.backing = Some(mem.map_frames(&gfns).map_err(|_| ERR_INVALID_PARAMETER)?);
        self.backed_pages += gfns.len();
        Ok(OK_NODATA)
    }

    fn detach(&mut self, id: u32) -> Result<(), u32> {
        let r = self.resources.get_mut(&id).ok_or(ERR_INVALID_RESOURCE)?;
        if let Some(b) = r.backing.take() {
            self.backed_pages -= b.len() / PAGE as usize;
        }
        Ok(())
    }

    /// One request from the cursor queue. It has no reply.
    pub fn cursor(&mut self, req: &[u8]) {
        if req.len() < HDR + 32 {
            return;
        }
        let b = &req[HDR..];
        let screen = le32(b, 0) as usize;
        if screen >= self.screens.len() { return; }
        match le32(req, 0) {
            UPDATE_CURSOR => {
                self.cursors[screen].0 = le32(b, 16);
                self.display.cursor(screen, cursor_image(&self.resources, le32(b, 16)));
            }
            MOVE_CURSOR => {}
            _ => return,
        }
        let (x, y) = (le32(b, 4) as i32, le32(b, 8) as i32);
        (self.cursors[screen].1, self.cursors[screen].2) = (x, y);
        self.display.move_cursor(screen, x, y);
    }
}

/// The pointer picture in resource `id`, if it is one.
fn cursor_image(resources: &HashMap<u32, Resource>, id: u32) -> Option<&[u8]> {
    let r = resources.get(&id).filter(|r| (r.w, r.h) == (CURSOR_SIZE, CURSOR_SIZE))?;
    r.backing.as_ref()?.pixels().get(..(CURSOR_SIZE * CURSOR_SIZE * 4) as usize)
}

/// `struct virtio_gpu_ctrl_hdr` plus `data`. A fence is answered by copying
/// it back: everything here is finished before the reply is written.
fn reply(req_hdr: &[u8], code: u32, data: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; HDR];
    out[..4].copy_from_slice(&code.to_le_bytes());
    if le32(req_hdr, 4) & FLAG_FENCE != 0 {
        out[4..HDR].copy_from_slice(&req_hdr[4..HDR]);
    }
    out.extend(data);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guestmem::fake::FakeMem;

    #[derive(Default)]
    struct Spy {
        shown: Vec<(Rect, u32, u32, u8)>,
        blanks: u32,
        cursor: Option<Option<u8>>,
        at: (i32, i32),
        /// Which screen each call was for.
        screens: Vec<usize>,
    }

    impl Display for Spy {
        fn show(&mut self, s: usize, f: &Frame, d: Rect) {
            self.screens.push(s);
            let at = d.y as usize * f.stride + d.x as usize * 4;
            self.shown.push((d, f.width, f.height, f.pixels[at]));
        }
        fn blank(&mut self, s: usize) { self.blanks += 1; self.screens.push(s); }
        fn cursor(&mut self, s: usize, i: Option<&[u8]>) { self.screens.push(s); self.cursor = Some(i.map(|p| p[0])); }
        fn move_cursor(&mut self, _: usize, x: i32, y: i32) { self.at = (x, y); }
    }

    fn cmd(ty: u32, words: &[u32]) -> Vec<u8> {
        let mut v = vec![0u8; HDR];
        v[..4].copy_from_slice(&ty.to_le_bytes());
        for w in words { v.extend(w.to_le_bytes()); }
        v
    }

    fn gpu() -> Gpu<Spy> {
        Gpu::new(vec![Screen { size: (3840, 2400), edid: None }], Spy::default())
    }

    fn code(r: Vec<u8>) -> u32 { le32(&r, 0) }

    /// Entries for ATTACH_BACKING: (guest address, length).
    fn attach(id: u32, ents: &[(u64, u32)]) -> Vec<u8> {
        let mut v = cmd(RESOURCE_ATTACH_BACKING, &[id, ents.len() as u32]);
        for (a, l) in ents { v.extend(a.to_le_bytes()); v.extend(l.to_le_bytes()); v.extend([0; 4]); }
        v
    }

    /// A 64x32 picture (8 KiB) at guest page 4, on screen.
    fn on_screen() -> (std::rc::Rc<FakeMem>, Gpu<Spy>) {
        let m = FakeMem::new(64);
        let mut g = gpu();
        assert_eq!(code(g.control(&*m, &cmd(RESOURCE_CREATE_2D, &[7, 2, 64, 32]))), OK_NODATA);
        assert_eq!(code(g.control(&*m, &attach(7, &[(0x4000, 4096), (0x5000, 4096)]))), OK_NODATA);
        assert_eq!(code(g.control(&*m, &cmd(SET_SCANOUT, &[0, 0, 64, 32, 0, 7]))), OK_NODATA);
        (m, g)
    }

    #[test]
    fn only_the_changed_rectangle_is_shown() {
        let (m, mut g) = on_screen();
        m.write(0x4000 + 20 * 256 + 10 * 4, &[0xAB]).unwrap();
        assert_eq!(code(g.control(&*m, &cmd(TRANSFER_TO_HOST_2D, &[10, 20, 5, 6, 0, 0, 7, 0]))), OK_NODATA);
        assert_eq!(code(g.control(&*m, &cmd(RESOURCE_FLUSH, &[10, 20, 5, 6, 7, 0]))), OK_NODATA);
        assert_eq!(g.display.shown, [(Rect { x: 10, y: 20, w: 5, h: 6 }, 64, 32, 0xAB)]);
        assert_eq!(g.pixels_copied, 30);
    }

    #[test]
    fn a_scanout_offset_moves_the_origin() {
        let (m, mut g) = on_screen();
        m.write(0x4000 + 9 * 256 + 8 * 4, &[0xCD]).unwrap();
        g.control(&*m, &cmd(SET_SCANOUT, &[8, 8, 16, 16, 0, 7]));
        g.control(&*m, &cmd(RESOURCE_FLUSH, &[0, 9, 64, 1, 7, 0]));
        assert_eq!(g.display.shown, [(Rect { x: 0, y: 1, w: 16, h: 1 }, 16, 16, 0xCD)]);
    }

    #[test]
    fn two_screens_are_told_apart() {
        let m = FakeMem::new(64);
        let screens = vec![Screen { size: (64, 32), edid: None }, Screen { size: (32, 16), edid: Some(vec![5; 128]) }];
        assert_eq!(config(&screens)[8], 2);
        let mut g = Gpu::new(screens, Spy::default());
        let r = g.control(&*m, &cmd(GET_DISPLAY_INFO, &[]));
        let second: Vec<u32> = (0..5).map(|i| le32(&r, HDR + 24 + i * 4)).collect();
        assert_eq!(second, [64, 0, 32, 16, 1], "to the right of the first");
        assert_eq!(le32(&r, HDR + 48 + 16), 0, "there is no third");
        assert_eq!(le32(&g.control(&*m, &cmd(GET_EDID, &[0, 0])), HDR), 0, "it has none");
        assert_eq!(le32(&g.control(&*m, &cmd(GET_EDID, &[1, 0])), HDR), 128);
        assert_eq!(code(g.control(&*m, &cmd(GET_EDID, &[2, 0]))), ERR_INVALID_SCANOUT);

        // One picture across both; the second shows its right half.
        g.control(&*m, &cmd(RESOURCE_CREATE_2D, &[7, 2, 64, 32]));
        g.control(&*m, &attach(7, &[(0x4000, 8192)]));
        g.control(&*m, &cmd(SET_SCANOUT, &[0, 0, 64, 32, 0, 7]));
        g.control(&*m, &cmd(SET_SCANOUT, &[32, 0, 32, 16, 1, 7]));
        g.control(&*m, &cmd(RESOURCE_FLUSH, &[40, 2, 4, 4, 7, 0]));
        assert_eq!(g.display.screens, [0, 1]);
        assert_eq!((g.display.shown[0].0.x, g.display.shown[1].0.x), (40, 8));
        g.control(&*m, &cmd(RESOURCE_FLUSH, &[0, 0, 4, 4, 7, 0]));
        assert_eq!(g.display.screens, [0, 1, 0], "nothing changed on the second");

        g.cursor(&cmd(UPDATE_CURSOR, &[1, 5, 6, 0, 0, 0, 0, 0]));
        g.cursor(&cmd(UPDATE_CURSOR, &[2, 9, 9, 0, 0, 0, 0, 0])); // no such screen
        assert_eq!((g.display.screens.pop(), g.display.at), (Some(1), (5, 6)));
        g.control(&*m, &cmd(SET_SCANOUT, &[0, 0, 0, 0, 1, 0]));
        assert_eq!((g.display.screens.pop(), g.display.blanks), (Some(1), 1));
        g.control(&*m, &cmd(RESOURCE_UNREF, &[7]));
        assert_eq!(g.display.blanks, 2, "only the first was still on");
    }

    #[test]
    fn a_monitor_that_comes_back_gets_the_whole_picture() {
        let (m, mut g) = on_screen();
        let monitor = Screen { size: (64, 32), edid: None };
        g.screens.push(Screen::default());
        g.scanouts.push(None);
        g.cursors.push((0, 0, 0));
        let r = g.control(&*m, &cmd(GET_DISPLAY_INFO, &[]));
        assert_eq!((le32(&r, HDR + 16), le32(&r, HDR + 24 + 16)), (1, 0), "an empty socket");
        g.control(&*m, &cmd(SET_SCANOUT, &[8, 0, 32, 32, 1, 7]));
        g.cursor(&cmd(MOVE_CURSOR, &[1, 5, 6, 0, 0, 0, 0, 0]));
        assert!(g.set_screens(vec![Screen::default(), monitor.clone()]));
        assert_eq!(g.display.shown, [(Rect { x: 0, y: 0, w: 32, h: 32 }, 32, 32, 0)], "only on the one that is there");
        assert_eq!(g.display.at, (5, 6));
        assert!(!g.set_screens(vec![Screen::default(), monitor]), "nothing new");
        assert!(g.set_screens(vec![]));
        assert_eq!((g.screens.len(), g.display.shown.len()), (2, 1));
    }

    #[test]
    fn a_fence_comes_back_and_display_info_names_the_panel() {
        let m = FakeMem::new(4);
        let mut g = gpu();
        let mut c = cmd(GET_DISPLAY_INFO, &[]);
        c[4] = 1;
        c[8] = 42;
        let r = g.control(&*m, &c);
        assert_eq!((r.len(), le32(&r, 0), r[4], r[8]), (24 + 384, OK_DISPLAY_INFO, 1, 42));
        assert_eq!((le32(&r, 32), le32(&r, 36), le32(&r, 40)), (3840, 2400, 1));
        g.screens[0].edid = Some(vec![9; 128]);
        let r = g.control(&*m, &cmd(GET_EDID, &[0, 0]));
        assert_eq!((r.len(), le32(&r, 24), r[32], r[32 + 128]), (24 + 8 + 1024, 128, 9, 0));
    }

    #[test]
    fn hostile_requests_are_refused() {
        let (m, mut g) = on_screen();
        let mut refused = |c: Vec<u8>| assert!(code(g.control(&*m, &c)) >= 0x1200, "{c:?}");
        refused(vec![]);
        refused(vec![1, 2, 3]);
        refused(cmd(0xdead, &[]));
        for c in [GET_EDID, RESOURCE_CREATE_2D, RESOURCE_UNREF, SET_SCANOUT, RESOURCE_FLUSH, TRANSFER_TO_HOST_2D,
                  RESOURCE_ATTACH_BACKING, RESOURCE_DETACH_BACKING] {
            refused(cmd(c, &[])); // truncated
        }
        refused(cmd(RESOURCE_CREATE_2D, &[0, 2, 4, 4])); // id 0
        refused(cmd(RESOURCE_CREATE_2D, &[7, 2, 4, 4])); // in use
        refused(cmd(RESOURCE_CREATE_2D, &[8, 2, u32::MAX, 4]));
        refused(cmd(RESOURCE_CREATE_2D, &[8, 99, 4, 4]));
        refused(cmd(RESOURCE_FLUSH, &[u32::MAX, 0, 2, 1, 7, 0])); // overflows
        refused(cmd(RESOURCE_FLUSH, &[0, 0, 65, 1, 7, 0]));
        refused(cmd(SET_SCANOUT, &[0, 0, 64, 33, 0, 7]));
        refused(cmd(SET_SCANOUT, &[0, 0, 64, 32, 1, 7])); // no such screen
        refused(cmd(RESOURCE_CREATE_2D, &[9, 2, 64, 64]).iter().take(30).copied().collect());
        refused(attach(7, &[(0x4000, 4096)])); // already backed
        refused(attach(99, &[(0x4000, 4096)]));
        assert_eq!(code(g.control(&*m, &cmd(RESOURCE_CREATE_2D, &[9, 2, 64, 32]))), OK_NODATA);
        let mut refused = |c: Vec<u8>| assert!(code(g.control(&*m, &c)) >= 0x1200, "{c:?}");
        refused(attach(9, &[(0x4001, 4096)]));
        refused(attach(9, &[(0x4000, 100), (0x5000, 4096)])); // a hole
        refused(attach(9, &[(0x4000, 0)]));
        refused(attach(9, &[(u64::MAX - 4095, u32::MAX)]));
        refused(attach(9, &[(0xffff_f000, 4096)])); // not guest memory
        refused(cmd(RESOURCE_ATTACH_BACKING, &[9, u32::MAX]));
        assert!(g.display.shown.is_empty());
    }

    /// Too little memory behind a picture must not read past it.
    #[test]
    fn a_short_backing_is_never_read_past() {
        let m = FakeMem::new(64);
        let mut g = gpu();
        g.control(&*m, &cmd(RESOURCE_CREATE_2D, &[7, 2, 64, 32]));
        g.control(&*m, &attach(7, &[(0x4000, 4096)]));
        g.control(&*m, &cmd(SET_SCANOUT, &[0, 0, 64, 32, 0, 7]));
        assert_eq!(code(g.control(&*m, &cmd(RESOURCE_FLUSH, &[0, 0, 1, 1, 7, 0]))), ERR_INVALID_PARAMETER);
        assert!(g.display.shown.is_empty());
    }

    #[test]
    fn dropping_the_shown_picture_blanks_the_screen() {
        let (m, mut g) = on_screen();
        g.control(&*m, &cmd(RESOURCE_UNREF, &[7]));
        assert_eq!((g.display.blanks, g.backed_pages), (1, 0));
        let (_, mut g) = on_screen();
        g.reset();
        assert_eq!((g.display.blanks, g.backed_pages, g.resources.len()), (1, 0, 0));
    }

    #[test]
    fn cursor_moves_without_touching_the_frame() {
        let (m, mut g) = on_screen();
        g.control(&*m, &cmd(RESOURCE_CREATE_2D, &[3, 1, 64, 64]));
        g.control(&*m, &attach(3, &[(0x8000, 16384)]));
        m.write(0x8000, &[0x77]).unwrap();
        g.cursor(&cmd(UPDATE_CURSOR, &[0, 5, 6, 0, 3, 1, 1, 0]));
        assert_eq!((g.display.cursor, g.display.at), (Some(Some(0x77)), (5, 6)));
        g.cursor(&cmd(MOVE_CURSOR, &[0, -4i32 as u32, 9, 0, 0, 0, 0, 0]));
        assert_eq!((g.display.cursor, g.display.at), (Some(Some(0x77)), (-4, 9)));
        g.cursor(&cmd(UPDATE_CURSOR, &[0, 0, 0, 0, 0, 0, 0, 0]));
        assert_eq!(g.display.cursor, Some(None));
        g.cursor(&[1, 2]);
        assert!(g.display.shown.is_empty());
    }
}
