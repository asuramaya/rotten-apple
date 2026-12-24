//! A few lines of text of dom0's own, over a corner of the guest's picture.

use std::io::Read as _;

/// XRGB, opaque.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Note { pub w: u32, pub h: u32, pub pixels: Vec<u8> }

/// A Linux console font (PSF). dom0's image has them, for the cockpit.
pub struct Font { w: usize, h: usize, stride: usize, glyphs: Vec<u8> }

impl Font {
    pub fn parse(b: &[u8]) -> Option<Font> {
        let word = |i: usize| Some(u32::from_le_bytes(b.get(i * 4..i * 4 + 4)?.try_into().ok()?) as usize);
        let (at, count, size, h, w) = if b.get(..4)? == [0x72, 0xb5, 0x4a, 0x86] {
            (word(2)?, word(4)?, word(5)?, word(6)?, word(7)?)
        } else if b.get(..2)? == [0x36, 0x04] {
            let h = usize::from(*b.get(3)?);
            (4, 256, h, h, 8)
        } else {
            return None;
        };
        let stride = w.div_ceil(8);
        // The first 128 are ASCII, all we use.
        if w == 0 || h == 0 || h > 128 || w > 128 || size != stride * h || count < 128 { return None; }
        Some(Font { w, h, stride, glyphs: b.get(at..at.checked_add(128 * size)?)?.to_vec() })
    }

    /// One that can be read on a screen of this height.
    pub fn load(screen_h: u32) -> Option<Font> {
        let name = if screen_h > 1300 { "Uni3-TerminusBold32x16" } else { "Uni3-TerminusBold16" };
        let mut child = std::process::Command::new("gzip").args(["-dc", &format!("/usr/share/consolefonts/{name}.psf.gz")])
            .stdin(std::process::Stdio::null()).stdout(std::process::Stdio::piped()).spawn().ok()?;
        let mut b = Vec::new();
        let read = child.stdout.take()?.read_to_end(&mut b);
        let _ = child.wait();
        read.ok()?;
        Font::parse(&b)
    }

    fn lit(&self, c: u8, x: usize, y: usize) -> bool {
        let c = usize::from(if c.is_ascii_graphic() || c == b' ' { c } else { b'?' });
        self.glyphs[(c * self.h + y) * self.stride + x / 8] & 0x80 >> (x % 8) != 0
    }

    /// The first line stands out.
    pub fn note(&self, lines: &[String], max_w: u32) -> Note {
        const EDGE: usize = 2;
        let pad = self.h / 2;
        let fit = (max_w as usize).saturating_sub(2 * pad) / self.w;
        let columns = lines.iter().map(String::len).max().unwrap_or(0).min(fit);
        let (w, h) = (columns * self.w + 2 * pad, lines.len() * self.h * 5 / 4 + 2 * pad);
        let mut pixels = Vec::with_capacity(w * h * 4);
        for y in 0..h {
            for x in 0..w {
                let edge = x < EDGE || y < EDGE || x + EDGE >= w || y + EDGE >= h;
                let text = || {
                    let (x, y) = (x.checked_sub(pad)?, y.checked_sub(pad)?);
                    let (row, y) = (y / (self.h * 5 / 4), y % (self.h * 5 / 4));
                    let c = *lines.get(row)?.as_bytes().get(x / self.w).filter(|_| x / self.w < columns && y < self.h)?;
                    self.lit(c, x % self.w, y).then_some(if row == 0 { 0x00ff_ffffu32 } else { 0x00b8_c0cc })
                };
                let c = if edge { 0x00e0_5a47 } else { text().unwrap_or(0x0020_242c) };
                pixels.extend_from_slice(&c.to_le_bytes());
            }
        }
        Note { w: w as u32, h: h as u32, pixels }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn font() -> Font {
        let mut b = vec![0x36, 4, 0, 8];
        b.resize(4 + 256 * 8, 0);
        b[4 + usize::from(b'I') * 8..][..8].fill(0x10);
        Font::parse(&b).unwrap()
    }

    #[test]
    fn text_is_drawn_inside_the_box() {
        let n = font().note(&["II".into(), "I\u{1}".into()], 1000);
        assert_eq!((n.w, n.h, n.pixels.len()), (24, 28, 24 * 28 * 4));
        let at = |x: usize, y: usize| u32::from_le_bytes(n.pixels[(y * 24 + x) * 4..][..4].try_into().unwrap());
        assert_eq!((at(0, 0), at(4 + 3, 4), at(4 + 2, 4), at(4 + 11, 4), at(4 + 3, 14)), (0xe0_5a47, 0xff_ffff, 0x20_242c, 0xff_ffff, 0xb8_c0cc));
        assert_eq!(font().note(&["I".repeat(500)], 100).w, 11 * 8 + 8);
    }

    #[test]
    fn a_broken_font_is_no_font() {
        for b in [&b""[..], b"\x36\x04\x00\x10", b"\x72\xb5\x4a\x86\0\0\0\0\xff\xff\xff\xff"] { assert!(Font::parse(b).is_none()); }
    }
}
