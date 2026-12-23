//! virtio-snd (VIRTIO 1.2 section 5.14), one stereo output: the messages and
//! the order of things. How sound is made is [`Speaker`]'s job.
//!
//! The guest hands over its sound one period at a time and counts a period
//! as played when we give it back. We give it back once the speaker has
//! taken it, and say how much is still on its way.

use crate::guestmem::GuestMem;
use crate::virtqueue::Chain;
use std::collections::VecDeque;

pub const VIRTIO_ID_SOUND: u16 = 25;
/// Control, events, playback, capture.
pub const QUEUES: u16 = 4;

const R_JACK_INFO: u32 = 1;
const R_PCM_INFO: u32 = 0x0100;
const R_PCM_SET_PARAMS: u32 = 0x0101;
const R_PCM_PREPARE: u32 = 0x0102;
const R_PCM_RELEASE: u32 = 0x0103;
const R_PCM_START: u32 = 0x0104;
const R_PCM_STOP: u32 = 0x0105;
const R_CHMAP_INFO: u32 = 0x0200;
const S_OK: u32 = 0x8000;
const S_BAD_MSG: u32 = 0x8001;
const S_NOT_SUPP: u32 = 0x8002;
const S_IO_ERR: u32 = 0x8003;

const FMT_S16: u8 = 5;
const FMT_S32: u8 = 17;
const RATE_44100: u8 = 6;
const RATE_48000: u8 = 7;
const PCM_INFO_LEN: usize = 32;
/// Before the samples: the stream's number.
const XFER_HDR: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Format {
    pub rate: u32,
    pub channels: u32,
    /// Bytes per sample: 2 or 4, signed, little-endian.
    pub sample: u32,
}

impl Format {
    pub fn frame(&self) -> usize { (self.channels * self.sample) as usize }
}

/// None of this may fail: a guest whose sound card stops taking sound hangs
/// its players, so a speaker that is gone swallows sound at the usual pace.
pub trait Speaker {
    /// A new sound begins, in this format.
    fn open(&mut self, f: Format);
    /// Take whole frames from the front of `data`, as many as fit now.
    /// Returns the bytes taken.
    fn write(&mut self, data: &[u8]) -> usize;
    /// Bytes taken and not yet heard.
    fn waiting(&mut self) -> usize;
    /// No more for now. What was taken should still be heard.
    fn stop(&mut self);
    /// About once a second.
    fn tick(&mut self) {}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State { Idle, Set, Prepared, Running, Stopped }

pub struct Sound<S> {
    pub speaker: S,
    state: State,
    format: Option<Format>,
    /// Periods to play, in order, and how far into the first one we are.
    /// Their sound stays in the guest until its turn, which bounds what a
    /// guest can make us hold.
    pending: VecDeque<Chain>,
    current: Option<(Vec<u8>, usize)>,
}

/// `struct virtio_snd_config`: no jacks, one stream, no channel maps.
pub fn config() -> [u8; 16] {
    let mut c = [0u8; 16];
    c[4] = 1;
    c
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn pcm_info() -> [u8; PCM_INFO_LEN] {
    let mut i = [0u8; PCM_INFO_LEN];
    i[8..16].copy_from_slice(&(1u64 << FMT_S16 | 1 << FMT_S32).to_le_bytes());
    i[16..24].copy_from_slice(&(1u64 << RATE_44100 | 1 << RATE_48000).to_le_bytes());
    i[24] = 0; // output
    i[25] = 1;
    i[26] = 2;
    i
}

impl<S: Speaker> Sound<S> {
    pub fn new(speaker: S) -> Self {
        Sound { speaker, state: State::Idle, format: None, pending: VecDeque::new(), current: None }
    }

    /// The driver reset the device. Its buffers must not be touched again.
    pub fn reset(&mut self) {
        if self.state == State::Running { self.speaker.stop(); }
        self.pending.clear();
        self.current = None;
        (self.state, self.format) = (State::Idle, None);
    }

    /// Is there sound waiting for room in the speaker?
    pub fn busy(&self) -> bool {
        self.state == State::Running && !self.pending.is_empty()
    }

    /// Answer one control request. The periods returned with it go back to
    /// the guest first: the driver waits for them, and then for the answer.
    pub fn control(&mut self, mem: &impl GuestMem, req: &[u8]) -> (Vec<u8>, Vec<Chain>) {
        let mut data = Vec::new();
        let mut back = Vec::new();
        let code = self.command(req, &mut data, &mut back).unwrap_or_else(|e| e);
        for c in &back { let _ = c.write_all(mem, &status(S_OK, 0)); }
        let mut out = code.to_le_bytes().to_vec();
        out.extend(data);
        (out, back)
    }

    fn command(&mut self, req: &[u8], data: &mut Vec<u8>, back: &mut Vec<Chain>) -> Result<u32, u32> {
        let word = |i: usize| le32(req, 4 * i).ok_or(S_BAD_MSG);
        let code = word(0)?;
        match code {
            R_PCM_INFO => {
                let (start, count, size) = (word(1)?, word(2)?, word(3)? as usize);
                if start != 0 || count != 1 || size < PCM_INFO_LEN || size > 4096 { return Err(S_BAD_MSG); }
                data.extend(pcm_info());
                data.resize(size, 0);
                return Ok(S_OK);
            }
            R_JACK_INFO | R_CHMAP_INFO => return Err(S_BAD_MSG), // we said there are none
            R_PCM_SET_PARAMS..=R_PCM_STOP if word(1)? != 0 => return Err(S_BAD_MSG),
            _ => {}
        }
        use State::*;
        self.state = match (code, self.state) {
            (R_PCM_SET_PARAMS, Idle | Set | Prepared | Stopped) => {
                if req.len() < 24 || word(4)? != 0 { return Err(S_BAD_MSG); }
                let rate = match req[22] { RATE_44100 => 44100, RATE_48000 => 48000, _ => return Err(S_NOT_SUPP) };
                let sample = match req[21] { FMT_S16 => 2, FMT_S32 => 4, _ => return Err(S_NOT_SUPP) };
                let channels = u32::from(req[20]);
                if !(1..=2).contains(&channels) { return Err(S_NOT_SUPP); }
                self.give_back(back);
                self.format = Some(Format { rate, channels, sample });
                Set
            }
            (R_PCM_PREPARE, Set | Prepared | Stopped) => Prepared,
            (R_PCM_START, Prepared | Stopped) => {
                let f = self.format.ok_or(S_BAD_MSG)?;
                self.speaker.open(f);
                Running
            }
            (R_PCM_STOP, Running) => { self.speaker.stop(); Stopped }
            (R_PCM_RELEASE, Prepared | Stopped | Set) => { self.give_back(back); Set }
            (R_PCM_SET_PARAMS..=R_PCM_STOP, _) => return Err(S_BAD_MSG),
            _ => return Err(S_NOT_SUPP),
        };
        Ok(S_OK)
    }

    fn give_back(&mut self, back: &mut Vec<Chain>) {
        back.extend(self.pending.drain(..));
        self.current = None;
    }

    /// The guest sent a period.
    pub fn play(&mut self, chain: Chain) {
        self.pending.push_back(chain);
    }

    /// Give the speaker what it has room for. Returns the periods that are
    /// done, with their status written.
    pub fn pump(&mut self, mem: &impl GuestMem) -> std::io::Result<Vec<Chain>> {
        let mut done = Vec::new();
        let Some(f) = self.format.filter(|_| self.state == State::Running) else { return Ok(done) };
        while let Some(first) = self.pending.front() {
            if self.current.is_none() { self.current = Some((first.read_all(mem)?, XFER_HDR)); }
            let (data, at) = self.current.as_mut().expect("just set");
            let good = le32(data, 0) == Some(0);
            if good {
                // Half a frame at the end would shift every later one.
                let whole = XFER_HDR + (data.len() - XFER_HDR) / f.frame() * f.frame();
                while *at < whole {
                    let n = self.speaker.write(&data[*at..whole]);
                    if n == 0 { return Ok(done); }
                    *at += n;
                }
            }
            let waiting = self.speaker.waiting() as u32;
            first.write_all(mem, &status(if good { S_OK } else { S_IO_ERR }, waiting))?;
            self.current = None;
            done.extend(self.pending.pop_front());
        }
        Ok(done)
    }
}

/// `struct virtio_snd_pcm_status`.
fn status(code: u32, latency: u32) -> [u8; 8] {
    let mut s = [0u8; 8];
    s[..4].copy_from_slice(&code.to_le_bytes());
    s[4..].copy_from_slice(&latency.to_le_bytes());
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guestmem::fake::FakeMem;

    #[derive(Default)]
    struct Spy { heard: Vec<u8>, room: usize, opened: Vec<Format>, stops: u32 }

    impl Speaker for Spy {
        fn open(&mut self, f: Format) { self.opened.push(f); }
        fn write(&mut self, d: &[u8]) -> usize {
            let n = d.len().min(self.room);
            self.heard.extend(&d[..n]);
            self.room -= n;
            n
        }
        fn waiting(&mut self) -> usize { 40 }
        fn stop(&mut self) { self.stops += 1; }
    }

    fn msg(words: &[u32]) -> Vec<u8> { words.iter().flat_map(|w| w.to_le_bytes()).collect() }

    /// Stereo, 16 bits, 48 kHz.
    fn params() -> Vec<u8> {
        let mut m = msg(&[R_PCM_SET_PARAMS, 0, 64, 16, 0]);
        m.extend([2, FMT_S16, RATE_48000, 0]);
        m
    }

    /// A period of `data` for stream `stream`, its status at `at` + 0x800.
    fn period(m: &FakeMem, head: u16, at: u64, stream: u32, data: &[u8]) -> Chain {
        m.write(at, &stream.to_le_bytes()).unwrap();
        m.write(at + 4, data).unwrap();
        Chain { head, readable: vec![(at, 4), (at + 4, data.len() as u32)], writable: vec![(at + 0x800, 8)] }
    }

    fn word(m: &FakeMem, at: u64) -> u32 {
        let mut b = [0; 4];
        m.read(at, &mut b).unwrap();
        u32::from_le_bytes(b)
    }

    fn ask(s: &mut Sound<Spy>, m: &FakeMem, req: &[u8]) -> (u32, usize) {
        let (r, back) = s.control(m, req);
        (le32(&r, 0).unwrap(), back.len())
    }

    #[test]
    fn a_sound_from_start_to_end() {
        let m = FakeMem::new(16);
        let mut s = Sound::new(Spy { room: 6, ..Default::default() });
        let (info, _) = s.control(&*m, &msg(&[R_PCM_INFO, 0, 1, 32]));
        assert_eq!((info.len(), le32(&info, 0), info[4 + 25], info[4 + 26]), (36, Some(S_OK), 1, 2));
        assert_eq!(ask(&mut s, &m, &params()), (S_OK, 0));
        assert_eq!(ask(&mut s, &m, &msg(&[R_PCM_PREPARE, 0])), (S_OK, 0));
        s.play(period(&m, 1, 0x1000, 0, &[1, 2, 3, 4, 5, 6, 7, 8]));
        s.play(period(&m, 2, 0x2000, 0, &[9; 4]));
        assert!(s.pump(&*m).unwrap().is_empty() && s.speaker.heard.is_empty(), "not before it is started");
        assert_eq!(ask(&mut s, &m, &msg(&[R_PCM_START, 0])), (S_OK, 0));
        assert_eq!(s.speaker.opened, [Format { rate: 48000, channels: 2, sample: 2 }]);

        assert!(s.pump(&*m).unwrap().is_empty(), "the speaker took only a part");
        assert!(s.busy());
        s.speaker.room = 4;
        let done = s.pump(&*m).unwrap();
        assert_eq!(done.iter().map(|c| c.head).collect::<Vec<_>>(), [1]);
        assert_eq!((word(&m, 0x1800), word(&m, 0x1804)), (S_OK, 40));
        assert_eq!(s.speaker.heard, [1, 2, 3, 4, 5, 6, 7, 8, 9, 9], "no byte twice or lost");

        assert_eq!(ask(&mut s, &m, &msg(&[R_PCM_STOP, 0])), (S_OK, 0));
        s.speaker.room = 100;
        assert!(s.pump(&*m).unwrap().is_empty() && !s.busy());
        assert_eq!(ask(&mut s, &m, &msg(&[R_PCM_RELEASE, 0])), (S_OK, 1), "the rest goes back unheard");
        assert_eq!((word(&m, 0x2800), s.speaker.heard.len(), s.speaker.stops), (S_OK, 10, 1));
        assert_eq!(ask(&mut s, &m, &msg(&[R_PCM_PREPARE, 0])), (S_OK, 0), "and it can start over");
    }

    #[test]
    fn nonsense_is_refused() {
        let m = FakeMem::new(16);
        let mut s = Sound::new(Spy { room: 1000, ..Default::default() });
        let mut bad = |r: &[u8]| assert!(ask(&mut s, &m, r).0 > S_OK, "{r:?}");
        bad(&[]);
        bad(&[1, 2]);
        bad(&msg(&[0xdead]));
        bad(&msg(&[R_PCM_INFO, 0, 1, u32::MAX]));
        bad(&msg(&[R_PCM_INFO, 1, 1, 32]));
        bad(&msg(&[R_PCM_START, 0])); // nothing was set up
        bad(&params()[..20]);
        for (at, v) in [(20, 0), (20, 3), (21, 0), (22, 13), (4, 1)] {
            let mut p = params();
            p[at] = v;
            bad(&p);
        }
        ask(&mut s, &m, &params());
        ask(&mut s, &m, &msg(&[R_PCM_PREPARE, 0]));
        ask(&mut s, &m, &msg(&[R_PCM_START, 0]));
        assert!(ask(&mut s, &m, &params()).0 > S_OK, "not while it plays");
        s.play(period(&m, 1, 0x1000, 7, &[1; 8])); // another stream
        s.play(Chain { head: 2, ..Default::default() }); // empty
        s.play(period(&m, 3, 0x2000, 0, &[2; 7])); // and three quarters
        assert_eq!(s.pump(&*m).unwrap().len(), 3);
        assert_eq!((word(&m, 0x1800), s.speaker.heard.len()), (S_IO_ERR, 4));
        s.play(period(&m, 4, 0x3000, 0, &[3; 8]));
        s.reset();
        assert!(!s.busy() && s.pump(&*m).unwrap().is_empty());
    }
}
