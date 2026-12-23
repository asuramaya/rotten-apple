//! virtio-snd (VIRTIO 1.2 section 5.14), one stereo output and one input: the
//! messages and the order of things. The sound itself is [`Audio`]'s job.
//!
//! The guest hands over its sound one period at a time and counts a period
//! as played when we give it back. We give it back once the speaker has
//! taken it, and say how much is still on its way. To record, it hands over
//! empty periods, and gets them back full.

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
/// After them.
const STATUS_LEN: u64 = 8;
/// Bytes to record at once. Linux asks for far less.
const MAX_PERIOD: u64 = 1 << 20;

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

/// The two streams, by their numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way { Play = 0, Record = 1 }

/// Where sound goes and comes from. None of this may fail: a guest whose
/// sound card stands still hangs its programs, so a speaker that is gone
/// swallows sound, and a microphone gives silence, at the usual pace.
pub trait Audio {
    /// Sound begins, in this format. Only from here to [`Audio::stop`] may a
    /// microphone listen.
    fn open(&mut self, way: Way, f: Format);
    /// Take whole frames from the front of `data`, as many as fit now.
    /// Returns the bytes taken.
    fn write(&mut self, data: &[u8]) -> usize;
    /// Bytes taken and not yet heard.
    fn waiting(&mut self) -> usize;
    /// Put what was recorded at the front of `data`, in whole frames.
    /// Returns the bytes given.
    fn read(&mut self, data: &mut [u8]) -> usize;
    /// No more for now. What was taken to play should still be heard.
    fn stop(&mut self, way: Way);
    /// About once a second.
    fn tick(&mut self) {}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State { Idle, Set, Prepared, Running, Stopped }

struct Stream {
    way: Way,
    state: State,
    format: Option<Format>,
    /// Periods to play or fill, in order, and how far into the first one we
    /// are. Their sound stays in the guest until its turn, which bounds what
    /// a guest can make us hold.
    pending: VecDeque<Chain>,
    current: Option<(Vec<u8>, usize)>,
}

pub struct Sound<A> {
    pub audio: A,
    streams: [Stream; 2],
}

/// A period that goes back to the guest: its head, and the bytes written.
pub type Done = (u16, u32);

/// `struct virtio_snd_config`: no jacks, two streams, no channel maps.
pub fn config() -> [u8; 16] {
    let mut c = [0u8; 16];
    c[4] = 2;
    c
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn pcm_info(way: Way) -> [u8; PCM_INFO_LEN] {
    let mut i = [0u8; PCM_INFO_LEN];
    i[8..16].copy_from_slice(&(1u64 << FMT_S16 | 1 << FMT_S32).to_le_bytes());
    i[16..24].copy_from_slice(&(1u64 << RATE_44100 | 1 << RATE_48000).to_le_bytes());
    i[24] = way as u8; // as the specification numbers them, too
    i[25] = 1;
    i[26] = 2;
    i
}

impl Stream {
    fn new(way: Way) -> Self {
        Stream { way, state: State::Idle, format: None, pending: VecDeque::new(), current: None }
    }

    fn give_back(&mut self, mem: &impl GuestMem) -> Vec<Done> {
        self.current = None;
        // Its memory may be nonsense. That is the guest's own loss.
        self.pending.drain(..).map(|c| (c.head, finish(mem, &c, S_OK, 0).unwrap_or(0))).collect()
    }

    /// The first period, if the speaker took all of it: the bytes used.
    fn play(&mut self, mem: &impl GuestMem, f: Format, audio: &mut impl Audio) -> std::io::Result<Option<u32>> {
        let Some(first) = self.pending.front() else { return Ok(None) };
        if self.current.is_none() { self.current = Some((first.read_all(mem)?, XFER_HDR)); }
        let (data, at) = self.current.as_mut().expect("just set");
        if le32(data, 0) != Some(Way::Play as u32) { return finish(mem, first, S_IO_ERR, 0).map(Some); }
        // Half a frame at the end would shift every later one.
        let whole = XFER_HDR + (data.len() - XFER_HDR) / f.frame() * f.frame();
        while *at < whole {
            let n = audio.write(&data[*at..whole]);
            if n == 0 { return Ok(None); }
            *at += n;
        }
        finish(mem, first, S_OK, audio.waiting() as u32).map(Some)
    }

    fn record(&mut self, mem: &impl GuestMem, f: Format, audio: &mut impl Audio) -> std::io::Result<Option<u32>> {
        let Some(first) = self.pending.front() else { return Ok(None) };
        if self.current.is_none() {
            let len = first.room().saturating_sub(STATUS_LEN);
            if len > MAX_PERIOD || first.read_all(mem)? != (Way::Record as u32).to_le_bytes() {
                return finish(mem, first, S_IO_ERR, 0).map(Some);
            }
            self.current = Some((vec![0; len as usize], 0));
        }
        let (data, at) = self.current.as_mut().expect("just set");
        let whole = data.len() / f.frame() * f.frame();
        while *at < whole {
            let n = audio.read(&mut data[*at..whole]);
            if n == 0 { return Ok(None); }
            *at += n;
        }
        first.write_all(mem, data)?;
        finish(mem, first, S_OK, 0).map(Some)
    }
}

impl<A: Audio> Sound<A> {
    pub fn new(audio: A) -> Self {
        Sound { audio, streams: [Stream::new(Way::Play), Stream::new(Way::Record)] }
    }

    /// The driver reset the device. Its buffers must not be touched again.
    pub fn reset(&mut self) {
        for s in &mut self.streams {
            if s.state == State::Running { self.audio.stop(s.way); }
            *s = Stream::new(s.way);
        }
    }

    /// Is a period waiting for the speaker or the microphone?
    pub fn busy(&self) -> bool {
        self.streams.iter().any(|s| s.state == State::Running && !s.pending.is_empty())
    }

    /// Answer one control request. The periods returned with it go back to
    /// the guest first: the driver waits for them, and then for the answer.
    pub fn control(&mut self, mem: &impl GuestMem, req: &[u8]) -> (Vec<u8>, Option<(Way, Vec<Done>)>) {
        let mut data = Vec::new();
        let mut back = None;
        let code = self.command(mem, req, &mut data, &mut back).unwrap_or_else(|e| e);
        let mut out = code.to_le_bytes().to_vec();
        out.extend(data);
        (out, back)
    }

    fn command(
        &mut self, mem: &impl GuestMem, req: &[u8], data: &mut Vec<u8>, back: &mut Option<(Way, Vec<Done>)>,
    ) -> Result<u32, u32> {
        let word = |i: usize| le32(req, 4 * i).ok_or(S_BAD_MSG);
        let code = word(0)?;
        match code {
            R_PCM_INFO => {
                let (start, count, size) = (word(1)? as usize, word(2)? as usize, word(3)? as usize);
                if !(PCM_INFO_LEN..=4096).contains(&size) || count == 0 { return Err(S_BAD_MSG); }
                let asked = start.checked_add(count).and_then(|end| self.streams.get(start..end)).ok_or(S_BAD_MSG)?;
                for s in asked {
                    data.extend(pcm_info(s.way));
                    data.resize(data.len() + size - PCM_INFO_LEN, 0);
                }
                return Ok(S_OK);
            }
            R_PCM_SET_PARAMS..=R_PCM_STOP => {}
            R_JACK_INFO | R_CHMAP_INFO => return Err(S_BAD_MSG), // we said there are none
            _ => return Err(S_NOT_SUPP),
        }
        let s = self.streams.get_mut(word(1)? as usize).ok_or(S_BAD_MSG)?;
        use State::*;
        s.state = match (code, s.state) {
            (R_PCM_SET_PARAMS, Idle | Set | Prepared | Stopped) => {
                if req.len() < 24 || word(4)? != 0 { return Err(S_BAD_MSG); }
                let rate = match req[22] { RATE_44100 => 44100, RATE_48000 => 48000, _ => return Err(S_NOT_SUPP) };
                let sample = match req[21] { FMT_S16 => 2, FMT_S32 => 4, _ => return Err(S_NOT_SUPP) };
                let channels = u32::from(req[20]);
                if !(1..=2).contains(&channels) { return Err(S_NOT_SUPP); }
                *back = Some((s.way, s.give_back(mem)));
                s.format = Some(Format { rate, channels, sample });
                Set
            }
            (R_PCM_PREPARE, Set | Prepared | Stopped) => Prepared,
            (R_PCM_START, Prepared | Stopped) => {
                self.audio.open(s.way, s.format.ok_or(S_BAD_MSG)?);
                Running
            }
            (R_PCM_STOP, Running) => { self.audio.stop(s.way); Stopped }
            (R_PCM_RELEASE, Prepared | Stopped | Set) => { *back = Some((s.way, s.give_back(mem))); Set }
            _ => return Err(S_BAD_MSG),
        };
        Ok(S_OK)
    }

    /// The guest sent a period to play or to fill.
    pub fn period(&mut self, way: Way, chain: Chain) {
        self.streams[way as usize].pending.push_back(chain);
    }

    /// Move what sound can move now. Returns the periods that are done, with
    /// their status written.
    pub fn pump(&mut self, way: Way, mem: &impl GuestMem) -> std::io::Result<Vec<Done>> {
        let mut done = Vec::new();
        let s = &mut self.streams[way as usize];
        let Some(f) = s.format.filter(|_| s.state == State::Running) else { return Ok(done) };
        while let Some(len) = match way {
            Way::Play => s.play(mem, f, &mut self.audio)?,
            Way::Record => s.record(mem, f, &mut self.audio)?,
        } {
            s.current = None;
            done.extend(s.pending.pop_front().map(|c| (c.head, len)));
        }
        Ok(done)
    }
}

/// End a period: its status comes last, after the sound if it has room for
/// any. Returns the bytes used.
fn finish(mem: &impl GuestMem, c: &Chain, code: u32, latency: u32) -> std::io::Result<u32> {
    let before = c.room().saturating_sub(STATUS_LEN);
    let n = c.write_from(mem, before, &status(code, latency))?;
    Ok(before as u32 + n)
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
    struct Spy { heard: Vec<u8>, room: usize, said: Vec<u8>, opened: Vec<(Way, Format)>, stops: Vec<Way> }

    impl Audio for Spy {
        fn open(&mut self, w: Way, f: Format) { self.opened.push((w, f)); }
        fn write(&mut self, d: &[u8]) -> usize {
            let n = d.len().min(self.room);
            self.heard.extend(&d[..n]);
            self.room -= n;
            n
        }
        fn waiting(&mut self) -> usize { 40 }
        fn read(&mut self, d: &mut [u8]) -> usize {
            let n = d.len().min(self.said.len());
            d[..n].copy_from_slice(&self.said[..n]);
            self.said.drain(..n);
            n
        }
        fn stop(&mut self, w: Way) { self.stops.push(w); }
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
        (le32(&r, 0).unwrap(), back.map_or(0, |(_, b)| b.len()))
    }

    #[test]
    fn a_sound_from_start_to_end() {
        let m = FakeMem::new(16);
        let mut s = Sound::new(Spy { room: 6, ..Default::default() });
        let (info, _) = s.control(&*m, &msg(&[R_PCM_INFO, 0, 1, 32]));
        assert_eq!((info.len(), le32(&info, 0), info[4 + 25], info[4 + 26]), (36, Some(S_OK), 1, 2));
        assert_eq!(ask(&mut s, &m, &params()), (S_OK, 0));
        assert_eq!(ask(&mut s, &m, &msg(&[R_PCM_PREPARE, 0])), (S_OK, 0));
        s.period(Way::Play, period(&m, 1, 0x1000, 0, &[1, 2, 3, 4, 5, 6, 7, 8]));
        s.period(Way::Play, period(&m, 2, 0x2000, 0, &[9; 4]));
        assert!(s.pump(Way::Play, &*m).unwrap().is_empty() && s.audio.heard.is_empty(), "not before it is started");
        assert_eq!(ask(&mut s, &m, &msg(&[R_PCM_START, 0])), (S_OK, 0));
        assert_eq!(s.audio.opened, [(Way::Play, Format { rate: 48000, channels: 2, sample: 2 })]);

        assert!(s.pump(Way::Play, &*m).unwrap().is_empty(), "the speaker took only a part");
        assert!(s.busy());
        s.audio.room = 4;
        let done = s.pump(Way::Play, &*m).unwrap();
        assert_eq!(done, [(1, 8)]);
        assert_eq!((word(&m, 0x1800), word(&m, 0x1804)), (S_OK, 40));
        assert_eq!(s.audio.heard, [1, 2, 3, 4, 5, 6, 7, 8, 9, 9], "no byte twice or lost");

        assert_eq!(ask(&mut s, &m, &msg(&[R_PCM_STOP, 0])), (S_OK, 0));
        s.audio.room = 100;
        assert!(s.pump(Way::Play, &*m).unwrap().is_empty() && !s.busy());
        assert_eq!(ask(&mut s, &m, &msg(&[R_PCM_RELEASE, 0])), (S_OK, 1), "the rest goes back unheard");
        assert_eq!((word(&m, 0x2800), s.audio.heard.len(), &s.audio.stops[..]), (S_OK, 10, &[Way::Play][..]));
        assert_eq!(ask(&mut s, &m, &msg(&[R_PCM_PREPARE, 0])), (S_OK, 0), "and it can start over");
    }

    #[test]
    fn recording_fills_whole_periods_and_only_while_it_runs() {
        let m = FakeMem::new(16);
        let mut s = Sound::new(Spy { said: (1..=20).collect(), ..Default::default() });
        let (info, _) = s.control(&*m, &msg(&[R_PCM_INFO, 0, 2, 32]));
        assert_eq!((info.len(), info[4 + 24], info[4 + 32 + 24]), (68, 0, 1));
        let mut p = params();
        p[4] = 1;
        assert_eq!(ask(&mut s, &m, &p), (S_OK, 0));
        assert_eq!(ask(&mut s, &m, &msg(&[R_PCM_PREPARE, 1])), (S_OK, 0));
        let empty = |head, at: u64, stream: u32| {
            m.write(at, &stream.to_le_bytes()).unwrap();
            // The sound in two pieces, then the status.
            Chain { head, readable: vec![(at, 4)], writable: vec![(at + 0x100, 8), (at + 0x200, 4), (at + 0x800, 8)] }
        };
        s.period(Way::Record, empty(1, 0x1000, 1));
        s.period(Way::Record, empty(2, 0x2000, 1));
        assert!(s.pump(Way::Record, &*m).unwrap().is_empty() && s.audio.said.len() == 20, "not before it is started");
        assert_eq!(ask(&mut s, &m, &msg(&[R_PCM_START, 1])), (S_OK, 0));
        assert_eq!(s.pump(Way::Record, &*m).unwrap(), [(1, 20)], "the second is not full yet");
        assert_eq!((word(&m, 0x1100), word(&m, 0x1200), word(&m, 0x1800)), (0x04030201, 0x0c0b0a09, S_OK));
        assert!(s.busy());
        assert_eq!(ask(&mut s, &m, &msg(&[R_PCM_STOP, 1])), (S_OK, 0));
        assert_eq!(ask(&mut s, &m, &msg(&[R_PCM_RELEASE, 1])), (S_OK, 1));
        assert_eq!((word(&m, 0x2800), &s.audio.stops[..]), (S_OK, &[Way::Record][..]));

        ask(&mut s, &m, &msg(&[R_PCM_PREPARE, 1]));
        ask(&mut s, &m, &msg(&[R_PCM_START, 1]));
        s.period(Way::Record, empty(3, 0x3000, 0)); // another stream
        s.period(Way::Record, Chain { head: 4, readable: vec![(0x1000, 4)], writable: vec![(0x4000, u32::MAX); 3] });
        s.period(Way::Record, Chain { head: 5, ..Default::default() });
        // The huge one ends outside the guest's memory, which breaks the queue.
        assert!(s.pump(Way::Record, &*m).is_err());
        assert_eq!(word(&m, 0x3800), S_IO_ERR);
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
        bad(&msg(&[R_PCM_INFO, 1, 2, 32]));
        bad(&msg(&[R_PCM_INFO, u32::MAX, 2, 32]));
        bad(&msg(&[R_PCM_START, 0])); // nothing was set up
        bad(&params()[..20]);
        for (at, v) in [(20, 0), (20, 3), (21, 0), (22, 13), (4, 2)] {
            let mut p = params();
            p[at] = v;
            bad(&p);
        }
        ask(&mut s, &m, &params());
        ask(&mut s, &m, &msg(&[R_PCM_PREPARE, 0]));
        ask(&mut s, &m, &msg(&[R_PCM_START, 0]));
        assert!(ask(&mut s, &m, &params()).0 > S_OK, "not while it plays");
        s.period(Way::Play, period(&m, 1, 0x1000, 7, &[1; 8])); // another stream
        s.period(Way::Play, Chain { head: 2, ..Default::default() }); // empty
        s.period(Way::Play, period(&m, 3, 0x2000, 0, &[2; 7])); // and three quarters
        assert_eq!(s.pump(Way::Play, &*m).unwrap().len(), 3);
        assert_eq!((word(&m, 0x1800), s.audio.heard.len()), (S_IO_ERR, 4));
        s.period(Way::Play, period(&m, 4, 0x3000, 0, &[3; 8]));
        s.reset();
        assert!(!s.busy() && s.pump(Way::Play, &*m).unwrap().is_empty());
    }
}
