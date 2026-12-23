//! A split virtqueue, device side. Only what we offer: no indirect
//! descriptors, no event index.
//!
//! Everything in the rings is guest-controlled. A malformed ring is an error
//! that stops the queue, never a panic and never an unbounded loop.

use crate::guestmem::{GuestMem, Region};
use std::io;
use std::sync::atomic::{fence, Ordering};

const DESC_NEXT: u16 = 1;
const DESC_WRITE: u16 = 2;
const DESC_INDIRECT: u16 = 4;
const AVAIL_NO_INTERRUPT: u16 = 1;

/// The most bytes one request may carry. A 4K-screen resource needs about
/// 150 KB of page list; this leaves room and still bounds what a guest can
/// make dom0 allocate.
pub const MAX_CHAIN_BYTES: u64 = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueLayout {
    pub size: u16,
    pub desc: u64,
    pub avail: u64,
    pub used: u64,
}

#[derive(Debug, Default)]
pub struct Chain {
    pub head: u16,
    pub readable: Vec<(u64, u32)>,
    pub writable: Vec<(u64, u32)>,
}

impl Chain {
    /// Copy the whole request out of guest memory.
    pub fn read_all(&self, mem: &impl GuestMem) -> io::Result<Vec<u8>> {
        let total: usize = self.readable.iter().map(|r| r.1 as usize).sum();
        let mut out = vec![0u8; total];
        let mut at = 0;
        for &(gpa, len) in &self.readable {
            mem.read(gpa, &mut out[at..at + len as usize])?;
            at += len as usize;
        }
        Ok(out)
    }

    /// Room for an answer, in bytes.
    pub fn room(&self) -> u64 {
        self.writable.iter().map(|w| u64::from(w.1)).sum()
    }

    /// Write as much of `data` as the guest gave room for; returns the count.
    pub fn write_all(&self, mem: &impl GuestMem, data: &[u8]) -> io::Result<u32> {
        self.write_from(mem, 0, data)
    }

    /// The same, `skip` bytes further on.
    pub fn write_from(&self, mem: &impl GuestMem, mut skip: u64, mut data: &[u8]) -> io::Result<u32> {
        let mut done = 0;
        for &(gpa, len) in &self.writable {
            let over = skip.min(u64::from(len));
            skip -= over;
            let (gpa, len) = (gpa + over, u64::from(len) - over);
            let n = data.len().min(len as usize);
            if n == 0 { continue; }
            mem.write(gpa, &data[..n])?;
            data = &data[n..];
            done += n as u32;
        }
        Ok(done)
    }
}

pub struct Queue {
    size: u16,
    desc: (Region, usize),
    avail: (Region, usize),
    used: (Region, usize),
    next_avail: u16,
    next_used: u16,
}

fn bad(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("virtqueue: {why}"))
}

impl Queue {
    pub fn new(mem: &impl GuestMem, l: QueueLayout) -> io::Result<Self> {
        if !l.size.is_power_of_two() || l.size > 256 {
            return Err(bad(&format!("size {}", l.size)));
        }
        if l.desc % 16 != 0 || l.avail % 2 != 0 || l.used % 4 != 0 {
            return Err(bad("misaligned ring"));
        }
        let n = l.size as usize;
        Ok(Queue {
            size: l.size,
            desc: mem.map(l.desc, 16 * n)?,
            avail: mem.map(l.avail, 6 + 2 * n)?,
            used: mem.map(l.used, 6 + 8 * n)?,
            next_avail: 0,
            next_used: 0,
        })
    }

    pub fn pop(&mut self) -> io::Result<Option<Chain>> {
        let (avail, a) = (&self.avail.0, self.avail.1);
        // The acquire load orders the ring reads after the index.
        let waiting = avail.load_u16(a + 2).wrapping_sub(self.next_avail);
        if waiting == 0 {
            return Ok(None);
        }
        if waiting > self.size {
            return Err(bad(&format!("{waiting} requests in a ring of {}", self.size)));
        }
        let slot = (self.next_avail % self.size) as usize;
        let head = avail.load_u16(a + 4 + 2 * slot);
        self.next_avail = self.next_avail.wrapping_add(1);

        let mut c = Chain { head, ..Default::default() };
        let (mut i, mut total) = (head, 0u64);
        for _ in 0..self.size {
            if i >= self.size {
                return Err(bad(&format!("descriptor {i} out of range")));
            }
            let mut d = [0u8; 16];
            self.desc.0.read(self.desc.1 + 16 * i as usize, &mut d);
            let addr = u64::from_le_bytes(d[0..8].try_into().unwrap());
            let len = u32::from_le_bytes(d[8..12].try_into().unwrap());
            let flags = u16::from_le_bytes([d[12], d[13]]);
            if flags & DESC_INDIRECT != 0 {
                return Err(bad("indirect descriptor, which we did not offer"));
            }
            total += u64::from(len);
            if total > MAX_CHAIN_BYTES {
                return Err(bad("request too large"));
            }
            if flags & DESC_WRITE != 0 {
                c.writable.push((addr, len));
            } else if c.writable.is_empty() {
                c.readable.push((addr, len));
            } else {
                return Err(bad("readable buffer after a writable one"));
            }
            if flags & DESC_NEXT == 0 {
                return Ok(Some(c));
            }
            i = u16::from_le_bytes([d[14], d[15]]);
        }
        Err(bad("descriptor loop"))
    }

    pub fn push(&mut self, head: u16, len: u32) {
        let (used, u) = (&self.used.0, self.used.1);
        let at = u + 4 + 8 * (self.next_used % self.size) as usize;
        let mut e = [0u8; 8];
        e[..4].copy_from_slice(&u32::from(head).to_le_bytes());
        e[4..].copy_from_slice(&len.to_le_bytes());
        used.write(at, &e);
        self.next_used = self.next_used.wrapping_add(1);
        used.store_u16(u + 2, self.next_used);
    }

    /// Does the guest want an interrupt for what was pushed?
    pub fn wants_interrupt(&self) -> bool {
        // The index store must be visible before the flag is read, or both
        // sides can decide the other one will act.
        fence(Ordering::SeqCst);
        self.avail.0.load_u16(self.avail.1) & AVAIL_NO_INTERRUPT == 0
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::guestmem::fake::FakeMem;

    pub const LAYOUT: QueueLayout = QueueLayout { size: 8, desc: 0x1000, avail: 0x2000, used: 0x3000 };

    /// The driver's side: describe `bufs` as (addr, len, device-writable).
    pub fn submit(mem: &impl GuestMem, first: u16, bufs: &[(u64, u32, bool)]) {
        for (k, (addr, len, w)) in bufs.iter().enumerate() {
            let i = first + k as u16;
            let more = k + 1 < bufs.len();
            desc(mem, i, *addr, *len, if *w { DESC_WRITE } else { 0 } | if more { DESC_NEXT } else { 0 }, i + 1);
        }
        offer(mem, first);
    }

    fn desc(mem: &impl GuestMem, i: u16, addr: u64, len: u32, flags: u16, next: u16) {
        let mut d = Vec::new();
        d.extend(addr.to_le_bytes());
        d.extend(len.to_le_bytes());
        d.extend(flags.to_le_bytes());
        d.extend(next.to_le_bytes());
        mem.write(LAYOUT.desc + 16 * u64::from(i), &d).unwrap();
    }

    fn offer(mem: &impl GuestMem, head: u16) {
        let mut b = [0u8; 2];
        mem.read(LAYOUT.avail + 2, &mut b).unwrap();
        let idx = u16::from_le_bytes(b);
        mem.write(LAYOUT.avail + 4 + 2 * u64::from(idx % LAYOUT.size), &head.to_le_bytes()).unwrap();
        mem.write(LAYOUT.avail + 2, &idx.wrapping_add(1).to_le_bytes()).unwrap();
    }

    #[test]
    fn a_request_round_trips() {
        let mem = FakeMem::new(16);
        let mut q = Queue::new(&*mem, LAYOUT).unwrap();
        assert!(q.pop().unwrap().is_none());
        // Split across two readable buffers, the second crossing a page.
        mem.write(0x5000, b"hel").unwrap();
        mem.write(0x5fff, b"lo").unwrap();
        submit(&*mem, 2, &[(0x5000, 3, false), (0x5fff, 2, false), (0x7000, 4, true)]);
        let c = q.pop().unwrap().unwrap();
        assert_eq!(c.read_all(&*mem).unwrap(), b"hello");
        assert_eq!(c.write_all(&*mem, b"answer").unwrap(), 4, "never past the guest's buffer");
        q.push(c.head, 4);
        let mut u = [0u8; 12];
        mem.read(LAYOUT.used, &mut u).unwrap();
        assert_eq!(u, [0, 0, 1, 0, 2, 0, 0, 0, 4, 0, 0, 0]);
        assert!(q.wants_interrupt());
        mem.write(LAYOUT.avail, &1u16.to_le_bytes()).unwrap();
        assert!(!q.wants_interrupt());
        assert!(q.pop().unwrap().is_none());
    }

    #[test]
    fn the_ring_index_wraps() {
        let mem = FakeMem::new(16);
        let mut q = Queue::new(&*mem, LAYOUT).unwrap();
        q.next_avail = u16::MAX;
        q.next_used = u16::MAX;
        mem.write(LAYOUT.avail + 2, &u16::MAX.to_le_bytes()).unwrap();
        submit(&*mem, 0, &[(0x5000, 1, false)]);
        let c = q.pop().unwrap().unwrap();
        q.push(c.head, 0);
        let mut u = [0u8; 2];
        mem.read(LAYOUT.used + 2, &mut u).unwrap();
        assert_eq!(u, [0, 0]);
        assert!(q.pop().unwrap().is_none());
    }

    #[test]
    fn hostile_rings_are_errors_not_hangs() {
        let fresh = || { let m = FakeMem::new(16); let q = Queue::new(&*m, LAYOUT).unwrap(); (m, q) };
        // A descriptor that points at itself.
        let (m, mut q) = fresh();
        desc(&*m, 0, 0x5000, 1, DESC_NEXT, 0);
        offer(&*m, 0);
        assert!(q.pop().unwrap_err().to_string().contains("loop"));
        // A head, and a next, outside the table.
        let (m, mut q) = fresh();
        offer(&*m, 8);
        assert!(q.pop().is_err());
        let (m, mut q) = fresh();
        desc(&*m, 0, 0x5000, 1, DESC_NEXT, 900);
        offer(&*m, 0);
        assert!(q.pop().is_err());
        // An index further ahead than the ring is long.
        let (m, mut q) = fresh();
        m.write(LAYOUT.avail + 2, &9u16.to_le_bytes()).unwrap();
        assert!(q.pop().is_err());
        // Gigabytes in one request.
        let (m, mut q) = fresh();
        desc(&*m, 0, 0x5000, u32::MAX, 0, 0);
        offer(&*m, 0);
        assert!(q.pop().is_err());
        // Indirect, and readable after writable.
        let (m, mut q) = fresh();
        desc(&*m, 0, 0x5000, 16, DESC_INDIRECT, 0);
        offer(&*m, 0);
        assert!(q.pop().is_err());
        let (m, mut q) = fresh();
        submit(&*m, 0, &[(0x5000, 1, true), (0x5000, 1, false)]);
        assert!(q.pop().is_err());
        // Geometry the driver has no business asking for.
        let m = FakeMem::new(16);
        for l in [
            QueueLayout { size: 0, ..LAYOUT }, QueueLayout { size: 7, ..LAYOUT }, QueueLayout { size: 512, ..LAYOUT },
            QueueLayout { desc: 0x1001, ..LAYOUT }, QueueLayout { avail: u64::MAX - 1, ..LAYOUT },
        ] {
            assert!(Queue::new(&*m, l).is_err(), "{l:?}");
        }
        // Data outside guest memory.
        let (m, mut q) = fresh();
        submit(&*m, 0, &[(0xffff_0000, 4, false)]);
        assert!(q.pop().unwrap().unwrap().read_all(&*m).is_err());
    }
}
