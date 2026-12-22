//! Access to a guest's memory, as a trait so the virtqueue and device code
//! can be tested against ordinary memory.
//!
//! Nothing here caches a mapping. A guest page can be ballooned out and come
//! back at the same address backed by different memory, and a kept mapping
//! would silently read the old one. Callers hold a [`Region`] only while the
//! guest has promised the memory stays put: a live ring, an attached
//! resource, or one request being answered.

use std::io;

pub const PAGE: u64 = 4096;

/// A mapped, contiguous view of guest memory. Unmapped on drop.
///
/// The guest can change these bytes at any moment, so nothing read from here
/// may be checked and then read again: copy it out first.
pub struct Region {
    ptr: *mut u8,
    len: usize,
    _keep: Box<dyn std::any::Any>,
}

// SAFETY: a plain shared mapping with no thread affinity; every access goes
// through a raw pointer.
unsafe impl Send for Region {}

impl Region {
    /// # Safety
    /// `ptr..ptr+len` must stay mapped read-write for as long as `keep` lives.
    pub unsafe fn new(ptr: *mut u8, len: usize, keep: Box<dyn std::any::Any>) -> Self {
        Region { ptr, len, _keep: keep }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Pixels, for copying to the panel. Tearing while the guest draws is
    /// harmless there; do not parse anything through this.
    pub fn pixels(&self) -> &[u8] {
        // SAFETY: mapped for the lifetime of self, by `new`'s contract.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }

    fn check(&self, off: usize, n: usize) {
        assert!(off.checked_add(n).is_some_and(|e| e <= self.len), "guest region access out of bounds");
    }

    pub fn read(&self, off: usize, buf: &mut [u8]) {
        self.check(off, buf.len());
        // SAFETY: bounds checked; buf is ours, so the ranges cannot overlap.
        unsafe { std::ptr::copy_nonoverlapping(self.ptr.add(off), buf.as_mut_ptr(), buf.len()) }
    }

    pub fn write(&self, off: usize, data: &[u8]) {
        self.check(off, data.len());
        // SAFETY: as `read`.
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), self.ptr.add(off), data.len()) }
    }

    /// `off` must be 2-aligned in the mapping (the ring layout guarantees it).
    pub fn load_u16(&self, off: usize) -> u16 {
        self.check(off, 2);
        // SAFETY: bounds checked; alignment asserted by the queue's setup.
        unsafe { (*(self.ptr.add(off) as *const std::sync::atomic::AtomicU16)).load(std::sync::atomic::Ordering::Acquire) }
    }

    pub fn store_u16(&self, off: usize, v: u16) {
        self.check(off, 2);
        // SAFETY: as `load_u16`.
        unsafe { (*(self.ptr.add(off) as *const std::sync::atomic::AtomicU16)).store(v, std::sync::atomic::Ordering::Release) }
    }
}

pub trait GuestMem {
    /// Map whole guest frames, contiguous in the order given.
    fn map_frames(&self, gfns: &[u64]) -> io::Result<Region>;

    /// Map `len` bytes at guest-physical `gpa`; returns the region and the
    /// offset of `gpa` in it.
    fn map(&self, gpa: u64, len: usize) -> io::Result<(Region, usize)> {
        let bad = || io::Error::new(io::ErrorKind::InvalidInput, "bad guest address range");
        if len == 0 {
            return Err(bad());
        }
        let last = gpa.checked_add(len as u64 - 1).ok_or_else(bad)?;
        let gfns: Vec<u64> = (gpa / PAGE..=last / PAGE).collect();
        Ok((self.map_frames(&gfns)?, (gpa % PAGE) as usize))
    }

    fn read(&self, gpa: u64, buf: &mut [u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let (r, off) = self.map(gpa, buf.len())?;
        r.read(off, buf);
        Ok(())
    }

    fn write(&self, gpa: u64, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let (r, off) = self.map(gpa, data.len())?;
        r.write(off, data);
        Ok(())
    }
}

/// Guest memory backed by our own, for tests.
#[cfg(test)]
pub mod fake {
    use super::*;
    use std::rc::Rc;

    pub struct FakeMem {
        base: *mut u8,
        pages: u64,
    }

    impl FakeMem {
        /// `pages` guest frames starting at frame 0. Leaked on purpose: tests only.
        pub fn new(pages: u64) -> Rc<Self> {
            // SAFETY: an anonymous mapping, checked below.
            let base = unsafe {
                libc::mmap(std::ptr::null_mut(), (pages * PAGE) as usize, libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED | libc::MAP_ANONYMOUS, -1, 0)
            };
            assert_ne!(base, libc::MAP_FAILED);
            Rc::new(FakeMem { base: base as *mut u8, pages })
        }
    }

    impl GuestMem for FakeMem {
        fn map_frames(&self, gfns: &[u64]) -> io::Result<Region> {
            let contiguous = gfns.windows(2).all(|w| w[1] == w[0] + 1);
            if gfns.iter().any(|g| *g >= self.pages) || !contiguous {
                return Err(io::Error::from(io::ErrorKind::NotFound));
            }
            // SAFETY: inside the leaked mapping.
            Ok(unsafe { Region::new(self.base.add((gfns[0] * PAGE) as usize), gfns.len() * PAGE as usize, Box::new(())) })
        }
    }
}
