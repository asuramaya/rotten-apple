//! The page through which a guest sees the laptop's batteries and charger.
//! The guest's side is an ACPI table, crates/bootstrapper/src/guest_power.asl,
//! which must agree with this file. The guest only ever reads it, when its
//! battery driver wants to know, so nothing has to be trapped or answered.

use crate::guestmem::{GuestMem, Region, PAGE};
use crate::{probe, sys};
use crate::virtiopci::ForeignMem;

/// 2 MiB into device memory: after our screen and sound card, and still
/// where no real PCI function goes.
const ADDRESS: u64 = sys::HVM_BELOW_4G_MMIO_START as u64 + (2 << 20);
const MAGIC: u32 = 0x5750_5241; // "ARPW"
pub const MAX_BATTERIES: usize = 2;

/// In mAh and mA, or mWh and mW: a battery reports one or the other.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Battery {
    pub in_ma: bool,
    pub design: u32,
    pub full: u32,
    pub now: u32,
    pub rate: u32,
    pub design_mv: u32,
    pub mv: u32,
    pub cycles: u32,
    pub charging: bool,
    pub discharging: bool,
    pub model: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Power { pub ac: bool, pub batteries: Vec<Battery> }

impl Power {
    fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut put = |words: &[u32]| {
            let at = out.len();
            out.extend(words.iter().flat_map(|w| w.to_le_bytes()));
            out.resize(at + 0x40, 0);
            at
        };
        put(&[MAGIC, u32::from(self.ac)]);
        let mut names = Vec::new();
        for i in 0..MAX_BATTERIES {
            let Some(b) = self.batteries.get(i) else { put(&[0]); continue };
            let state = u32::from(b.discharging) | u32::from(b.charging) << 1;
            let at = put(&[1, u32::from(b.in_ma), b.design, b.full, b.design_mv, state, b.rate, b.now, b.mv, b.cycles]);
            names.push((at + 40, b.model.bytes().filter(|c| (0x20..0x7f).contains(c)).take(15).collect::<Vec<u8>>()));
        }
        for (at, name) in names { out[at..at + name.len()].copy_from_slice(&name); }
        out
    }
}

pub struct Page {
    // Before the handle it came from.
    page: Region,
    _mem: ForeignMem,
    handles: probe::Handles,
    domid: u32,
}

impl Page {
    /// Give the guest the page. Call this before it runs: it looks for
    /// batteries once.
    pub fn attach(domid: u32) -> Result<Self, String> {
        let handles = probe::Handles::open()?;
        let mut frame: sys::xen_pfn_t = ADDRESS / PAGE;
        // SAFETY: a live handle and an array of the one entry we say.
        let rc = unsafe { sys::xc_domain_populate_physmap_exact(handles.xch, domid, 1, 0, 0, &mut frame) };
        if rc != 0 { return Err(format!("no memory for the page: {}", std::io::Error::last_os_error())); }
        let mem = ForeignMem::open(domid)?;
        let page = mem.map_frames(&[ADDRESS / PAGE]).map_err(|e| format!("mapping the page: {e}"))?;
        Ok(Page { page, _mem: mem, handles, domid })
    }

    pub fn show(&self, p: &Power) { self.page.write(0, &p.bytes()); }

    /// Keeping the page of a guest that is gone would keep its remains.
    pub fn guest_runs(&self) -> bool {
        // SAFETY: a live handle; the structure is plain data.
        unsafe {
            let mut info: sys::xc_domaininfo_t = std::mem::zeroed();
            sys::xc_domain_getinfo_single(self.handles.xch, self.domid, &mut info) == 0
                && info.flags & (sys::XEN_DOMINF_dying | sys::XEN_DOMINF_shutdown) == 0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_is_as_the_table_reads_it() {
        assert_eq!(ADDRESS, 0xF020_0000);
        let b = Battery {
            in_ma: true, design: 8339, full: 4520, now: 4000, rate: 900, design_mv: 11400, mv: 12028, cycles: 7,
            discharging: true, model: "DELL F8CPG34 and more".into(), ..Default::default()
        };
        let p = Power { ac: false, batteries: vec![b] }.bytes();
        let word = |at: usize| u32::from_le_bytes(p[at..at + 4].try_into().unwrap());
        assert_eq!((p.len(), &p[..4], word(4)), (0xC0, &b"ARPW"[..], 0));
        assert_eq!((0x40..0x68).step_by(4).map(word).collect::<Vec<_>>(), [1, 1, 8339, 4520, 11400, 1, 900, 4000, 12028, 7]);
        assert_eq!(&p[0x68..0x78], b"DELL F8CPG34 an\0");
        assert_eq!(word(0x80), 0, "no second battery");
    }
}
