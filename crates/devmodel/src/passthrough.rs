//! What a guest sees of a real PCI function that was handed to it.
//!
//! libxl offers passthrough to PV and HVM guests only, but nothing in Xen 4.20
//! stops a PVH guest from having it: assigning the device to the guest's IOMMU
//! context, mapping its registers and routing its interrupts are all open to
//! any guest with hardware paging. What is missing is somebody to show the
//! guest a PCI function, and that is this module. The part that talks to Xen
//! and to the real device is [`crate::pthost`].
//!
//! The guest reads a copy of the real configuration space, taken once, with
//! the parts that must be virtual replaced. Its writes reach the real device
//! only through an [`Action`]; every other one is dropped. A PVH guest has no
//! legacy interrupt lines, so the function has to support MSI or MSI-X.

pub const CONFIG_LEN: usize = 256;
const COMMAND: usize = 0x04;
const COMMAND_MEMORY: u8 = 1 << 1;
const COMMAND_MASTER: u8 = 1 << 2;
const COMMAND_NO_INTX: u8 = 1 << 2; // of the second byte
const STATUS_CAPS: u8 = 1 << 4;
const HEADER_TYPE: usize = 0x0e;
const BARS: usize = 0x10;
const CAP_POINTER: usize = 0x34;

const CAP_MSI: u8 = 0x05;
const CAP_VENDOR: u8 = 0x09;
const CAP_EXPRESS: u8 = 0x10;
const CAP_MSIX: u8 = 0x11;

const MSI_ENABLE: u16 = 1;
const MSI_64BIT: u16 = 1 << 7;
const MSIX_ENABLE: u16 = 1 << 15;
const MSIX_MASK_ALL: u16 = 1 << 14;
pub const MSIX_ENTRY: usize = 16;
const PAGE: u64 = 4096;

/// A memory BAR of the real device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bar {
    pub index: usize,
    /// Where it is in the machine.
    pub host: u64,
    pub size: u64,
    pub is_64bit: bool,
    pub prefetchable: bool,
    /// Where the guest finds it. It may move it: Linux does with a device
    /// that appears while it runs.
    pub guest: u64,
}

/// Something to do to the real device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Let it start transfers, or stop it.
    BusMaster(bool),
    /// Deliver this vector (always 0 with plain MSI) with this message.
    Bind { msix: bool, vector: usize, address: u64, data: u32 },
    /// Stop delivering any.
    UnbindAll,
    /// This BAR is not at `guest` any more, or now is. With the part of it that
    /// we answer for, as (offset, size).
    Unmap(Bar, Option<(u64, u64)>),
    Map(Bar, Option<(u64, u64)>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MsixLayout {
    /// Where the capability is in configuration space.
    pub cap: usize,
    pub vectors: usize,
    pub bar: usize,
    pub offset: u64,
}

impl MsixLayout {
    /// The whole pages the table touches, as (offset in the BAR, size). Xen
    /// owns the real table, so the guest must not see these pages directly.
    pub fn pages(&self) -> (u64, u64) {
        let end = self.offset + (self.vectors * MSIX_ENTRY) as u64;
        let start = self.offset & !(PAGE - 1);
        (start, end.next_multiple_of(PAGE) - start)
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct Entry {
    address: u64,
    data: u32,
    masked: bool,
}

pub struct Function {
    config: [u8; CONFIG_LEN],
    bars: Vec<Bar>,
    msi: Option<usize>,
    msix: Option<MsixLayout>,
    table: Vec<Entry>,
    bound: bool,
}

fn get16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn get32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn capabilities(config: &[u8; CONFIG_LEN]) -> Vec<(u8, usize)> {
    let mut found: Vec<(u8, usize)> = Vec::new();
    let mut at = usize::from(config[CAP_POINTER] & 0xfc);
    // A capability is at least 4 bytes after the 64-byte header.
    while config[6] & STATUS_CAPS != 0 && at >= 0x40 && !found.iter().any(|(_, a)| *a == at) {
        found.push((config[at], at));
        at = usize::from(config[at + 1] & 0xfc);
    }
    found
}

/// Where the MSI-X table is, before anything is mapped.
pub fn msix_layout(config: &[u8; CONFIG_LEN]) -> Option<MsixLayout> {
    let cap = capabilities(config).into_iter().find(|(id, at)| *id == CAP_MSIX && at + 12 <= CONFIG_LEN)?.1;
    let table = get32(config, cap + 4);
    Some(MsixLayout {
        cap,
        vectors: usize::from(get16(config, cap + 2) & 0x7ff) + 1,
        bar: (table & 7) as usize,
        offset: u64::from(table & !7),
    })
}

impl Function {
    /// `real` is the device's configuration space with its true vendor and
    /// device IDs filled in: a virtual function's own registers read ffff.
    pub fn new(real: &[u8; CONFIG_LEN], bars: Vec<Bar>) -> Result<Function, String> {
        let mut config = *real;
        config[COMMAND..COMMAND + 2].fill(0);
        config[HEADER_TYPE] = 0; // one function, whatever it is part of
        config[BARS..BARS + 24].fill(0);
        config[0x28..0x2c].fill(0); // CardBus
        config[0x30..0x34].fill(0); // expansion ROM
        config[0x3c..0x3e].fill(0); // no interrupt line or pin

        // Keep the capabilities we emulate, and those that are only read.
        // Power management and VPD are driven by writes that we drop, and a
        // driver would wait for an answer.
        let keep: Vec<_> = capabilities(real).into_iter()
            .filter(|(id, _)| [CAP_MSI, CAP_VENDOR, CAP_EXPRESS, CAP_MSIX].contains(id)).collect();
        config[CAP_POINTER] = keep.first().map_or(0, |c| c.1 as u8);
        for (i, (_, at)) in keep.iter().enumerate() {
            config[at + 1] = keep.get(i + 1).map_or(0, |c| c.1 as u8);
        }
        if keep.is_empty() {
            config[6] &= !STATUS_CAPS;
        }

        let msix = msix_layout(real);
        if let Some(m) = &msix {
            let bar = bars.iter().find(|b| b.index == m.bar)
                .ok_or(format!("its MSI-X table is in BAR {}, which it does not have", m.bar))?;
            let (start, len) = m.pages();
            if start + len > bar.size {
                return Err(format!("its MSI-X table does not fit in BAR {}", m.bar));
            }
            let control = get16(&config, m.cap + 2) & !(MSIX_ENABLE | MSIX_MASK_ALL);
            config[m.cap + 2..m.cap + 4].copy_from_slice(&control.to_le_bytes());
        }
        let msi = keep.iter().find(|(id, _)| *id == CAP_MSI).map(|c| c.1);
        if let Some(cap) = msi {
            // One vector, and no masking of its own.
            let control = get16(&config, cap + 2) & MSI_64BIT;
            let len = if control != 0 { 14 } else { 10 };
            config[cap + 2..cap + 4].copy_from_slice(&control.to_le_bytes());
            config[cap + 4..cap + len].fill(0);
        }
        if msi.is_none() && msix.is_none() {
            return Err("it has neither MSI nor MSI-X, the only interrupts a PVH guest can receive".into());
        }
        let table = vec![Entry { masked: true, ..Default::default() }; msix.map_or(0, |m| m.vectors)];
        let mut f = Function { config, bars, msi, msix, table, bound: false };
        for i in 0..f.bars.len() {
            let b = f.bars[i];
            f.set_bar(b.index, b.guest as u32);
            if b.is_64bit {
                f.set_bar(b.index + 1, (b.guest >> 32) as u32);
            }
        }
        Ok(f)
    }

    /// The BAR register `index`, given what the guest wrote: the address bits
    /// below the size read as zero, which is how its size is found out.
    fn set_bar(&mut self, index: usize, value: u32) {
        let v = self.bars.iter().find_map(|b| {
            let mask = !(b.size - 1);
            if b.index == index {
                let kind = u32::from(b.is_64bit) << 2 | u32::from(b.prefetchable) << 3;
                Some(value & mask as u32 & !0xf | kind)
            } else {
                (b.is_64bit && b.index + 1 == index).then_some(value & (mask >> 32) as u32)
            }
        });
        let at = BARS + index * 4;
        self.config[at..at + 4].copy_from_slice(&v.unwrap_or(0).to_le_bytes());
    }

    pub fn config_read(&self, at: usize, size: u32) -> u32 {
        (0..size.min(4) as usize).fold(0, |v, i| {
            v | u32::from(*self.config.get(at + i).unwrap_or(&0xff)) << (i * 8)
        })
    }

    pub fn config_write(&mut self, at: usize, size: u32, value: u32) -> Vec<Action> {
        let mut actions = Vec::new();
        let bytes = &value.to_le_bytes()[..size.min(4) as usize];
        if (BARS..BARS + 24).contains(&at) {
            let index = (at - BARS) / 4;
            let mut v = self.config_read(BARS + index * 4, 4).to_le_bytes();
            for (i, b) in bytes.iter().enumerate().take(4 - at % 4) {
                v[at % 4 + i] = *b;
            }
            self.set_bar(index, u32::from_le_bytes(v));
            return actions;
        }
        let was = (self.msi_enabled(), self.msix_enabled());
        let had_memory = self.memory_enabled();
        let mut interrupts = false;
        for (i, b) in bytes.iter().enumerate() {
            let at = at + i;
            let old = self.config.get(at).copied().unwrap_or(0);
            let writable = self.writable(at);
            if writable == 0 {
                continue;
            }
            self.config[at] = old & !writable | b & writable;
            if at == COMMAND && (old ^ self.config[at]) & COMMAND_MASTER != 0 {
                actions.push(Action::BusMaster(self.config[at] & COMMAND_MASTER != 0));
            }
            interrupts |= at >= 0x40;
        }
        if !had_memory && self.memory_enabled() { self.follow_bars(&mut actions); }
        if interrupts {
            if (was.0 && !self.msi_enabled()) || (was.1 && !self.msix_enabled()) {
                self.bound = false;
                actions.push(Action::UnbindAll);
            }
            actions.extend(self.bindings());
        }
        self.bound |= actions.iter().any(|a| matches!(a, Action::Bind { .. }));
        actions
    }

    /// The addresses count from when the guest turns them on. All of the old
    /// ones go first, because one BAR may get another's.
    fn follow_bars(&mut self, actions: &mut Vec<Action>) {
        let table = self.msix.map(|m| (m.bar, m.pages()));
        let ours = |b: &Bar| table.filter(|(bar, _)| *bar == b.index).map(|(_, p)| p);
        let mut new = Vec::new();
        for i in 0..self.bars.len() {
            let b = self.bars[i];
            let high = if b.is_64bit { u64::from(self.config_read(BARS + b.index * 4 + 4, 4)) << 32 } else { 0 };
            let at = high | u64::from(self.config_read(BARS + b.index * 4, 4) & !0xf);
            if at == b.guest || at == 0 { continue; }
            actions.push(Action::Unmap(b, ours(&b)));
            self.bars[i].guest = at;
            new.push(Action::Map(self.bars[i], ours(&b)));
        }
        actions.extend(new);
    }

    /// Which bits of a configuration byte the guest may change.
    fn writable(&self, at: usize) -> u8 {
        match at {
            COMMAND => return COMMAND_MEMORY | COMMAND_MASTER,
            0x05 => return COMMAND_NO_INTX,
            _ => {}
        }
        if let Some(cap) = self.msi {
            let is_64 = get16(&self.config, cap + 2) & MSI_64BIT != 0;
            let data = cap + if is_64 { 12 } else { 8 };
            if at == cap + 2 { return MSI_ENABLE as u8; }
            if at == cap + 4 { return 0xfc; }
            if (cap + 5..data + 2).contains(&at) { return 0xff; }
        }
        if self.msix.is_some_and(|m| at == m.cap + 3) {
            return ((MSIX_ENABLE | MSIX_MASK_ALL) >> 8) as u8;
        }
        0
    }

    /// Where the MSI and MSI-X capabilities are.
    pub fn interrupt_caps(&self) -> (Option<usize>, Option<usize>) {
        (self.msi, self.msix.map(|m| m.cap))
    }

    pub fn msi_enabled(&self) -> bool {
        self.msi.is_some_and(|c| get16(&self.config, c + 2) & MSI_ENABLE != 0)
    }

    pub fn msix_enabled(&self) -> bool {
        self.msix.is_some_and(|m| get16(&self.config, m.cap + 2) & MSIX_ENABLE != 0)
    }

    /// Every vector that may fire now.
    fn bindings(&self) -> Vec<Action> {
        if self.msix_enabled() {
            let control = get16(&self.config, self.msix.map_or(0, |m| m.cap + 2));
            if control & MSIX_MASK_ALL != 0 { return Vec::new(); }
            return (0..self.table.len()).filter_map(|v| self.binding(v)).collect();
        }
        let Some(cap) = self.msi.filter(|_| self.msi_enabled()) else { return Vec::new() };
        let is_64 = get16(&self.config, cap + 2) & MSI_64BIT != 0;
        let high = if is_64 { u64::from(get32(&self.config, cap + 8)) << 32 } else { 0 };
        let data = get16(&self.config, cap + if is_64 { 12 } else { 8 });
        vec![Action::Bind { msix: false, vector: 0, address: high | u64::from(get32(&self.config, cap + 4)), data: u32::from(data) }]
    }

    fn binding(&self, vector: usize) -> Option<Action> {
        let e = self.table[vector];
        (!e.masked).then_some(Action::Bind { msix: true, vector, address: e.address, data: e.data })
    }

    pub fn bars(&self) -> &[Bar] { &self.bars }

    pub fn memory_enabled(&self) -> bool {
        self.config[COMMAND] & COMMAND_MEMORY != 0
    }

    /// The guest address of the pages we answer for, and their size.
    pub fn trapped(&self) -> Option<(u64, u64)> {
        let m = self.msix?;
        let (start, len) = m.pages();
        Some((self.bars.iter().find(|b| b.index == m.bar)?.guest + start, len))
    }

    /// `at` counts from the start of the trapped pages. None: not the table,
    /// so the real device's business.
    pub fn table_read(&self, at: u64, size: u32) -> Option<u64> {
        let (entry, at) = self.entry_at(at)?;
        let e = self.table[entry];
        let mut b = [0u8; MSIX_ENTRY + 8];
        b[..8].copy_from_slice(&e.address.to_le_bytes());
        b[8..12].copy_from_slice(&e.data.to_le_bytes());
        b[12] = u8::from(e.masked);
        Some((0..size.min(8) as usize).fold(0, |v, i| v | u64::from(b[at + i]) << (i * 8)))
    }

    /// As `table_read`. A masked vector is not bound again until it is
    /// unmasked; the real one stays as it was, and an interrupt that slips
    /// through is one the guest's own code has to expect anyway.
    pub fn table_write(&mut self, at: u64, size: u32, value: u64) -> Option<Vec<Action>> {
        let (entry, at) = self.entry_at(at)?;
        let e = &mut self.table[entry];
        let was_masked = e.masked;
        let low = |old: u64, v: u64| old & !0xffff_ffff | v & 0xffff_ffff;
        match (at, size) {
            (0, 8) => e.address = value,
            (0, 4) => e.address = low(e.address, value),
            (4, 4) => e.address = e.address & 0xffff_ffff | value << 32,
            (8, 4) => e.data = value as u32,
            (8, 8) => (e.data, e.masked) = (value as u32, value >> 32 & 1 != 0),
            (12, 4) => e.masked = value & 1 != 0,
            _ => {} // the specification allows nothing else
        }
        let live = self.msix_enabled()
            && get16(&self.config, self.msix.map_or(0, |m| m.cap + 2)) & MSIX_MASK_ALL == 0;
        let unmasked = was_masked && !self.table[entry].masked;
        Some(if live && unmasked { self.binding(entry).into_iter().collect() } else { Vec::new() })
    }

    fn entry_at(&self, at: u64) -> Option<(usize, usize)> {
        let m = self.msix?;
        let at = at.checked_sub(m.offset - m.pages().0)? as usize;
        (at < self.table.len() * MSIX_ENTRY).then_some((at / MSIX_ENTRY, at % MSIX_ENTRY))
    }
}

/// Where a guest at PCI slot `slot` finds BARs of these sizes. 64-bit ones go
/// far above any RAM, but below the 512 GiB that every CPU with an IOMMU can
/// address; the others share 32 MiB per slot under 4 GiB.
pub fn place(bars: &mut [Bar], slot: u8, low_start: u64) -> Result<(), String> {
    let slot = u64::from(slot);
    let mut low = low_start + (slot - 1) * (32 << 20);
    let mut high = (128u64 << 30) + slot * (32 << 30);
    let (low_end, high_end) = (low + (32 << 20), high + (32 << 30));
    let mut order: Vec<usize> = (0..bars.len()).collect();
    order.sort_by_key(|i| std::cmp::Reverse(bars[*i].size)); // so that each is aligned
    for i in order {
        let b = &mut bars[i];
        if !b.size.is_power_of_two() || b.size < PAGE || b.host % PAGE != 0 {
            return Err(format!("BAR {} is {} bytes at {:#x}: not whole pages", b.index, b.size, b.host));
        }
        let (next, end) = if b.is_64bit { (&mut high, high_end) } else { (&mut low, low_end) };
        b.guest = next.next_multiple_of(b.size);
        *next = b.guest + b.size;
        if *next > end {
            return Err(format!("BAR {} ({} MiB) does not fit", b.index, b.size >> 20));
        }
    }
    Ok(())
}

/// The message as `XEN_DOMCTL_bind_pt_irq` wants it: (vector, flags).
pub fn message_flags(address: u64, data: u32) -> (u32, u32) {
    let a = address as u32;
    let flags = a >> 12 & 0xff         // destination
        | (a >> 3 & 1) << 8            // redirection hint
        | (a >> 2 & 1) << 9            // destination mode
        | (data >> 8 & 7) << 12        // delivery mode
        | (data >> 15 & 1) << 15; // level-triggered
    (data & 0xff, flags)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MSIX_AT: usize = 0x70;
    const MSI_AT: usize = 0x50;

    fn device(caps: &[(u8, usize)]) -> [u8; CONFIG_LEN] {
        let mut c = [0u8; CONFIG_LEN];
        c[..4].copy_from_slice(&[0x86, 0x80, 0xca, 0x10]);
        c[COMMAND] = 6;
        c[6] = 0x10;
        c[HEADER_TYPE] = 0x80;
        c[0x3d] = 1;
        c[CAP_POINTER] = caps[0].1 as u8;
        for (i, (id, at)) in caps.iter().enumerate() {
            c[*at] = *id;
            c[at + 1] = caps.get(i + 1).map_or(0, |c| c.1 as u8);
        }
        c
    }

    fn bars() -> Vec<Bar> {
        vec![
            Bar { index: 0, host: 0x8000_0000, size: 0x4000, is_64bit: true, prefetchable: true, guest: 0x20_0000_0000 },
            Bar { index: 3, host: 0x8001_0000, size: 0x4000, is_64bit: false, prefetchable: false, guest: 0xf200_0000 },
        ]
    }

    /// Three vectors, in BAR 3 at 0x1010.
    fn msix() -> Function {
        let mut c = device(&[(0x01, 0x40), (CAP_MSIX, MSIX_AT), (0x03, 0x90), (CAP_EXPRESS, 0xa0)]);
        c[MSIX_AT + 2..MSIX_AT + 4].copy_from_slice(&(2 | MSIX_ENABLE).to_le_bytes());
        c[MSIX_AT + 4..MSIX_AT + 8].copy_from_slice(&0x1013u32.to_le_bytes());
        Function::new(&c, bars()).unwrap()
    }

    #[test]
    fn the_guest_sees_the_device_without_what_it_cannot_use() {
        let f = msix();
        assert_eq!(f.config_read(0, 4), 0x10ca_8086);
        assert_eq!(f.config_read(COMMAND, 2), 0);
        assert_eq!((f.config[HEADER_TYPE], f.config[0x3d]), (0, 0));
        let seen: Vec<u8> = capabilities(&f.config).into_iter().map(|c| c.0).collect();
        assert_eq!(seen, [CAP_MSIX, CAP_EXPRESS], "power management and VPD are hidden");
        assert!(!f.msix_enabled(), "whatever the real one was");
        assert_eq!(f.config_read(0xfe, 4), 0xffff_0000, "past the end");
    }

    #[test]
    fn bars_can_be_sized_and_put_back() {
        let mut f = msix();
        assert_eq!((f.config_read(0x10, 4), f.config_read(0x14, 4)), (0xc, 0x20));
        assert_eq!(f.config_read(0x1c, 4), 0xf200_0000);
        for at in [0x10, 0x14, 0x18, 0x1c, 0x30] {
            assert!(f.config_write(at, 4, u32::MAX).is_empty());
        }
        assert_eq!((f.config_read(0x10, 4), f.config_read(0x14, 4)), (0xffff_c00c, u32::MAX));
        assert_eq!((f.config_read(0x18, 4), f.config_read(0x1c, 4), f.config_read(0x30, 4)), (0, 0xffff_c000, 0));
        f.config_write(0x10, 4, 0);
        f.config_write(0x14, 4, 0x20);
        assert_eq!((f.config_read(0x10, 4), f.config_read(0x14, 4)), (0xc, 0x20));
    }

    #[test]
    fn a_moved_bar_is_followed_once_memory_is_on() {
        let mut f = msix();
        let old = f.bars.clone();
        f.config_write(COMMAND, 2, 2);
        f.config_write(COMMAND, 2, 0);
        let b = old.iter().position(|b| b.is_64bit).unwrap();
        let at = BARS + old[b].index * 4;
        f.config_write(at, 4, 0);
        assert!(f.config_write(at + 4, 4, 0x70).is_empty());
        let moved = Bar { guest: 0x70_0000_0000, ..old[b] };
        let t = f.msix.filter(|m| m.bar == old[b].index).map(|m| m.pages());
        assert_eq!(f.config_write(COMMAND, 2, 2), [Action::Unmap(old[b], t), Action::Map(moved, t)]);
        assert!(f.config_write(COMMAND, 2, 2).is_empty());
        // As it was: nothing to do.
        f.config_write(COMMAND, 2, 0);
        assert!(f.config_write(COMMAND, 2, 2).is_empty());
    }

    #[test]
    fn only_bus_mastering_of_the_command_register_reaches_the_device() {
        let mut f = msix();
        assert_eq!(f.config_write(COMMAND, 2, 0x0547), [Action::BusMaster(true)]);
        assert_eq!(f.config_read(COMMAND, 2), 0x0406);
        assert!(f.memory_enabled());
        assert_eq!(f.config_write(COMMAND, 2, 0x0402), [Action::BusMaster(false)]);
        assert!(f.config_write(0xa8, 2, 0xffff).is_empty(), "device control, with its reset bit");
        assert!(f.config_write(0, 4, 0).is_empty());
        assert_eq!(f.config_read(0, 4), 0x10ca_8086);
    }

    #[test]
    fn msix_the_way_linux_sets_it_up() {
        let mut f = msix();
        assert_eq!(f.trapped(), Some((0xf200_1000, 0x1000)));
        assert!(f.config_write(MSIX_AT + 2, 2, 0xc002).is_empty(), "enabled, all masked");
        let at = 0x10 + 16; // the second entry
        for (o, v) in [(0, 0xfee0_1000), (4, 0), (8, 0x41), (12, 0)] {
            assert_eq!(f.table_write(at + o, 4, v), Some(vec![]));
        }
        let bind = |data| Action::Bind { msix: true, vector: 1, address: 0xfee0_1000, data };
        assert_eq!(f.config_write(MSIX_AT + 2, 2, 0x8002), [bind(0x41)]);
        assert_eq!(f.table_read(at, 8), Some(0xfee0_1000));
        assert_eq!(f.table_read(at + 8, 4), Some(0x41));
        // Moved to another CPU: masked, changed, unmasked.
        assert_eq!(f.table_write(at + 12, 4, 1), Some(vec![]));
        assert_eq!(f.table_read(at + 12, 4), Some(1));
        assert_eq!(f.table_write(at + 8, 4, 0x52), Some(vec![]));
        assert_eq!(f.table_write(at + 12, 4, 0), Some(vec![bind(0x52)]));
        assert_eq!(f.config_write(MSIX_AT + 2, 2, 0), [Action::UnbindAll]);
        // Around the table is the device's own.
        assert_eq!(f.table_read(0, 4), None);
        assert_eq!(f.table_write(0x10 + 48, 4, 0), None);
    }

    #[test]
    fn plain_msi_in_both_sizes() {
        for (wide, data_at) in [(true, 12), (false, 8)] {
            let mut c = device(&[(CAP_MSI, MSI_AT)]);
            // Offers 8 vectors and masking; the guest gets one, without.
            c[MSI_AT + 2..MSI_AT + 4].copy_from_slice(&(0x0106u16 | u16::from(wide) << 7).to_le_bytes());
            let mut f = Function::new(&c, bars()).unwrap();
            assert_eq!(f.trapped(), None);
            assert_eq!(f.config_read(MSI_AT + 2, 2), u32::from(wide) << 7);
            f.config_write(MSI_AT + 4, 4, 0xfee0_2000);
            f.config_write(MSI_AT + data_at, 2, 0x61);
            let on = f.config_write(MSI_AT + 2, 2, 0x81);
            assert_eq!(on, [Action::Bind { msix: false, vector: 0, address: 0xfee0_2000, data: 0x61 }]);
            let moved = f.config_write(MSI_AT + data_at, 2, 0x62);
            assert_eq!(moved, [Action::Bind { msix: false, vector: 0, address: 0xfee0_2000, data: 0x62 }]);
            assert_eq!(f.config_write(MSI_AT + 2, 2, 0x80), [Action::UnbindAll]);
        }
    }

    #[test]
    fn hopeless_devices_are_refused() {
        assert!(Function::new(&device(&[(CAP_EXPRESS, 0x40)]), bars()).is_err_and(|e| e.contains("neither MSI")));
        let mut c = device(&[(CAP_MSIX, MSIX_AT)]);
        c[MSIX_AT + 4] = 5;
        assert!(Function::new(&c, bars()).is_err_and(|e| e.contains("BAR 5")));
        c[MSIX_AT + 4..MSIX_AT + 8].copy_from_slice(&0x4003u32.to_le_bytes());
        assert!(Function::new(&c, bars()).is_err_and(|e| e.contains("does not fit")));
        // A list that points at itself.
        c[MSIX_AT + 1] = MSIX_AT as u8;
        assert_eq!(capabilities(&c).len(), 1);
    }

    #[test]
    fn placing() {
        let mut b = bars();
        b.push(Bar { index: 4, host: 0, size: 16 << 30, is_64bit: true, prefetchable: true, guest: 0 });
        place(&mut b, 2, 0xf000_0000).unwrap();
        assert_eq!(b.iter().map(|b| b.guest).collect::<Vec<_>>(), [208 << 30, 0xf200_0000, 192 << 30]);
        b[1].size = 64 << 20;
        assert!(place(&mut b, 2, 0xf000_0000).is_err());
        b[1].size = 256;
        assert!(place(&mut b, 2, 0xf000_0000).is_err());
    }

    #[test]
    fn message_as_xen_wants_it() {
        assert_eq!(message_flags(0xfee0_3000, 0x4041), (0x41, 0x3));
        assert_eq!(message_flags(0xfee0_100c, 0x8141), (0x41, 0x1 | 0x100 | 0x200 | 0x1000 | 0x8000));
    }
}
