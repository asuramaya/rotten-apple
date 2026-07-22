//! Type-0 PCI config space (256 bytes — the full extent conf1 can
//! address: CONFIG_ADDRESS's register field is 6 bits, dword-aligned,
//! covering 0x00-0xFC) modeled as a writable-bits mask (wmask) per byte,
//! not a field-by-field special-cased register file (Ra XXXII, msg 1172,
//! R9/R10, citing QEMU `hw/pci/pci.c:1504-1557,1808-1822`): "a write only
//! affects writable bits" is the WHOLE mechanism. BAR sizing is NOT a
//! special case — it falls out for free the moment the wmask is
//! correct, because the guest's own write-all-ones-then-read-back probe
//! just sees whatever bits the wmask let through. No `is_this_a_sizing_
//! probe` branch exists here on purpose.
//!
//! Pure logic, no FFI, no I/O — this crate's established shape (see
//! `ioreq.rs`'s own module doc): a config-space model is exactly the
//! kind of state machine a bug hides in, so it needs to be fully
//! checkable without a domain before it's ever wired to one. Nothing
//! here is wired into the live event loop yet — E1 never calls
//! `map_pcidev_to_ioreq_server`, so there is no live PCI_CONFIG traffic
//! to feed it (see `ioreq.rs`'s module doc) — this is the foundation
//! whichever stage registers a device first will need from day one.
//!
//! `#![allow(dead_code)]`: every item here is exercised by this module's
//! own tests but has no call site in the live binary yet, for exactly
//! the reason above — matching `sys.rs`'s own precedent ("wide binding
//! surface; most unused at this stage").
#![allow(dead_code)]

const CONFIG_SPACE_SIZE: usize = 256;
const BAR_COUNT: usize = 6;
const BAR0_OFFSET: usize = 0x10;
const COMMAND_OFFSET: usize = 0x04;

/// One BAR's declared shape — fixed for the life of the device (BARs
/// don't change kind at runtime, only their programmed address).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BarKind {
    /// Unimplemented — reads as 0, never writable.
    None,
    Io { size: u32 },
    Memory32 { size: u32, prefetchable: bool },
    /// Occupies THIS bar slot and the NEXT one (Ra XXXII: "64-bit BARs
    /// span both dwords") — the following slot in a `ConfigSpace::new`
    /// array must be [`BarKind::None`]; the high dword's storage is this
    /// BAR's, not a separate declaration.
    Memory64 { size: u64, prefetchable: bool },
}

/// Bits that are hard-wired (never writable, never masked away
/// regardless of the size-derived wmask) in a BAR's LOW dword: bit0 =
/// memory(0)/io(1), bits1-2 = type (00 = 32-bit memory, 10 = 64-bit
/// memory, meaningless for io), bit3 = prefetchable. The address bits
/// above these are what the wmask makes writable; these low bits are
/// declared by the device's shape, never programmed by the guest.
fn bar_low_fixed_bits(kind: BarKind) -> u32 {
    match kind {
        BarKind::None => 0,
        BarKind::Io { .. } => 0b0001,
        BarKind::Memory32 { prefetchable, .. } => u32::from(prefetchable) << 3,
        BarKind::Memory64 { prefetchable, .. } => (0b0100) | (u32::from(prefetchable) << 3),
    }
}

/// The writable-bits mask for a BAR's LOW dword: `!(size-1)` above the
/// hard-wired low bits, zero for [`BarKind::None`]. This one function IS
/// the entire sizing mechanism — see the module doc.
fn bar_low_wmask(kind: BarKind) -> u32 {
    match kind {
        BarKind::None => 0,
        BarKind::Io { size } => (!(size.wrapping_sub(1))) & 0xFFFF_FFFC,
        BarKind::Memory32 { size, .. } => (!(size.wrapping_sub(1))) & 0xFFFF_FFF0,
        BarKind::Memory64 { size, .. } => (!(size.wrapping_sub(1)) as u32) & 0xFFFF_FFF0,
    }
}

/// The writable-bits mask for a [`BarKind::Memory64`] BAR's HIGH dword
/// (the slot immediately after its declared one) — all 32 bits are
/// address bits up there; there is no reserved type/flag nibble in the
/// upper half the way there is in the low dword.
fn bar_high_wmask(size: u64) -> u32 {
    (!(size.wrapping_sub(1)) >> 32) as u32
}

fn write_u32_le(bytes: &mut [u8; CONFIG_SPACE_SIZE], offset: usize, value: u32) {
    bytes[offset] = (value & 0xFF) as u8;
    bytes[offset + 1] = ((value >> 8) & 0xFF) as u8;
    bytes[offset + 2] = ((value >> 16) & 0xFF) as u8;
    bytes[offset + 3] = ((value >> 24) & 0xFF) as u8;
}

/// Command register's decode-enable bits, read straight from the live
/// bytes — see [`ConfigSpace::decode_enabled`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeEnable {
    pub io: bool,
    pub memory: bool,
}

/// What a [`ConfigSpace::write`] actually changed — enough for a caller
/// to react (R10's "stop decoding the instant either bit clears", R9's
/// relocation ordering) without this module knowing anything about real
/// memory mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WriteEffect {
    pub decode_enable_changed: bool,
    pub bar_changed: bool,
}

pub struct ConfigSpace {
    bytes: [u8; CONFIG_SPACE_SIZE],
    wmask: [u8; CONFIG_SPACE_SIZE],
}

impl ConfigSpace {
    /// Build a fresh config space with the given BARs. Command's
    /// Memory/IO/Bus-Master Space Enable bits are always guest-writable;
    /// everything outside the BARs and Command defaults to wmask=0
    /// (read-only-as-whatever-was-there, i.e. 0 unless a caller pokes
    /// identity bytes in directly — vendor/device id etc. are the
    /// caller's concern, not this module's, per Ra's scope: BAR/Command
    /// wmask handling only).
    ///
    /// # Panics
    /// If a [`BarKind::Memory64`] BAR's following slot is not
    /// [`BarKind::None`] — a caller declaring the high slot separately
    /// is a programming error to catch immediately, not paper over.
    pub fn new(bars: [BarKind; BAR_COUNT]) -> Self {
        let mut wmask = [0u8; CONFIG_SPACE_SIZE];
        // Command: bit0 = I/O Space Enable, bit1 = Memory Space Enable,
        // bit2 = Bus Master Enable.
        wmask[COMMAND_OFFSET] = 0b0000_0111;

        let mut bytes = [0u8; CONFIG_SPACE_SIZE];

        let mut i = 0;
        while i < BAR_COUNT {
            match bars[i] {
                BarKind::Memory64 { size, .. } => {
                    assert!(i + 1 < BAR_COUNT, "a 64-bit BAR needs a following slot");
                    assert!(
                        matches!(bars[i + 1], BarKind::None),
                        "bar[{}] is Memory64; bar[{}] must be BarKind::None, not declared separately",
                        i, i + 1
                    );
                    write_u32_le(&mut wmask, BAR0_OFFSET + i * 4, bar_low_wmask(bars[i]));
                    write_u32_le(&mut wmask, BAR0_OFFSET + (i + 1) * 4, bar_high_wmask(size));
                    write_u32_le(&mut bytes, BAR0_OFFSET + i * 4, bar_low_fixed_bits(bars[i]));
                    i += 2;
                    continue;
                }
                other => {
                    write_u32_le(&mut wmask, BAR0_OFFSET + i * 4, bar_low_wmask(other));
                    write_u32_le(&mut bytes, BAR0_OFFSET + i * 4, bar_low_fixed_bits(other));
                }
            }
            i += 1;
        }

        Self { bytes, wmask }
    }

    /// Read `size` (1/2/4) bytes at `offset` — always whatever's
    /// currently stored; wmask only ever gates writes, never reads.
    pub fn read(&self, offset: u8, size: u32) -> u32 {
        let offset = offset as usize;
        let mut v = 0u32;
        for b in 0..size.min(4) as usize {
            let idx = (offset + b).min(CONFIG_SPACE_SIZE - 1);
            v |= u32::from(self.bytes[idx]) << (b * 8);
        }
        v
    }

    /// Write `size` (1/2/4) bytes of `value` at `offset` — ONLY the
    /// wmask-writable bits of each touched byte actually change. A
    /// guest's blind write-all-ones size probe is filtered through this
    /// SAME mask, which is the entire sizing mechanism (see module doc);
    /// there is no separate "is this a sizing write" code path.
    pub fn write(&mut self, offset: u8, size: u32, value: u32) -> WriteEffect {
        let before_command = self.bytes[COMMAND_OFFSET];
        let before_bars = self.bar_dwords();

        let offset = offset as usize;
        for b in 0..size.min(4) as usize {
            let idx = (offset + b).min(CONFIG_SPACE_SIZE - 1);
            let byte_val = ((value >> (b * 8)) & 0xFF) as u8;
            let mask = self.wmask[idx];
            self.bytes[idx] = (self.bytes[idx] & !mask) | (byte_val & mask);
        }

        WriteEffect {
            decode_enable_changed: (before_command & 0b11) != (self.bytes[COMMAND_OFFSET] & 0b11),
            bar_changed: before_bars != self.bar_dwords(),
        }
    }

    fn bar_dwords(&self) -> [u32; BAR_COUNT] {
        std::array::from_fn(|i| self.read((BAR0_OFFSET + i * 4) as u8, 4))
    }

    /// Command register's current decode-enable state, read live off
    /// `self.bytes` every call — never cached, so R10 ("stop decoding
    /// the instant either bit clears") always sees the true current
    /// value, not a snapshot that could go stale.
    pub fn decode_enabled(&self) -> DecodeEnable {
        let cmd = self.bytes[COMMAND_OFFSET];
        DecodeEnable { io: cmd & 0b01 != 0, memory: cmd & 0b10 != 0 }
    }
}

/// An abstract memory-mapping action — this module has no real address
/// space to map/unmap (no vring, no MMIO backing yet; see the module
/// doc), so [`bar_relocation_order`] returns DATA describing the correct
/// order, for whichever future code does the real `mmap`/`munmap`-
/// equivalent to apply verbatim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelocationAction {
    Map { base: u64, size: u64 },
    Unmap { base: u64, size: u64 },
}

/// The correct order to apply a BAR address change: map the NEW range
/// before unmapping the OLD one, NEVER the reverse (Ra XXXII, msg 1172,
/// R9). An unclaimed access in the gap between the two routes to Xen's
/// own null_handler (`emulate.c:85-124,334-342` — all-ones reads,
/// dropped writes) either way, so the window itself is benign; there is
/// simply no reason to get the order wrong when getting it right costs
/// nothing. Returns actions only for transitions that actually matter:
/// nothing to unmap if decode was off before, nothing to map if decode
/// is off now, nothing at all if the base and enable state didn't
/// actually change.
pub fn bar_relocation_order(
    size: u64,
    old_base: u64,
    old_decode_enabled: bool,
    new_base: u64,
    new_decode_enabled: bool,
) -> Vec<RelocationAction> {
    if old_base == new_base && old_decode_enabled == new_decode_enabled {
        return Vec::new();
    }
    let mut actions = Vec::new();
    if new_decode_enabled {
        actions.push(RelocationAction::Map { base: new_base, size });
    }
    if old_decode_enabled {
        actions.push(RelocationAction::Unmap { base: old_base, size });
    }
    actions
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unimplemented_bars_read_as_zero_and_reject_every_write() {
        let mut cs = ConfigSpace::new([BarKind::None; BAR_COUNT]);
        assert_eq!(cs.read(BAR0_OFFSET as u8, 4), 0);
        cs.write(BAR0_OFFSET as u8, 4, 0xFFFF_FFFF);
        assert_eq!(cs.read(BAR0_OFFSET as u8, 4), 0, "wmask=0 must reject every bit");
    }

    #[test]
    fn memory32_bar_sizing_falls_out_of_the_wmask_with_no_special_case() {
        let mut bars = [BarKind::None; BAR_COUNT];
        bars[0] = BarKind::Memory32 { size: 0x1000, prefetchable: false }; // 4 KiB
        let mut cs = ConfigSpace::new(bars);

        // Declared shape is visible immediately: memory (bit0=0),
        // 32-bit (bits1-2=00), not prefetchable (bit3=0) — all zero here.
        assert_eq!(cs.read(BAR0_OFFSET as u8, 4), 0);

        // The guest's classic size probe: write all-ones, read back.
        cs.write(BAR0_OFFSET as u8, 4, 0xFFFF_FFFF);
        let readback = cs.read(BAR0_OFFSET as u8, 4);
        // size=0x1000 -> low 12 bits fixed at 0, bits 3-0 also fixed
        // (type/flag, not size-related) -> only bits 31-12 writable.
        assert_eq!(readback, 0xFFFF_F000);
    }

    #[test]
    fn memory32_bar_prefetchable_bit_is_fixed_not_programmed() {
        let mut bars = [BarKind::None; BAR_COUNT];
        bars[0] = BarKind::Memory32 { size: 0x1000, prefetchable: true };
        let mut cs = ConfigSpace::new(bars);
        assert_eq!(cs.read(BAR0_OFFSET as u8, 4), 0b1000, "prefetchable bit set from the start");
        cs.write(BAR0_OFFSET as u8, 4, 0); // guest tries to clear it
        assert_eq!(cs.read(BAR0_OFFSET as u8, 4), 0b1000, "not writable, must not change");
    }

    #[test]
    fn io_bar_sizing_masks_the_two_reserved_low_bits_not_four() {
        let mut bars = [BarKind::None; BAR_COUNT];
        bars[0] = BarKind::Io { size: 0x20 }; // 32 bytes
        let mut cs = ConfigSpace::new(bars);
        assert_eq!(cs.read(BAR0_OFFSET as u8, 4), 0b01, "io indicator bit set from the start");
        cs.write(BAR0_OFFSET as u8, 4, 0xFFFF_FFFF);
        // size=0x20 -> low 5 bits size-determined, but only bits 0-1 are
        // the reserved io type bits; bits 2-4 ARE part of the writable
        // address space once masked by size, so only bits 4-0 clear.
        assert_eq!(cs.read(BAR0_OFFSET as u8, 4), 0xFFFF_FFE1);
    }

    #[test]
    fn memory64_bar_spans_both_dwords_with_the_high_half_fully_writable() {
        let mut bars = [BarKind::None; BAR_COUNT];
        bars[0] = BarKind::Memory64 { size: 0x2_0000_0000, prefetchable: true }; // 8 GiB
        bars[1] = BarKind::None; // consumed by bars[0], must stay None
        let mut cs = ConfigSpace::new(bars);

        // Low dword: memory(0) + 64-bit(10) + prefetchable(1) = 0b1100.
        assert_eq!(cs.read(BAR0_OFFSET as u8, 4), 0b1100);
        assert_eq!(cs.read((BAR0_OFFSET + 4) as u8, 4), 0, "high dword starts at 0");

        cs.write(BAR0_OFFSET as u8, 4, 0xFFFF_FFFF);
        cs.write((BAR0_OFFSET + 4) as u8, 4, 0xFFFF_FFFF);
        // size = 8 GiB = 0x2_0000_0000 -> alignment requires bits 0-32
        // of the 64-bit address to be zero. All 32 of those bits live in
        // the low dword (entirely size-masked to 0 except the fixed type
        // bits); bit 32 is the low bit of the HIGH dword — the only
        // address bit up there still masked off. Everything above it
        // (bits 33-63) is genuinely free, hence "fully writable" isn't
        // quite literal at 8 GiB — a size where NO high-dword bit is
        // constrained (e.g. 4 GiB) would look identical to size=0 here,
        // which is why this test picks a size that actually clips one.
        assert_eq!(cs.read(BAR0_OFFSET as u8, 4), 0b1100);
        assert_eq!(cs.read((BAR0_OFFSET + 4) as u8, 4), 0xFFFF_FFFE);
    }

    #[test]
    #[should_panic(expected = "must be BarKind::None")]
    fn declaring_both_slots_of_a_64_bit_bar_separately_panics_immediately() {
        let mut bars = [BarKind::None; BAR_COUNT];
        bars[0] = BarKind::Memory64 { size: 0x1000, prefetchable: false };
        bars[1] = BarKind::Memory32 { size: 0x1000, prefetchable: false }; // wrong
        let _ = ConfigSpace::new(bars);
    }

    #[test]
    fn narrow_writes_at_a_sub_dword_offset_only_touch_their_own_byte() {
        let mut bars = [BarKind::None; BAR_COUNT];
        bars[0] = BarKind::Memory32 { size: 0x1000, prefetchable: false };
        let mut cs = ConfigSpace::new(bars);
        cs.write(BAR0_OFFSET as u8, 4, 0xFFFF_FFFF);
        let full = cs.read(BAR0_OFFSET as u8, 4);
        // A single byte write at offset+2 must only affect that byte's
        // bits of the already-set BAR, not clobber the whole dword.
        cs.write((BAR0_OFFSET + 2) as u8, 1, 0x00);
        let after = cs.read(BAR0_OFFSET as u8, 4);
        assert_eq!(after, full & !0x00FF_0000);
    }

    #[test]
    fn command_register_enable_bits_are_writable_and_read_live() {
        let mut cs = ConfigSpace::new([BarKind::None; BAR_COUNT]);
        assert_eq!(cs.decode_enabled(), DecodeEnable { io: false, memory: false });
        cs.write(COMMAND_OFFSET as u8, 2, 0b011);
        assert_eq!(cs.decode_enabled(), DecodeEnable { io: true, memory: true });
        cs.write(COMMAND_OFFSET as u8, 2, 0b000);
        assert_eq!(cs.decode_enabled(), DecodeEnable { io: false, memory: false });
    }

    #[test]
    fn write_effect_reports_decode_enable_and_bar_changes_independently() {
        let mut bars = [BarKind::None; BAR_COUNT];
        bars[0] = BarKind::Memory32 { size: 0x1000, prefetchable: false };
        let mut cs = ConfigSpace::new(bars);

        let effect = cs.write(COMMAND_OFFSET as u8, 2, 0b10);
        assert!(effect.decode_enable_changed);
        assert!(!effect.bar_changed);

        let effect = cs.write(BAR0_OFFSET as u8, 4, 0xABCD_E000);
        assert!(!effect.decode_enable_changed);
        assert!(effect.bar_changed);

        let effect = cs.write(BAR0_OFFSET as u8, 4, 0xABCD_E000);
        assert!(!effect.bar_changed, "writing the same value again is not a change");
    }

    #[test]
    fn bar_relocation_order_always_maps_before_unmapping() {
        let actions = bar_relocation_order(0x1000, 0x1000, true, 0x2000, true);
        assert_eq!(actions, vec![
            RelocationAction::Map { base: 0x2000, size: 0x1000 },
            RelocationAction::Unmap { base: 0x1000, size: 0x1000 },
        ]);
    }

    #[test]
    fn bar_relocation_order_from_disabled_only_maps_nothing_to_unmap() {
        let actions = bar_relocation_order(0x1000, 0, false, 0x2000, true);
        assert_eq!(actions, vec![RelocationAction::Map { base: 0x2000, size: 0x1000 }]);
    }

    #[test]
    fn bar_relocation_order_to_disabled_only_unmaps_nothing_to_map() {
        let actions = bar_relocation_order(0x1000, 0x1000, true, 0x2000, false);
        assert_eq!(actions, vec![RelocationAction::Unmap { base: 0x1000, size: 0x1000 }]);
    }

    #[test]
    fn bar_relocation_order_is_empty_when_nothing_actually_changed() {
        let actions = bar_relocation_order(0x1000, 0x1000, true, 0x1000, true);
        assert_eq!(actions, Vec::new());
    }
}
