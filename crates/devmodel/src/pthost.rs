//! Hand a real PCI function to a guest: the half of [`crate::passthrough`]
//! that talks to Xen and to the device.

use crate::ioreq::{self, DecodedIoreq, IoreqType};
use crate::passthrough::{message_flags, msix_layout, place, Action, Bar, Function, CONFIG_LEN};
use crate::pciback::Pciback;
use crate::pciconfig;
use crate::server::Server;
use crate::sys;
use std::io::Error;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

const SYSFS: &str = "/sys/bus/pci";
const PAGE_SHIFT: u32 = 12;
const MSI_ENABLE: u16 = 1;
const MSIX_ENABLE: u16 = 1 << 15;
const MSIX_MASK_ALL: u16 = 1 << 14;

/// A PCI address: segment, bus, device, function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bdf(pub u16, pub u8, pub u8, pub u8);

impl std::str::FromStr for Bdf {
    type Err = String;
    fn from_str(s: &str) -> Result<Bdf, String> {
        let parse = || {
            let (rest, function) = s.rsplit_once('.')?;
            let mut p = rest.rsplit(':');
            let device = u8::from_str_radix(p.next()?, 16).ok().filter(|d| *d < 32)?;
            let bus = u8::from_str_radix(p.next()?, 16).ok()?;
            let segment = p.next().map_or(Some(0), |s| u16::from_str_radix(s, 16).ok())?;
            let function = function.parse().ok().filter(|f| *f < 8)?;
            p.next().is_none().then_some(Bdf(segment, bus, device, function))
        };
        parse().ok_or(format!("{s:?} is not a PCI address like 0000:00:02.1"))
    }
}

impl std::fmt::Display for Bdf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:04x}:{:02x}:{:02x}.{}", self.0, self.1, self.2, self.3)
    }
}

impl Bdf {
    fn devfn(self) -> u8 { self.2 << 3 | self.3 }
    fn segbus(self) -> u32 { u32::from(self.0) << 16 | u32::from(self.1) }
    fn machine(self) -> u32 { self.segbus() << 8 | u32::from(self.devfn()) }
}

fn write(path: impl AsRef<Path>, value: &str) -> Result<(), String> {
    let path = path.as_ref();
    std::fs::write(path, value).map_err(|e| format!("{}: {e}", path.display()))
}

/// Take the function away from its dom0 driver. xen-pciback resets it, and
/// tells Xen where its MSI-X table is.
fn give_to_pciback(bdf: Bdf) -> Result<(), String> {
    let dir = PathBuf::from(format!("{SYSFS}/devices/{bdf}"));
    let driver = || std::fs::read_link(dir.join("driver")).ok()
        .and_then(|p| Some(p.file_name()?.to_str()?.to_string()));
    if driver().as_deref() == Some("pciback") { return Ok(()); }
    write(dir.join("driver_override"), "pciback")?;
    if driver().is_some() { write(dir.join("driver/unbind"), &bdf.to_string())?; }
    write(format!("{SYSFS}/drivers/pciback/new_slot"), &bdf.to_string())?;
    write(format!("{SYSFS}/drivers_probe"), &bdf.to_string())?;
    match driver() {
        Some(d) if d == "pciback" => Ok(()),
        d => Err(format!("{bdf} is with {d:?}, not pciback")),
    }
}

/// `resource` in sysfs: one "start end flags" line per BAR. I/O ports are
/// left out: nothing we pass through needs them.
fn parse_resources(text: &str) -> Vec<Bar> {
    const MEM: u64 = 0x200;
    const PREFETCH: u64 = 0x2000;
    const MEM_64: u64 = 0x10_0000;
    text.lines().take(6).enumerate().filter_map(|(index, l)| {
        let mut n = l.split_whitespace().map(|v| u64::from_str_radix(v.trim_start_matches("0x"), 16).unwrap_or(0));
        let (start, end, flags) = (n.next()?, n.next()?, n.next()?);
        (start != 0 && flags & MEM != 0).then_some(Bar {
            index, host: start, size: end - start + 1, guest: 0,
            is_64bit: flags & MEM_64 != 0, prefetchable: flags & PREFETCH != 0,
        })
    }).collect()
}

/// The registers that share a page with the MSI-X table.
struct Window { base: *mut u8, len: usize }

impl Window {
    fn open(path: &Path, offset: u64, len: u64) -> std::io::Result<Window> {
        use std::os::fd::AsRawFd;
        let f = std::fs::OpenOptions::new().read(true).open(path)?;
        // Read-only: Xen lets nobody else write to these pages.
        // SAFETY: a new shared mapping of a device's registers.
        let p = unsafe {
            libc::mmap(std::ptr::null_mut(), len as usize, libc::PROT_READ, libc::MAP_SHARED, f.as_raw_fd(), offset as libc::off_t)
        };
        if p == libc::MAP_FAILED { return Err(Error::last_os_error()); }
        Ok(Window { base: p.cast(), len: len as usize })
    }

    fn read(&self, at: u64, size: u32) -> Option<u64> {
        let at = usize::try_from(at).ok().filter(|a| a % size as usize == 0 && a + size as usize <= self.len)?;
        // SAFETY: aligned and inside the mapping.
        unsafe {
            let p = self.base.add(at);
            Some(match size {
                1 => u64::from(p.read_volatile()),
                2 => u64::from(p.cast::<u16>().read_volatile()),
                4 => u64::from(p.cast::<u32>().read_volatile()),
                8 => p.cast::<u64>().read_volatile(),
                _ => return None,
            })
        }
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        // SAFETY: our own mapping.
        unsafe { libc::munmap(self.base.cast(), self.len) };
    }
}

/// Its configuration space. Reads go through sysfs; the kernel allows those
/// even when it is locked down (Secure Boot), but not writes.
struct Config { file: std::fs::File, writes: Pciback }

impl Config {
    fn change16(&self, at: u16, set: u16, clear: u16) -> Result<(), String> {
        let mut b = [0u8; 2];
        self.file.read_exact_at(&mut b, at.into()).map_err(|e| e.to_string())?;
        let old = u16::from_le_bytes(b);
        let new = old & !clear | set;
        if new == old { return Ok(()); }
        self.writes.config_write(at, 2, new.into())
    }
}

/// A real function attached to a guest.
pub struct Passed {
    server: Server,
    bdf: Bdf,
    function: Function,
    config: Config,
    msi_cap: Option<usize>,
    msix_cap: Option<usize>,
    /// Physical address of the BAR that holds the MSI-X table.
    table_base: u64,
    window: Option<Window>,
    slot: u8,
    /// Xen's interrupt number per vector, and what it was last bound as.
    irqs: std::collections::BTreeMap<usize, (i32, Option<(u32, u32)>)>,
}

/// Hand `bdf` to `domid`, as PCI function 00:`slot`.0. See
/// [`Server::attach`] for when to call this. The guest must have been created
/// with an IOMMU context, which libxl calls `passthrough=1`.
pub fn attach(domid: u32, bdf: Bdf, slot: u8, log: &mut dyn FnMut(&str)) -> Result<Passed, String> {
    if !(2..=6).contains(&slot) { return Err(format!("slot {slot} is not one of 2 to 6")); }
    give_to_pciback(bdf)?;
    let dir = PathBuf::from(format!("{SYSFS}/devices/{bdf}"));
    // What the last guest left in it is not the next one's to read. Not every
    // device can do this by itself.
    match dir.join("reset") {
        r if !r.exists() => log(&format!("passthrough: {bdf} has no reset of its own")),
        r => if let Err(e) = write(r, "1") { log(&format!("passthrough: {bdf} was not reset: {e}")); }
    }
    let read = |f: &str| std::fs::read_to_string(dir.join(f)).map_err(|e| format!("{bdf} {f}: {e}"));

    write(format!("{SYSFS}/drivers/pciback/allow_interrupt_control"), &bdf.to_string())?;
    let config = Config {
        file: std::fs::File::open(dir.join("config")).map_err(|e| format!("{bdf} config: {e}"))?,
        writes: Pciback::connect(bdf, slot)?,
    };
    let mut real = [0u8; CONFIG_LEN];
    config.file.read_exact_at(&mut real, 0).map_err(|e| format!("{bdf} config: {e}"))?;
    for (at, f) in [(0, "vendor"), (2, "device"), (0x2c, "subsystem_vendor"), (0x2e, "subsystem_device")] {
        let v = u16::from_str_radix(read(f)?.trim().trim_start_matches("0x"), 16).map_err(|e| format!("{bdf} {f}: {e}"))?;
        real[at..at + 2].copy_from_slice(&v.to_le_bytes());
    }
    let mut bars = parse_resources(&read("resource")?);
    place(&mut bars, slot, u64::from(sys::HVM_BELOW_4G_MMIO_START)).map_err(|e| format!("{bdf}: {e}"))?;
    let function = Function::new(&real, bars.clone()).map_err(|e| format!("{bdf}: {e}"))?;
    let msix = msix_layout(&real);
    let table_base = msix.and_then(|m| bars.iter().find(|b| b.index == m.bar)).map_or(0, |b| b.host);
    let window = msix.and_then(|m| {
        let (offset, len) = m.pages();
        Window::open(&dir.join(format!("resource{}", m.bar)), offset, len)
            .map_err(|e| log(&format!("{bdf}: registers next to its MSI-X table are not readable: {e}"))).ok()
    });
    let (msi_cap, msix_cap) = function.interrupt_caps();
    let trapped: Vec<_> = function.trapped().into_iter().collect();
    let server = Server::attach(domid, slot, &trapped, "passthrough", log)?;
    let xch = server.handles.xch;
    let check = |what: &str, rc: i32| if rc == 0 { Ok(()) } else {
        Err(format!("{bdf}: {what}: {}", Error::last_os_error()))
    };
    // SAFETY (all of these): a live handle and plain numbers.
    unsafe {
        check("give it to the guest's IOMMU context", sys::xc_assign_device(xch, domid, bdf.machine(), 1))?;
        for b in &bars {
            let (mfn, n) = (b.host >> PAGE_SHIFT, b.size >> PAGE_SHIFT);
            check("allow its registers", sys::xc_domain_iomem_permission(xch, domid, mfn, n, 1))?;
            map_direct(xch, domid, b, function.trapped(), true).map_err(|e| format!("{bdf}: {e}"))?;
            log(&format!("passthrough: {bdf} BAR {}: {} KiB at {:#x}", b.index, b.size >> 10, b.guest));
        }
    }
    let p = Passed {
        bdf, slot, table_base, window, config, irqs: Default::default(),
        msi_cap, msix_cap, function, server,
    };
    // Its registers must answer before the guest looks; a virtual function's
    // always do.
    p.config.change16(4, 1 << 1, 0).map_err(|e| format!("{bdf}: {e}"))?;
    log(&format!("passthrough: {bdf} attached to domain {domid} at PCI 00:{slot:02x}.0"));
    Ok(p)
}

/// Let the guest reach what it may of this BAR without us, or no more.
fn map_direct(xch: *mut sys::xc_interface, domid: u32, b: &Bar, trapped: Option<(u64, u64)>, on: bool) -> Result<(), String> {
    for (start, len) in direct_parts(b, trapped) {
        // SAFETY: a live handle and plain numbers.
        let rc = unsafe {
            sys::xc_domain_memory_mapping(xch, domid, (b.guest + start) >> PAGE_SHIFT, (b.host + start) >> PAGE_SHIFT, len >> PAGE_SHIFT, u32::from(on))
        };
        if rc != 0 { return Err(format!("its registers at {:#x}: {}", b.guest + start, Error::last_os_error())); }
    }
    Ok(())
}

/// The parts of a BAR the guest may touch without us, as (offset, size).
fn direct_parts(b: &Bar, trapped: Option<(u64, u64)>) -> Vec<(u64, u64)> {
    let Some((at, len)) = trapped.filter(|(at, _)| (b.guest..b.guest + b.size).contains(at)) else {
        return vec![(0, b.size)];
    };
    let start = at - b.guest;
    [(0, start), (start + len, b.size - start - len)].into_iter().filter(|(_, n)| *n > 0).collect()
}

impl Passed {
    pub fn run(mut self, quit: impl Fn() -> bool, log: impl Fn(&str)) -> Result<(), String> {
        let mut bridge = pciconfig::host_bridge_function();
        let (server, slot) = (&self.server, self.slot);
        let (function, window) = (&mut self.function, &self.window);
        let mut device = Device {
            server, xch: server.handles.xch, domid: server.domid, bdf: self.bdf, config: &self.config,
            msi_cap: self.msi_cap, msix_cap: self.msix_cap, table_base: self.table_base, irqs: &mut self.irqs, log: &log,
        };
        let result = server.serve(quit, &log, |d, is_ca, lane, latch| {
            respond(d, is_ca, lane, latch, slot, &mut bridge, function, window.as_ref(), &mut |a| device.act(a))
        });
        // Quiet before anybody else gets it.
        device.act(Action::UnbindAll);
        device.act(Action::BusMaster(false));
        // Xen does the rest itself when the guest is destroyed. A guest that
        // goes on must lose it.
        if server.handles.is_alive(server.domid) {
            for b in self.function.bars() {
                if let Err(e) = map_direct(server.handles.xch, server.domid, b, self.function.trapped(), false) { log(&format!("passthrough: {}: {e}", self.bdf)); }
                // SAFETY: a live handle and plain numbers, here and below.
                unsafe { sys::xc_domain_iomem_permission(server.handles.xch, server.domid, b.host >> PAGE_SHIFT, b.size >> PAGE_SHIFT, 0) };
            }
            let rc = unsafe { sys::xc_deassign_device(server.handles.xch, server.domid, self.bdf.machine()) };
            if rc != 0 { return Err(format!("{}: take it back: {}", self.bdf, Error::last_os_error())); }
            log(&format!("passthrough: {} is back", self.bdf));
        }
        result
    }
}

#[allow(clippy::too_many_arguments)] // one access and everything it can touch
fn respond(
    d: &DecodedIoreq, is_config_address: bool, lane: u32, latch: u32,
    slot: u8, bridge: &mut pciconfig::PciFunction, f: &mut Function, window: Option<&Window>, act: &mut dyn FnMut(Action),
) -> u64 {
    let ones = ioreq::all_ones_response(d.size);
    let actions = match d.ty {
        IoreqType::PciConfig => {
            let a = ioreq::decode_pci_config_addr(d.addr);
            match (a.segment, a.bus, a.device, a.function) {
                (0, 0, 0, 0) if d.dir => return u64::from(bridge.config.read(a.offset as u8, d.size)),
                (0, 0, s, 0) if s == slot && d.dir => return u64::from(f.config_read(a.offset as usize, d.size)),
                (0, 0, s, 0) if s == slot => f.config_write(a.offset as usize, d.size, d.data as u32),
                _ => return if d.dir { ones } else { d.data },
            }
        }
        IoreqType::Copy => {
            let Some(at) = f.trapped().and_then(|(base, len)| d.addr.checked_sub(base).filter(|a| *a < len)) else {
                return if d.dir { ones } else { d.data };
            };
            if d.dir {
                return f.table_read(at, d.size).or_else(|| window?.read(at, d.size)).unwrap_or(ones);
            }
            f.table_write(at, d.size, d.data).unwrap_or_default()
        }
        _ if d.dir && is_config_address => return ioreq::read_lane(latch, lane, d.size),
        _ if d.dir => return ones,
        _ => return d.data,
    };
    for a in actions { act(a); }
    d.data
}

struct Device<'a> {
    server: &'a Server,
    xch: *mut sys::xc_interface,
    domid: u32,
    bdf: Bdf,
    config: &'a Config,
    msi_cap: Option<usize>,
    msix_cap: Option<usize>,
    table_base: u64,
    irqs: &'a mut std::collections::BTreeMap<usize, (i32, Option<(u32, u32)>)>,
    log: &'a dyn Fn(&str),
}

impl Device<'_> {
    fn act(&mut self, a: Action) {
        let r = match a {
            Action::BusMaster(on) => {
                let bit = 1 << 2;
                self.config.change16(4, if on { bit } else { 0 }, if on { 0 } else { bit })
            }
            Action::Bind { msix, vector, address, data } => self.bind(msix, vector, address, data),
            Action::UnbindAll => self.unbind_all(),
            Action::Unmap(b, ours) => self.map(&b, ours, false),
            Action::Map(b, ours) => {
                (self.log)(&format!("passthrough: {}: the guest moved BAR {} to {:#x}", self.bdf, b.index, b.guest));
                self.map(&b, ours, true)
            }
        };
        if let Err(e) = r { (self.log)(&format!("passthrough: {}: {a:x?}: {e}", self.bdf)); }
    }

    fn map(&self, b: &Bar, ours: Option<(u64, u64)>, on: bool) -> Result<(), String> {
        let ours = ours.map(|(at, len)| (b.guest + at, len));
        if let Some((at, len)) = ours { self.server.change_range(at, len, on)?; }
        map_direct(self.xch, self.domid, b, ours, on)
    }

    fn bind(&mut self, is_msix: bool, vector: usize, address: u64, data: u32) -> Result<(), String> {
        let last = |what: &str| format!("{what}: {}", Error::last_os_error());
        let (gvec, flags) = message_flags(address, data);
        let irq = match self.irqs.get(&vector) {
            Some((irq, _)) => *irq,
            None => {
                let mut irq = -1;
                // SAFETY: a live handle and a valid out-pointer.
                let rc = unsafe {
                    sys::xc_physdev_map_pirq_msi(self.xch, self.domid, -1, &mut irq, i32::from(self.bdf.devfn()),
                        self.bdf.segbus() as i32, vector as i32, if is_msix { self.table_base } else { 0 })
                };
                if rc != 0 { return Err(last("get an interrupt")); }
                self.irqs.insert(vector, (irq, None));
                irq
            }
        };
        // SAFETY: a live handle and plain numbers.
        let rc = unsafe {
            sys::xc_domain_update_msi_irq(self.xch, self.domid, gvec, irq as u32, flags | sys::XEN_DOMCTL_VMSI_X86_UNMASKED, 0)
        };
        if rc != 0 { return Err(last("route it")); }
        if self.irqs.values().all(|(_, b)| b.is_none()) {
            (self.log)(&format!("passthrough: {}: the guest's driver has turned on {}", self.bdf, if is_msix { "MSI-X" } else { "MSI" }));
        }
        self.irqs.insert(vector, (irq, Some((gvec, flags))));
        let (cap, set, clear) = if is_msix { (self.msix_cap, MSIX_ENABLE, MSIX_MASK_ALL) } else { (self.msi_cap, MSI_ENABLE, 0) };
        self.config.change16(cap.unwrap_or(0) as u16 + 2, set, clear).map_err(|e| format!("turn it on: {e}"))
    }

    fn unbind_all(&mut self) -> Result<(), String> {
        for (cap, bit) in [(self.msix_cap, MSIX_ENABLE), (self.msi_cap, MSI_ENABLE)] {
            if let Some(c) = cap { let _ = self.config.change16(c as u16 + 2, 0, bit); }
        }
        for (_, (irq, bound)) in std::mem::take(self.irqs) {
            // SAFETY: a live handle and plain numbers. These fail once the
            // guest is gone, when there is nothing left to undo.
            unsafe {
                if let Some((gvec, flags)) = bound {
                    sys::xc_domain_unbind_msi_irq(self.xch, self.domid, gvec, irq as u32, flags);
                }
                sys::xc_physdev_unmap_pirq(self.xch, self.domid, irq);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        assert_eq!("0000:00:02.1".parse(), Ok(Bdf(0, 0, 2, 1)));
        assert_eq!("3b:1f.7".parse::<Bdf>().map(|b| (b.to_string(), b.machine())), Ok(("0000:3b:1f.7".into(), 0x3bff)));
        for bad in ["", "00:02", "00:20.0", "00:02.8", "1:0000:00:02.0", "zz:02.0"] {
            assert!(bad.parse::<Bdf>().is_err(), "{bad}");
        }
    }

    #[test]
    fn resources() {
        let bars = parse_resources("0x0000006004000000 0x0000006004ffffff 0x0000000000140204\n\
            0x0 0x0 0x0\n0x0000004000000000 0x000000400fffffff 0x000000000014220c\n0x0 0x0 0x0\n\
            0x0000000000003000 0x000000000000303f 0x0000000000040101\n0x0 0x0 0x0\n0xc0000 0xdffff 0x212\n");
        assert_eq!(bars.iter().map(|b| (b.index, b.size >> 20, b.is_64bit, b.prefetchable)).collect::<Vec<_>>(),
            [(0, 16, true, false), (2, 256, true, true)]);
    }

    #[test]
    fn the_msix_table_is_never_mapped() {
        let b = Bar { index: 3, host: 0x10000, size: 0x4000, is_64bit: false, prefetchable: false, guest: 0xf200_0000 };
        assert_eq!(direct_parts(&b, None), [(0, 0x4000)]);
        assert_eq!(direct_parts(&b, Some((0xf200_1000, 0x1000))), [(0, 0x1000), (0x2000, 0x2000)]);
        assert_eq!(direct_parts(&b, Some((0xf200_0000, 0x4000))), []);
        assert_eq!(direct_parts(&b, Some((0xf300_0000, 0x1000))), [(0, 0x4000)]);
    }
}
