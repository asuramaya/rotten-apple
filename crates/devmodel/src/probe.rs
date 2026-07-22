//! The unsafe FFI shell — E1's actual ioreq-server sequence (msg 1165).
//! Most of what's here is orchestration against a live domain and stays
//! untested per Ra XXXII's own original instruction — a fake dom0/Xen
//! handle would just assert that a mock agrees with itself. The one
//! exception is [`UncompletedIoreq`]: its completion/Drop-fallback logic
//! only ever touches a raw `*mut sys::ioreq`, and `complete_slot`
//! doesn't care whether that pointer came from a real mapped page or a
//! plain heap allocation — so its tests exercise the REAL completion
//! code path against a fake slot, not a rewritten mock of it (see
//! `uncompleted_ioreq_tests`).
//!
//! Structure: three RAII guards (`Handles`, `IoreqServer`, `MappedPage`)
//! so a failure at any step — including a Ctrl-C mid-event-loop — unwinds
//! through normal `Drop`, in the reverse order they were acquired.
//! Nothing here calls `std::process::exit`; the signal handler only sets
//! a flag, and `main` lets the stack unwind so every guard's `Drop` runs
//! ("clean teardown on SIGINT/SIGTERM... a leaked ioreq server on a live
//! domain is a mess I do not want to debug later" — msg 1165).

use crate::ioreq::{self, DecodedIoreq, RawIoreqFields};
use crate::sys;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};

/// Set by the SIGINT/SIGTERM handler — async-signal-safe (one atomic
/// store, nothing else). The event loop polls this every wakeup instead
/// of blocking forever on a single evtchn fd, so a Ctrl-C is noticed
/// within one poll timeout, not only on the next hypervisor event.
static SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "C" fn on_shutdown_signal(_sig: std::os::raw::c_int) {
    SHUTDOWN.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    unsafe {
        libc::signal(libc::SIGINT, on_shutdown_signal as *const () as usize);
        libc::signal(libc::SIGTERM, on_shutdown_signal as *const () as usize);
    }
}

/// `errno` as of the last failing libc/Xen call, rendered the way this
/// codebase renders every other syscall failure (see submit.rs / key_
/// bridge.rs) — `strerror`-shaped, not a bare number.
fn last_os_error() -> std::io::Error {
    std::io::Error::last_os_error()
}

/// The three library handles E1 needs, RAII-closed in Drop. `xch` (libxc)
/// is optional in principle — it exists only to read the domain's vcpu
/// count — but E1 cannot proceed without it, so failure to open it is
/// fatal same as the other two.
struct Handles {
    dmod: *mut sys::xendevicemodel_handle,
    fmem: *mut sys::xenforeignmemory_handle,
    xce: *mut sys::xenevtchn_handle,
    xch: *mut sys::xc_interface,
}

impl Handles {
    fn open() -> Result<Self, String> {
        // SAFETY: logger=NULL is explicitly sanctioned (msg 1165: "logger
        // may be NULL") — none of these three return anything beyond a
        // plain errno on failure, unlike libxl's opaque-error-via-logger-
        // only pattern (see backend-xen/src/ctx.rs), so nothing is lost
        // by skipping the xtl logger dance here.
        let dmod = unsafe { sys::xendevicemodel_open(ptr::null_mut(), 0) };
        if dmod.is_null() {
            return Err(format!("xendevicemodel_open: {}", last_os_error()));
        }
        let fmem = unsafe { sys::xenforeignmemory_open(ptr::null_mut(), 0) };
        if fmem.is_null() {
            let e = format!("xenforeignmemory_open: {}", last_os_error());
            unsafe { sys::xendevicemodel_close(dmod) };
            return Err(e);
        }
        let xce = unsafe { sys::xenevtchn_open(ptr::null_mut(), 0) };
        if xce.is_null() {
            let e = format!("xenevtchn_open: {}", last_os_error());
            unsafe {
                sys::xenforeignmemory_close(fmem);
                sys::xendevicemodel_close(dmod);
            }
            return Err(e);
        }
        let xch = unsafe { sys::xc_interface_open(ptr::null_mut(), ptr::null_mut(), 0) };
        if xch.is_null() {
            let e = format!("xc_interface_open: {}", last_os_error());
            unsafe {
                sys::xenevtchn_close(xce);
                sys::xenforeignmemory_close(fmem);
                sys::xendevicemodel_close(dmod);
            }
            return Err(e);
        }
        Ok(Self { dmod, fmem, xce, xch })
    }

    /// `max_vcpu_id` for `domid` — the highest vcpu index the ioreq page
    /// holds a slot for. Fails loudly if the domain doesn't exist: this
    /// IS the "safe to run when the domid does not exist" requirement —
    /// it's the very first domain-specific call E1 makes.
    fn max_vcpu_id(&self, domid: u32) -> Result<u32, String> {
        let mut info: sys::xc_domaininfo_t = unsafe { std::mem::zeroed() };
        let rc = unsafe { sys::xc_domain_getinfo_single(self.xch, domid, &mut info) };
        if rc != 0 {
            return Err(format!(
                "xc_domain_getinfo_single(domid={domid}): {} — does that domain exist?",
                last_os_error()
            ));
        }
        Ok(info.max_vcpu_id)
    }
}

impl Drop for Handles {
    fn drop(&mut self) {
        // SAFETY: each handle was either never opened (fn returned Err
        // before reaching here, guard never constructed) or opened
        // successfully above — every close below is on a live handle.
        unsafe {
            sys::xc_interface_close(self.xch);
            sys::xenevtchn_close(self.xce);
            sys::xenforeignmemory_close(self.fmem);
            sys::xendevicemodel_close(self.dmod);
        }
    }
}

/// The created ioreq server — Drop disables it and destroys it, in that
/// order, so dom0 never leaves an enabled-but-being-torn-down server
/// dangling (msg 1165: "a leaked ioreq server on a live domain is a mess
/// I do not want to debug later").
struct IoreqServer<'a> {
    handles: &'a Handles,
    domid: u32,
    id: sys::ioservid_t,
    enabled: bool,
}

impl<'a> IoreqServer<'a> {
    /// The one call msg 1165 singles out: "if THIS fails, my source read
    /// was wrong. Stop, report, do not work around it." No retry, no
    /// fallback — the caller surfaces this verbatim.
    fn create(handles: &'a Handles, domid: u32) -> Result<Self, String> {
        let mut id: sys::ioservid_t = 0;
        let rc = unsafe {
            sys::xendevicemodel_create_ioreq_server(
                handles.dmod,
                domid as sys::domid_t,
                sys::HVM_IOREQSRV_BUFIOREQ_OFF as std::os::raw::c_int,
                &mut id,
            )
        };
        if rc != 0 {
            return Err(format!(
                "xendevicemodel_create_ioreq_server: {} — the plan's §2.5 source \
                 read said this cannot fail for a PVH domain. It did. Stop here; \
                 this is the finding, not a bug to work around.",
                last_os_error()
            ));
        }
        Ok(Self { handles, domid, id, enabled: false })
    }

    fn info(&self) -> Result<(sys::xen_pfn_t, sys::evtchn_port_t), String> {
        let mut ioreq_gfn: sys::xen_pfn_t = 0;
        // bufioreq_gfn/port: NULL — we requested BUFIOREQ_OFF at create()
        // time, so there is nothing meaningful to read here (header docs:
        // "May be NULL if not required").
        let rc = unsafe {
            sys::xendevicemodel_get_ioreq_server_info(
                self.handles.dmod,
                self.domid as sys::domid_t,
                self.id,
                &mut ioreq_gfn,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if rc != 0 {
            return Err(format!("xendevicemodel_get_ioreq_server_info: {}", last_os_error()));
        }
        Ok((ioreq_gfn, 0))
    }

    fn map_port_range(&self, start: u16, end: u16) -> Result<(), String> {
        let rc = unsafe {
            sys::xendevicemodel_map_io_range_to_ioreq_server(
                self.handles.dmod,
                self.domid as sys::domid_t,
                self.id,
                sys::XEN_DMOP_IO_RANGE_PORT as std::os::raw::c_int,
                u64::from(start),
                u64::from(end),
            )
        };
        if rc != 0 {
            return Err(format!(
                "xendevicemodel_map_io_range_to_ioreq_server(0x{start:X}..=0x{end:X}): {}",
                last_os_error()
            ));
        }
        Ok(())
    }

    fn enable(&mut self) -> Result<(), String> {
        let rc = unsafe {
            sys::xendevicemodel_set_ioreq_server_state(
                self.handles.dmod,
                self.domid as sys::domid_t,
                self.id,
                1,
            )
        };
        if rc != 0 {
            return Err(format!("xendevicemodel_set_ioreq_server_state(1): {}", last_os_error()));
        }
        self.enabled = true;
        Ok(())
    }
}

impl Drop for IoreqServer<'_> {
    fn drop(&mut self) {
        // SAFETY: self.id came from a successful create_ioreq_server;
        // disabling an already-disabled server or destroying it after is
        // documented as safe (the state calls are idempotent no-ops on
        // repeat), and self.handles outlives self (borrowed, not owned).
        if self.enabled {
            unsafe {
                sys::xendevicemodel_set_ioreq_server_state(
                    self.handles.dmod,
                    self.domid as sys::domid_t,
                    self.id,
                    0,
                );
            }
        }
        unsafe {
            sys::xendevicemodel_destroy_ioreq_server(
                self.handles.dmod,
                self.domid as sys::domid_t,
                self.id,
            );
        }
    }
}

/// The foreign-mapped ioreq page. `shared_iopage.vcpu_ioreq` is declared
/// `[ioreq; 1]` in the public header, but the mapped page actually holds
/// one `struct ioreq` per vcpu slot back to back — the `[1]` is a
/// flexible-array-in-disguise (every C device model, including QEMU,
/// indexes past its nominal bound the same way). Going through bindgen's
/// fixed-size-1 array type for `vcpu > 0` would be Rust-UB (out-of-bounds
/// on a `[T; 1]`), so this type exposes ONLY raw-pointer slot access —
/// nothing here ever indexes the bindgen array field directly.
struct MappedPage {
    fmem: *mut sys::xenforeignmemory_handle,
    addr: *mut std::os::raw::c_void,
}

impl MappedPage {
    fn map(handles: &Handles, domid: u32, gfn: sys::xen_pfn_t) -> Result<Self, String> {
        let gfns = [gfn];
        let mut err = [0i32; 1];
        let addr = unsafe {
            sys::xenforeignmemory_map(
                handles.fmem,
                domid,
                libc::PROT_READ | libc::PROT_WRITE,
                1,
                gfns.as_ptr(),
                err.as_mut_ptr(),
            )
        };
        if addr.is_null() {
            return Err(format!("xenforeignmemory_map(gfn=0x{gfn:x}): {}", last_os_error()));
        }
        Ok(Self { fmem: handles.fmem, addr })
    }

    /// Raw pointer to vcpu `i`'s `struct ioreq` slot — see the type doc
    /// for why this is pointer arithmetic and not `[i]` on the bindgen
    /// field. `shared_iopage` has exactly one field (`vcpu_ioreq`) at
    /// offset 0, so the page's base address IS `&vcpu_ioreq[0]`.
    fn slot(&self, vcpu: u32) -> *mut sys::ioreq {
        (self.addr as *mut sys::ioreq).wrapping_add(vcpu as usize)
    }
}

impl Drop for MappedPage {
    fn drop(&mut self) {
        // SAFETY: self.addr came from a successful xenforeignmemory_map
        // of exactly 1 page against self.fmem, which outlives this call.
        unsafe {
            sys::xenforeignmemory_unmap(self.fmem, self.addr, 1);
        }
    }
}

/// A snapshot of one vcpu's ioreq slot, taken with `read_volatile` — the
/// hypervisor may rewrite this memory between our reads, and an ordinary
/// load would let the compiler assume otherwise.
fn read_slot(ptr: *mut sys::ioreq) -> RawIoreqFields {
    // SAFETY: ptr is a valid, live `struct ioreq` slot for the lifetime
    // of the enclosing MappedPage; read_volatile matches how every other
    // ioreq-consuming device model treats this shared page (never a
    // plain load — the far side writes to it asynchronously).
    let snapshot = unsafe { ptr::read_volatile(ptr) };
    RawIoreqFields {
        addr: snapshot.addr,
        data: snapshot.data,
        count: snapshot.count,
        size: snapshot.size,
        vp_eport: snapshot.vp_eport,
        state: snapshot.state(),
        data_is_ptr: snapshot.data_is_ptr(),
        dir: snapshot.dir(),
        df: snapshot.df(),
        type_: snapshot.type_,
    }
}

/// Write `data` and flip `state` to STATE_IORESP_READY — the completion
/// half of msg 1165 step 8. Two separate VOLATILE writes, data first,
/// with a release fence between: the guest/hypervisor only consumes
/// `data` once it observes `state == STATE_IORESP_READY`, so ordering
/// (not just eventual visibility) matters, same convention every other
/// ioreq-consuming device model uses (QEMU's xen-hvm.c: write data,
/// `xen_wmb()`, then write state).
///
/// Both writes go through `ptr::write_volatile`, NOT a plain `(*ptr).x =
/// v` field assignment — this page is genuinely externally-observed
/// shared memory, and a plain store through a raw pointer is not
/// formally guaranteed to survive optimization or reordering the way
/// `read_slot`'s `read_volatile` already assumed on the read side. The
/// state write reconstructs the whole bitfield byte from `decoded`'s
/// already-captured flag bits (`data_is_ptr`/`dir`/`df`) rather than a
/// read-modify-write against the live page — we are the only party that
/// ever advances `state` forward, so there is nothing to merge with.
fn complete_slot(ptr: *mut sys::ioreq, decoded: &DecodedIoreq, data: u64) {
    unsafe {
        ptr::write_volatile(ptr::addr_of_mut!((*ptr).data), data);
        std::sync::atomic::fence(Ordering::Release);
        let bitfield = sys::ioreq::new_bitfield_1(
            sys::STATE_IORESP_READY as u8,
            decoded.data_is_ptr as u8,
            decoded.dir as u8,
            decoded.df as u8,
            0,
        );
        ptr::write_volatile(ptr::addr_of_mut!((*ptr)._bitfield_1), bitfield);
    }
}

/// Ownership token for ONE ioreq slot's obligation to be completed
/// EXACTLY once — Ra XXXII's R3/R4 (msg 1172) made this a type-level
/// requirement, not a runtime convention: `ioreq_t` carries no nonce or
/// sequence number, and Xen's only integrity check (`state < prev_state`
/// → `domain_crash`) lives INSIDE `wait_for_io`'s loop, so a duplicate
/// completion could be silently accepted as the answer to a DIFFERENT,
/// LATER request — no crash, no log. `complete()` consumes `self`, so
/// Rust's own move semantics make a double-completion a COMPILE ERROR
/// ("use of moved value"), not a bug to avoid by convention.
///
/// `Drop` is the SECOND, independent enforcement: if `complete()` is
/// never called (an early `continue`, a panic that unwinds past this
/// value before reaching it, any future bug), dropping this value still
/// writes a safe fallback completion — the same R1 invariant
/// (`safety::sentinel_response`) applied at the type's boundary instead
/// of only at one call site. The two mechanisms are deliberately
/// redundant: `safety::dispatch_with_panic_safety` catches a panic
/// inside a specific handler call and lets the loop continue; this
/// `Drop` catches EVERYTHING else, including panics nobody thought to
/// wrap and forgotten completions.
struct UncompletedIoreq {
    slot: *mut sys::ioreq,
    decoded: DecodedIoreq,
    completed: bool,
}

impl UncompletedIoreq {
    /// # Safety
    /// `slot` must point at a live `struct ioreq` for at least the
    /// lifetime of this value, and `decoded` must be `read_slot(slot)`'s
    /// own output (or an equivalent snapshot) — `complete()`/`Drop` both
    /// trust `decoded`'s flag bits when reconstructing the state
    /// bitfield (see `complete_slot`'s own doc).
    unsafe fn new(slot: *mut sys::ioreq, decoded: DecodedIoreq) -> Self {
        Self { slot, decoded, completed: false }
    }

    /// Complete this ioreq with `response`, consuming the obligation.
    /// Always writes `STATE_IORESP_READY` — NEVER `STATE_IOREQ_NONE` as
    /// a "done" shortcut (Ra XXXII, R3/R4: that shortcut is a silent-
    /// corruption trapdoor, not just a style preference — a READY->NONE
    /// jump satisfies `wait_for_io`'s loop exit condition BEFORE its
    /// monotonicity check runs, so `data` keeps its unset default and
    /// the guest silently receives all-ones with no crash and no log).
    fn complete(mut self, response: u64) {
        // Ra XXXII, msg 1176: `complete_slot` is pointer stores, so it
        // won't panic in practice — but IF anything fallible is ever
        // added inside it, `self.completed = true` MUST move to before
        // that call, not after. Ordering it after means a mid-panic here
        // leaves `completed` false, and Drop would then write a SECOND
        // completion on top of whatever the fallible step already
        // wrote. The Drop backstop is deliberately kept even with this
        // risk (better a possible double-write than a possible
        // zero-write) — just don't let this ordering rot silently if
        // `complete_slot` ever grows a reason to fail.
        complete_slot(self.slot, &self.decoded, response);
        self.completed = true;
    }
}

impl Drop for UncompletedIoreq {
    fn drop(&mut self) {
        if !self.completed {
            let response = crate::safety::sentinel_response(
                self.decoded.dir, self.decoded.size, self.decoded.data,
            );
            complete_slot(self.slot, &self.decoded, response);
        }
    }
}

pub struct RunConfig {
    pub domid: u32,
    pub log: Box<dyn FnMut(&str)>,
}

/// Run E1 end to end: open handles, create+configure the ioreq server,
/// map the page, bind one evtchn per vcpu, enable, then log ioreqs until
/// SIGINT/SIGTERM. Returns Ok(()) on a clean shutdown, Err(String) on any
/// setup failure (msg 1165's "which step failed if any").
///
/// **CONFIG_DATA (0xCFC-0xCFF) traffic in `devmodel.log` depends on CF8's
/// enable bit, and its ABSENCE is not automatically a negative result**
/// (Ra XXXII, msg 1169 then corrected in msg 1171, both read against Xen
/// RELEASE-4.20.0 source — `xen/arch/x86/hvm/ioreq.c`'s
/// `arch_ioreq_server_get_type_addr`): with the enable bit SET, a
/// 0xCFC-aligned access retypes to `XEN_DMOP_IO_RANGE_PCI` (SBDF-keyed)
/// and only reaches a device registered via `map_pcidev_to_ioreq_server`
/// (not done here — see `IoreqType::PciConfig`'s handling in
/// `format_ioreq`); with it CLEAR, the same access arrives as an
/// ordinary `IOREQ_TYPE_PIO` ioreq this registration DOES catch (see the
/// port-range comment below). So: CF8 traffic in the log always proves
/// Xen routes PVH PIO to an ioreq server (E1's actual claim). Silence on
/// CFC specifically while the guest is doing real device enumeration
/// (enable bit set) means "a bus with no registered devices," which is
/// the expected E1 result — it does NOT mean "Xen doesn't route for
/// PVH." But a CFC access WITH the enable bit clear WILL show up here,
/// and should.
pub fn run(mut cfg: RunConfig) -> Result<(), String> {
    install_signal_handlers();

    let handles = Handles::open()?;
    (cfg.log)("opened xendevicemodel/xenforeignmemory/xenevtchn/xenctrl handles");

    let max_vcpu_id = handles.max_vcpu_id(cfg.domid)?;
    (cfg.log)(&format!("domid {} has max_vcpu_id={max_vcpu_id}", cfg.domid));

    let mut server = IoreqServer::create(&handles, cfg.domid)?;
    (cfg.log)(&format!("created ioreq server id={}", server.id));

    let (ioreq_gfn, _) = server.info()?;
    (cfg.log)(&format!("ioreq_gfn=0x{ioreq_gfn:x}"));

    let page = MappedPage::map(&handles, cfg.domid, ioreq_gfn)?;
    (cfg.log)("mapped ioreq page");

    // Bind one evtchn per vcpu, reading each vp_eport out of the page we
    // just mapped (msg 1165 step 5) — collect (local_port, vcpu) so the
    // event loop can tell which slot to read when a port fires.
    let mut bound: Vec<(sys::evtchn_port_t, u32)> = Vec::new();
    for vcpu in 0..=max_vcpu_id {
        let raw = read_slot(page.slot(vcpu));
        let remote_port = raw.vp_eport as sys::evtchn_port_t;
        let local = unsafe { sys::xenevtchn_bind_interdomain(handles.xce, cfg.domid, remote_port) };
        if local < 0 {
            return Err(format!(
                "xenevtchn_bind_interdomain(vcpu={vcpu}, remote_port={remote_port}): {}",
                last_os_error()
            ));
        }
        (cfg.log)(&format!("vcpu {vcpu}: remote evtchn {remote_port} -> local port {local}"));
        bound.push((local as sys::evtchn_port_t, vcpu));
    }

    // The FULL 0xCF8..=0xCFF span, on purpose — this looks redundant with
    // (eventual) SBDF device registration and is NOT (Ra XXXII corrected
    // an overstatement of their own in msg 1171, after msg 1169's initial
    // read of xen/arch/x86/hvm/ioreq.c's arch_ioreq_server_get_type_addr):
    //
    //   CF8 enable bit SET   -> a 0xCFC-aligned access RETYPES to
    //                           XEN_DMOP_IO_RANGE_PCI (SBDF-keyed) —
    //                           only reachable via a device registered
    //                           through map_pcidev_to_ioreq_server.
    //   CF8 enable bit CLEAR -> that same access arrives as an ORDINARY
    //                           IOREQ_TYPE_PIO ioreq at the raw port —
    //                           THIS registration is what catches it.
    //
    // Both paths are real; do not "simplify" either one away. CONFIG_
    // ADDRESS itself (0xCF8-0xCFB) is plain PIO regardless of the enable
    // bit — Xen's hvm_access_cf8() snoops it but explicitly falls through
    // to "the catch all emulator" (us), which is why we answer it from
    // our own latch rather than all-ones (see run()'s doc).
    server.map_port_range(
        ioreq::CONF1_CONFIG_ADDRESS_PORT_START,
        ioreq::CONF1_CONFIG_DATA_PORT_END,
    )?;
    (cfg.log)(&format!(
        "registered PIO range 0x{:X}..=0x{:X} (CONFIG_ADDRESS always PIO; CONFIG_DATA \
         PIO only while CF8's enable bit is clear — otherwise it retypes to a PCI-range \
         ioreq this registration can't see, see run()'s doc)",
        ioreq::CONF1_CONFIG_ADDRESS_PORT_START,
        ioreq::CONF1_CONFIG_DATA_PORT_END,
    ));

    server.enable()?;
    (cfg.log)("ioreq server enabled — watching for conf1 traffic");

    let evtchn_fd = unsafe { sys::xenevtchn_fd(handles.xce) };
    if evtchn_fd < 0 {
        return Err(format!("xenevtchn_fd: {}", last_os_error()));
    }

    event_loop(&handles, &page, evtchn_fd, &bound, &mut cfg.log);

    (cfg.log)("shutting down — tearing down ioreq server and unmapping");
    Ok(())
    // `page`, `server`, `handles` drop here, in reverse declaration
    // order: page unmapped, server disabled+destroyed, handles closed.
}

/// Poll the evtchn fd with a timeout so `SHUTDOWN` gets noticed promptly
/// even with no traffic; on each pending port, decode+log+complete the
/// matching vcpu's slot. Not unit-tested (needs a live evtchn fd and a
/// real hypervisor-shared page) — see module doc.
fn event_loop(
    handles: &Handles,
    page: &MappedPage,
    evtchn_fd: std::os::raw::c_int,
    bound: &[(sys::evtchn_port_t, u32)],
    log: &mut dyn FnMut(&str),
) {
    let mut pfd = libc::pollfd { fd: evtchn_fd, events: libc::POLLIN, revents: 0 };
    // CONFIG_ADDRESS's real value, latched byte-lane-by-byte-lane on
    // every write to one of 0xCF8-0xCFB and played back on reads —
    // NOT all-ones (Ra XXXII, msg 1166, confirmed against Linux v6.17
    // source): Linux's `pci_check_type1()` self-test writes CONFIG_
    // ADDRESS then reads it back and requires an EXACT match before it
    // concludes conf1 PCI exists at all. Answering that read with
    // all-ones fails the self-test and Linux stops probing before ever
    // reaching CONFIG_DATA — silently turning a real "Xen routes ioreqs
    // fine" into an indistinguishable "nothing happened". Lane-aware
    // (not a whole-value assignment) because the guest-side `/dev/port`
    // poke (msg 1168) touches each of the 4 bytes with its OWN ioreq —
    // see ioreq::write_lane's doc. CONFIG_DATA (0xCFC-0xCFF) still
    // answers all-ones regardless of lane — a clean, conclusive E1
    // result, not a compromise.
    let mut cf8_latch: u32 = 0;
    while !SHUTDOWN.load(Ordering::SeqCst) {
        pfd.revents = 0;
        let n = unsafe { libc::poll(&mut pfd, 1, 500 /* ms */) };
        if n < 0 {
            let e = last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue; // a signal we don't handle (or handled between
                          // the flag check and poll()) — just recheck.
            }
            log(&format!("poll: {e} — stopping event loop"));
            return;
        }
        if n == 0 || pfd.revents & libc::POLLIN == 0 {
            continue; // timeout: nothing pending, go recheck SHUTDOWN.
        }

        let pending = unsafe { sys::xenevtchn_pending(handles.xce) };
        if pending < 0 {
            log(&format!("xenevtchn_pending: {} — stopping event loop", last_os_error()));
            return;
        }
        let pending = pending as sys::evtchn_port_t;
        let _ = unsafe { sys::xenevtchn_unmask(handles.xce, pending) };

        let Some(&(_, vcpu)) = bound.iter().find(|(p, _)| *p == pending) else {
            log(&format!("evtchn port {pending} fired but matches no bound vcpu — ignoring"));
            continue;
        };

        let slot = page.slot(vcpu);
        if dispatch_one_ioreq(slot, vcpu, &mut cf8_latch, log) {
            let _ = unsafe { sys::xenevtchn_notify(handles.xce, pending) };
        }
    }
}

/// Read, decode, and completely dispatch ONE ioreq from `slot` using the
/// real conf1 response logic — the production entry point `event_loop`
/// calls. Thin wrapper around [`dispatch_one_ioreq_with`]; see that
/// function's doc for why the split exists.
fn dispatch_one_ioreq(
    slot: *mut sys::ioreq,
    vcpu: u32,
    cf8_latch: &mut u32,
    log: &mut dyn FnMut(&str),
) -> bool {
    dispatch_one_ioreq_with(slot, vcpu, cf8_latch, log, |decoded, is_config_address, lane, latch| {
        if decoded.dir {
            if is_config_address {
                ioreq::read_lane(latch, lane, decoded.size)
            } else {
                ioreq::all_ones_response(decoded.size)
            }
        } else {
            decoded.data // write: nothing to answer, echo is harmless
        }
    })
}

/// The full ioreq state machine — R1 (panic safety), R3/R4 (exactly-once
/// completion, never via STATE_IOREQ_NONE), R7 (count*size cap) — as ONE
/// function operating on a raw `*mut sys::ioreq`, independent of any
/// real Xen hypercall. Ra XXXII's original brief told me "the FFI path
/// cannot be unit-tested"; msg 1174 corrected that as false, and
/// correctly — this is plain memory manipulation over a shared page,
/// exactly like [`UncompletedIoreq`]'s own tests already proved for the
/// completion half alone. `respond` computes the actual response value
/// for a real conf1 access; tests substitute a PANICKING closure to
/// prove R1's completion guarantee holds through this EXACT call path
/// (not just in `safety::dispatch_with_panic_safety`'s own narrower,
/// isolated tests) — "R1 is not credible as a claim until a test proves
/// a panicking handler still completes the request" (Ra XXXII, msg
/// 1174).
///
/// What's deliberately NOT here, and genuinely can't be unit-tested:
/// the actual hypercalls (`Handles`/`IoreqServer`/`MappedPage`'s
/// `create`/`get_info`/`map_io_range`/`set_state`/`map`), and the real
/// evtchn `poll`/`pending`/`unmask`/`notify` sequence in `event_loop`
/// above. Those need a live domain; this doesn't need anything but a
/// pointer to a `struct ioreq`-shaped block of memory, real or fake.
///
/// Returns `false` (caller should not notify) if `slot` wasn't actually
/// in `STATE_IOREQ_READY` — a stray wakeup, or (in tests) simply "no
/// request was ever posted here."
fn dispatch_one_ioreq_with<H>(
    slot: *mut sys::ioreq,
    vcpu: u32,
    cf8_latch: &mut u32,
    log: &mut dyn FnMut(&str),
    respond: H,
) -> bool
where
    H: FnOnce(&DecodedIoreq, bool, u32, u32) -> u64 + std::panic::UnwindSafe,
{
    let raw = read_slot(slot);
    // Only a slot the hypervisor is actually waiting on us for is ours
    // to touch — a stray wakeup on an already-completed or not-yet-
    // issued ioreq must not be double-processed.
    if ioreq::IoreqState::from_raw(raw.state) != ioreq::IoreqState::Ready {
        return false;
    }

    let decoded: DecodedIoreq = ioreq::decode(raw);
    // Constructed BEFORE any response logic runs, and specifically
    // BEFORE the count/size and panic-safety checks below — its Drop
    // impl is what guarantees this exact ioreq gets answered even if
    // something between here and `.complete()` misbehaves in a way
    // neither of those checks anticipated (Ra XXXII, R1/R3-R4).
    let uncompleted = unsafe { UncompletedIoreq::new(slot, decoded) };

    log(&format_ioreq(vcpu, &decoded, *cf8_latch));

    // R7 (Ra XXXII, msg 1172): count is unbounded for PIO/MMIO string
    // ops — a rep-prefixed access against our range is a guest-
    // triggerable unbounded loop, and answering it as asked would be a
    // second route into "never completes". Reject it here, loudly,
    // before any of the normal response logic runs.
    if crate::safety::count_size_exceeds_limit(decoded.count, decoded.size) {
        log(&format!(
            "ANOMALY: count={} size={} exceeds the {}-byte safety ceiling — \
             answering safely, not servicing as asked",
            decoded.count, decoded.size, crate::safety::MAX_IOREQ_BYTES,
        ));
        uncompleted.complete(crate::safety::sentinel_response(
            decoded.dir, decoded.size, decoded.data,
        ));
        return true;
    }

    // The latch write happens outside the panic guard below: it's
    // simple, already-tested arithmetic (ioreq::write_lane) that later
    // CFC reads depend on regardless of how THIS ioreq's own response
    // gets computed, so it must land even if the response logic panics.
    let is_config_address = ioreq::conf1_register(decoded.addr) == ioreq::Conf1Register::ConfigAddress;
    let lane = ioreq::conf1_lane_offset(decoded.addr);
    if is_config_address && !decoded.dir {
        *cf8_latch = ioreq::write_lane(*cf8_latch, lane, decoded.size, decoded.data);
    }
    let latch = *cf8_latch;

    // R1 (Ra XXXII, msg 1172, credibility proven by msg 1174's tests):
    // wrap the actual response decision in catch_unwind.
    let outcome = crate::safety::dispatch_with_panic_safety(
        decoded.dir, decoded.size, decoded.data,
        std::panic::AssertUnwindSafe(|| respond(&decoded, is_config_address, lane, latch)),
    );
    let response = match outcome {
        crate::safety::DispatchOutcome::Completed(v) => v,
        crate::safety::DispatchOutcome::Panicked { response, panic_message } => {
            log(&format!("PANIC in response handler (ioreq still answered): {panic_message}"));
            response
        }
    };
    uncompleted.complete(response);
    true
}

/// One log line per ioreq, raw fields first (msg 1165: "raw data over
/// narrative") then a conf1 gloss when it's recognizable. `cf8_latch` is
/// CONFIG_ADDRESS's current value (post this ioreq, if it just wrote
/// one) — logged alongside every CONFIG_DATA access so the bus/dev/fn/
/// register it belongs to is visible without cross-referencing an
/// earlier line by hand (Ra XXXII, msg 1166: "log the CF8 latch value
/// alongside each CFC access so the bus/dev/fn/offset decode is
/// visible").
fn format_ioreq(vcpu: u32, d: &DecodedIoreq, cf8_latch: u32) -> String {
    let base = format!(
        "vcpu={vcpu} type={:?} addr=0x{:X} data=0x{:X} count={} size={} dir={} df={} \
         data_is_ptr={} state={:?}",
        d.ty, d.addr, d.data, d.count, d.size,
        if d.dir { "read" } else { "write" }, d.df, d.data_is_ptr, d.state,
    );
    match d.ty {
        // `cf8_latch` is passed in ALREADY reflecting this ioreq (the
        // caller updates it before calling format_ioreq) — decoding it
        // rather than `d.data` matters because a byte-at-a-time /dev/
        // port write only ever carries ONE lane's worth of data in
        // `d.data`; decoding that in isolation would compute garbage
        // bus/device/function bits from a value that was never meant to
        // stand alone.
        ioreq::IoreqType::Pio => match ioreq::conf1_register(d.addr) {
            ioreq::Conf1Register::ConfigAddress if !d.dir => {
                let a = ioreq::decode_conf1_config_address(cf8_latch);
                format!(
                    "{base}  conf1 CONFIG_ADDRESS write, lane {} (latch now 0x{cf8_latch:X}): \
                     enable={} bus={} device={} function={} register=0x{:X}",
                    ioreq::conf1_lane_offset(d.addr), a.enable, a.bus, a.device, a.function, a.register,
                )
            }
            ioreq::Conf1Register::ConfigAddress => {
                format!(
                    "{base}  conf1 CONFIG_ADDRESS read, lane {} (answered from the latch, \
                     not all-ones)",
                    ioreq::conf1_lane_offset(d.addr),
                )
            }
            ioreq::Conf1Register::ConfigData => {
                // A legitimate case, not an anomaly (Ra XXXII, msg 1169
                // then corrected in msg 1171): this arrives as plain PIO
                // exactly when CF8's enable bit is CLEAR — with it set,
                // the SAME address would have retyped to a PCI-range
                // ioreq instead (see run()'s doc and the IoreqType::
                // PciConfig arm below). All-ones is the right answer
                // here regardless: an unclaimed conf1 data cycle reading
                // as "nothing here" either way.
                format!("{base}  conf1 CONFIG_DATA transfer (CF8 enable bit was clear)")
            }
            ioreq::Conf1Register::Other => {
                // Outside 0xCF8..=0xCFF entirely: Xen routed us a port we
                // never registered. Should not happen — if it does, that
                // is itself a finding worth a loud line, not a quiet one.
                format!("{base}  ANOMALY: port outside the registered 0xCF8..=0xCFF range")
            }
        },
        // Only reachable once CF8's enable bit is set AND a device is
        // registered via map_pcidev_to_ioreq_server (Ra XXXII, msg 1169
        // — that's the ONLY path a PCI_CONFIG-typed ioreq can arrive
        // through, load-bearing not speculative — see decode_pci_config_
        // addr's doc). E1 never registers a device, so seeing one here
        // is still unexpected for THIS BINARY as scoped. If one shows up
        // anyway, decode it correctly rather than fall through to the
        // generic line — that would itself be a finding.
        ioreq::IoreqType::PciConfig => {
            let a = ioreq::decode_pci_config_addr(d.addr);
            format!(
                "{base}  UNEXPECTED PCI_CONFIG-typed ioreq (E1 never registered a PCI \
                 device): segment={} bus={} device={} function={} offset=0x{:X}",
                a.segment, a.bus, a.device, a.function, a.offset,
            )
        }
        _ => base,
    }
}

#[cfg(test)]
mod uncompleted_ioreq_tests {
    use super::*;

    /// A heap-allocated, plain-Rust `sys::ioreq` standing in for a
    /// mapped page slot — `complete_slot`'s pointer writes work
    /// identically against any live `struct ioreq`, mapped or not, so
    /// this exercises the REAL completion path (not a rewritten mock of
    /// it) without any Xen FFI. Freed via `Box::from_raw` when dropped.
    pub(super) struct FakeSlot(pub(super) *mut sys::ioreq);
    impl FakeSlot {
        pub(super) fn new() -> Self {
            Self(Box::into_raw(Box::new(sys::ioreq::default())))
        }
        pub(super) fn read(&self) -> sys::ioreq {
            unsafe { ptr::read_volatile(self.0) }
        }
        /// Post a simulated request the way Xen itself would: set the
        /// fields, THEN state — real dom0 device models never observe a
        /// half-written ioreq (the hypervisor posts the fields before
        /// flipping state to READY and notifying), so tests reproduce
        /// that ordering rather than writing state first.
        pub(super) fn post_request(&self, decoded: &DecodedIoreq) {
            unsafe {
                (*self.0).addr = decoded.addr;
                (*self.0).data = decoded.data;
                (*self.0).count = decoded.count;
                (*self.0).size = decoded.size;
                (*self.0).vp_eport = decoded.vp_eport;
                (*self.0).type_ = match decoded.ty {
                    ioreq::IoreqType::Pio => sys::IOREQ_TYPE_PIO as u8,
                    ioreq::IoreqType::Copy => sys::IOREQ_TYPE_COPY as u8,
                    ioreq::IoreqType::PciConfig => sys::IOREQ_TYPE_PCI_CONFIG as u8,
                    ioreq::IoreqType::TimeOffset => sys::IOREQ_TYPE_TIMEOFFSET as u8,
                    ioreq::IoreqType::Invalidate => sys::IOREQ_TYPE_INVALIDATE as u8,
                    ioreq::IoreqType::Unknown(t) => t,
                };
                let bitfield = sys::ioreq::new_bitfield_1(
                    sys::STATE_IOREQ_NONE as u8, // fields first, state last
                    decoded.data_is_ptr as u8,
                    decoded.dir as u8,
                    decoded.df as u8,
                    0,
                );
                (*self.0)._bitfield_1 = bitfield;
                // Now flip state to READY — matches Xen posting a fully-
                // formed request before waking the device model.
                (*self.0).set_state(sys::STATE_IOREQ_READY as u8);
            }
        }
    }
    impl Drop for FakeSlot {
        fn drop(&mut self) {
            unsafe { drop(Box::from_raw(self.0)) };
        }
    }

    pub(super) fn sample_decoded(dir: bool, size: u32, data: u64) -> DecodedIoreq {
        DecodedIoreq {
            addr: 0xCF8, data, count: 1, size, vp_eport: 0,
            state: ioreq::IoreqState::Ready, data_is_ptr: false, dir, df: false,
            ty: ioreq::IoreqType::Pio,
        }
    }

    #[test]
    fn complete_writes_the_response_and_state_iresp_ready() {
        let fake = FakeSlot::new();
        let decoded = sample_decoded(true, 4, 0);
        let u = unsafe { UncompletedIoreq::new(fake.0, decoded) };
        u.complete(0xDEAD_BEEF);

        let after = fake.read();
        assert_eq!(after.data, 0xDEAD_BEEF);
        assert_eq!(after.state(), sys::STATE_IORESP_READY as u8);
    }

    #[test]
    fn drop_without_complete_still_answers_with_the_sentinel() {
        // The exact scenario R1/R3-R4 exist for: some path (an early
        // `continue`, a panic) never calls complete() at all.
        let fake = FakeSlot::new();
        let decoded = sample_decoded(true, 4, 0);
        {
            let _u = unsafe { UncompletedIoreq::new(fake.0, decoded) };
            // _u drops here WITHOUT ever calling complete().
        }

        let after = fake.read();
        assert_eq!(after.data, 0xFFFF_FFFF, "a read must still get all-ones");
        assert_eq!(after.state(), sys::STATE_IORESP_READY as u8);
    }

    #[test]
    fn drop_after_explicit_complete_does_not_write_a_second_time() {
        // Proves the `completed` flag actually suppresses the Drop
        // fallback — complete()'s response must be the one that survives,
        // not overwritten by the sentinel a moment later when the (now
        // logically-consumed) value's Drop glue runs.
        let fake = FakeSlot::new();
        let decoded = sample_decoded(true, 4, 0);
        let u = unsafe { UncompletedIoreq::new(fake.0, decoded) };
        u.complete(0x1234);
        // u is moved-from and dropped by now; if Drop double-wrote, this
        // would fail (the sentinel is a very different value here).
        assert_eq!(fake.read().data, 0x1234);
    }

    #[test]
    fn drop_fallback_on_a_write_echoes_the_write_data_not_all_ones() {
        let fake = FakeSlot::new();
        let decoded = sample_decoded(false, 4, 0x5555);
        drop(unsafe { UncompletedIoreq::new(fake.0, decoded) });
        assert_eq!(fake.read().data, 0x5555);
    }
}

/// The full ioreq state machine, driven with no hypervisor anywhere — Ra
/// XXXII's original brief said this was untestable (msg 1165: "the FFI
/// path cannot be unit-tested"); msg 1174 corrected that as false, and
/// these tests are the proof: an ordinary heap-allocated `struct ioreq`
/// stands in for a mapped page slot, a fake request is posted into it
/// exactly the way Xen would (fields, then state — see `FakeSlot::
/// post_request`), `dispatch_one_ioreq_with` runs against it, and the
/// slot is read back to check what actually happened.
#[cfg(test)]
mod dispatch_one_ioreq_tests {
    use super::uncompleted_ioreq_tests::{sample_decoded, FakeSlot};
    use super::*;

    #[test]
    fn a_config_address_write_then_read_round_trips_through_the_latch() {
        let fake = FakeSlot::new();
        let mut latch = 0u32;
        let mut logged = Vec::new();
        let mut log = |line: &str| logged.push(line.to_string());

        // Write 0x8000_1810 to CONFIG_ADDRESS (bus=0 device=3 register=0x10).
        fake.post_request(&sample_decoded(false, 4, 0x8000_1810));
        let processed = dispatch_one_ioreq(fake.0, 0, &mut latch, &mut log);
        assert!(processed, "a READY request must be processed");
        assert_eq!(latch, 0x8000_1810, "the latch must reflect the write");
        assert_eq!(fake.read().state(), sys::STATE_IORESP_READY as u8);

        // Read it back — must come from the latch, not all-ones (this is
        // the exact bug msg 1166 exists to prevent).
        fake.post_request(&sample_decoded(true, 4, 0));
        dispatch_one_ioreq(fake.0, 0, &mut latch, &mut log);
        assert_eq!(fake.read().data, 0x8000_1810);
    }

    #[test]
    fn a_slot_not_in_ready_state_is_left_alone_and_reports_not_processed() {
        // No post_request() call — the fresh FakeSlot's state is
        // whatever sys::ioreq::default() gives it (STATE_IOREQ_NONE, 0),
        // simulating a stray wakeup on nothing.
        let fake = FakeSlot::new();
        let mut latch = 0u32;
        let mut log = |_: &str| {};
        let processed = dispatch_one_ioreq(fake.0, 0, &mut latch, &mut log);
        assert!(!processed, "caller must not notify when nothing was actually dispatched");
        assert_eq!(fake.read().state(), sys::STATE_IOREQ_NONE as u8, "an untouched slot must stay untouched");
    }

    #[test]
    fn state_transitions_to_iresp_ready_never_directly_to_none() {
        // R3/R4 (Ra XXXII, msg 1172): the exact silent-corruption
        // trapdoor this guards — Xen's monotonicity check lives INSIDE
        // wait_for_io's loop, so a READY->NONE jump would satisfy the
        // loop's exit condition before that check ever runs.
        let fake = FakeSlot::new();
        let mut latch = 0u32;
        let mut log = |_: &str| {};
        fake.post_request(&sample_decoded(true, 4, 0));
        dispatch_one_ioreq(fake.0, 0, &mut latch, &mut log);
        assert_eq!(fake.read().state(), sys::STATE_IORESP_READY as u8);
        assert_ne!(fake.read().state(), sys::STATE_IOREQ_NONE as u8);
    }

    #[test]
    fn a_panicking_handler_still_completes_the_request_with_a_sentinel() {
        // R1, proven through the REAL dispatch path this time (not just
        // safety::dispatch_with_panic_safety's own isolated tests) — Ra
        // XXXII, msg 1174: "R1 is not credible as a claim until a test
        // proves a panicking handler still completes the request."
        let fake = FakeSlot::new();
        let mut latch = 0u32;
        let mut logged = Vec::new();
        let mut log = |line: &str| logged.push(line.to_string());

        fake.post_request(&sample_decoded(true, 4, 0));
        let processed = dispatch_one_ioreq_with(
            fake.0, 0, &mut latch, &mut log,
            |_decoded, _is_config_address, _lane, _latch| -> u64 {
                panic!("simulated bug in the response handler");
            },
        );

        assert!(processed);
        let after = fake.read();
        assert_eq!(after.data, 0xFFFF_FFFF, "a read must still get all-ones back");
        assert_eq!(after.state(), sys::STATE_IORESP_READY as u8, "still completed, never left hanging");
        assert!(
            logged.iter().any(|l| l.contains("PANIC") && l.contains("simulated bug")),
            "the panic must be logged loudly, not swallowed: {logged:?}"
        );
    }

    #[test]
    fn a_panicking_handler_on_a_write_echoes_the_write_data() {
        let fake = FakeSlot::new();
        let mut latch = 0u32;
        let mut log = |_: &str| {};
        fake.post_request(&sample_decoded(false, 4, 0x4242));
        dispatch_one_ioreq_with(
            fake.0, 0, &mut latch, &mut log,
            |_, _, _, _| -> u64 { panic!("bug") },
        );
        assert_eq!(fake.read().data, 0x4242);
    }

    #[test]
    fn count_size_over_the_cap_is_clamped_and_still_completed() {
        // R7 (Ra XXXII, msg 1172): a rep-prefixed access against our
        // range must be answered safely, not serviced as asked and not
        // silently dropped.
        let fake = FakeSlot::new();
        let mut latch = 0u32;
        let mut logged = Vec::new();
        let mut log = |line: &str| logged.push(line.to_string());

        let mut oversized = sample_decoded(true, 4, 0);
        oversized.count = 2000; // 2000 * 4 = 8000 bytes, over the 4096 cap
        fake.post_request(&oversized);

        let processed = dispatch_one_ioreq(fake.0, 0, &mut latch, &mut log);
        assert!(processed);
        let after = fake.read();
        assert_eq!(after.data, 0xFFFF_FFFF, "still answered, with a safe sentinel");
        assert_eq!(after.state(), sys::STATE_IORESP_READY as u8);
        assert!(
            logged.iter().any(|l| l.contains("ANOMALY") && l.contains("count=2000")),
            "the violation must be logged, not silently clamped: {logged:?}"
        );
    }

    #[test]
    fn exactly_one_completion_write_per_dispatched_request() {
        // R4: dispatching the SAME slot twice in a row must not double-
        // complete it — the second call sees a slot already in
        // STATE_IORESP_READY (not READY), and must leave it alone.
        let fake = FakeSlot::new();
        let mut latch = 0u32;
        let mut log = |_: &str| {};

        fake.post_request(&sample_decoded(true, 4, 0));
        let first = dispatch_one_ioreq(fake.0, 0, &mut latch, &mut log);
        assert!(first);
        let after_first = fake.read();

        let second = dispatch_one_ioreq(fake.0, 0, &mut latch, &mut log);
        assert!(!second, "a slot not in READY state must not be re-dispatched");
        let after_second = fake.read();
        assert_eq!(after_first.data, after_second.data, "no second write occurred");
    }

    #[test]
    fn writes_leave_the_response_data_as_the_echoed_write_not_a_computed_read() {
        let fake = FakeSlot::new();
        let mut latch = 0u32;
        let mut log = |_: &str| {};
        fake.post_request(&sample_decoded(false, 4, 0xABCD_1234));
        dispatch_one_ioreq(fake.0, 0, &mut latch, &mut log);
        assert_eq!(fake.read().data, 0xABCD_1234, "a write's own data is echoed back, untouched");
    }
}
