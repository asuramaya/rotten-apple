//! Cross-cutting completion-safety rules (Ra XXXII, msg 1172) — pure,
//! fully unit-tested, no FFI. `probe.rs`'s [`UncompletedIoreq`] is the
//! type-level enforcement of "exactly once, no matter what" for the
//! actual shared memory write; this module is the "what response do we
//! give, and did the handler even get to answer" layer underneath it.
//!
//! R1 — no request may ever go uncompleted, including on panic. This
//! outranks everything else in the design: `xen/common/ioreq.c`'s
//! `wait_for_io()` has NO TIMEOUT (grep the file for timeout/watchdog —
//! zero hits), and Xen tracks domains, not dom0 processes, so a panic
//! mid-handler with a request outstanding blocks the guest vCPU FOREVER
//! unless something completes it first.
//!
//! R7 — cap `count` ourselves. `count` is unbounded for PIO/MMIO string
//! ops (only `IOREQ_TYPE_PCI_CONFIG` enforces count==1 on Xen's side); a
//! rep-prefixed access against our range is a guest-triggerable unbounded
//! loop, which is also a second route into "never completes" if serviced
//! naively. Real Linux drivers never issue rep-string instructions
//! against device MMIO — a violation is an anomaly to answer safely and
//! log, never something to support and never something to silently drop.

/// The safety ceiling for `count * size` — "roughly a page" (Ra XXXII's
/// own framing). A genuine single device access is never this large; a
/// rep-prefixed guest instruction against our range is either a bug or
/// hostile, and either way must be answered safely, not serviced as
/// asked and not silently dropped.
pub const MAX_IOREQ_BYTES: u64 = 4096;

/// `true` if `count * size` (computed in u64 to avoid the overflow a
/// naive `u32 * u32` in narrower arithmetic could hit) exceeds
/// [`MAX_IOREQ_BYTES`] — the guest-triggerable unbounded-rep-string
/// hazard R7 exists to catch.
pub fn count_size_exceeds_limit(count: u32, size: u32) -> bool {
    u64::from(count).saturating_mul(u64::from(size)) > MAX_IOREQ_BYTES
}

/// The all-ones-for-reads / echo-for-writes sentinel this crate answers
/// with whenever a handler can't (or shouldn't) be trusted to compute a
/// real response — a panic (R1), a `count*size` violation (R7), or any
/// other "answer safely rather than not at all" case. Centralized here
/// so every caller reaches for the same fallback shape rather than each
/// reinventing "what's a harmless response."
pub fn sentinel_response(is_read: bool, size: u32, write_data: u64) -> u64 {
    if is_read {
        crate::ioreq::all_ones_response(size)
    } else {
        write_data
    }
}

/// What happened when a handler was dispatched under panic protection.
#[derive(Debug)]
pub enum DispatchOutcome {
    /// The handler ran to completion; this is its real response.
    Completed(u64),
    /// The handler panicked. `response` is the sentinel this function
    /// substituted so the ioreq is STILL answered — the one invariant
    /// that outranks everything else here. `panic_message` is the
    /// caught payload, rendered as text, so the CALLER can log it loudly
    /// (never swallow a panic silently just because the guest side was
    /// kept safe) and decide what to do next — this function's job ends
    /// at "the guest is never left hanging."
    Panicked { response: u64, panic_message: String },
}

/// Run `handler` under `catch_unwind`; on panic, substitute
/// [`sentinel_response`] rather than let the panic escape unanswered.
/// This is R1's actual mechanism — `probe.rs`'s [`UncompletedIoreq`] is
/// a SECOND, independent backstop (Drop-based) for anything that slips
/// past this call site (a panic before or after this function runs, a
/// future code path that forgets to call it at all); the two are
/// deliberately redundant, not one covering for a gap in the other.
pub fn dispatch_with_panic_safety<F>(is_read: bool, size: u32, write_data: u64, handler: F) -> DispatchOutcome
where
    F: FnOnce() -> u64 + std::panic::UnwindSafe,
{
    match std::panic::catch_unwind(handler) {
        Ok(response) => DispatchOutcome::Completed(response),
        Err(payload) => DispatchOutcome::Panicked {
            response: sentinel_response(is_read, size, write_data),
            // `&*payload`, NOT `&payload`: `payload` is a `Box<dyn Any +
            // Send>`, and `&payload` coerces to a trait object over the
            // BOX ITSELF (whose erased concrete type is `Box<dyn Any +
            // Send>`, not whatever panicked) — downcast_ref would then
            // silently check the wrong type and always report "neither",
            // caught by this crate's own tests before it ever reached a
            // real panic in production. Deref through the Box first so
            // the trait object's erased type is the ACTUAL payload.
            panic_message: panic_payload_to_string(&*payload),
        },
    }
}

/// Render a caught panic payload as text — `Box<dyn Any>` only ever
/// carries `&str` or `String` in practice (that's what `panic!`/`assert!`
/// produce), but this must not panic itself on some third payload type
/// nobody anticipated; fall back to a fixed message rather than unwrap.
fn panic_payload_to_string(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "panic payload was not a string".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn count_size_exceeds_limit_at_exactly_one_page_is_still_within_bounds() {
        assert!(!count_size_exceeds_limit(4096, 1));
        assert!(!count_size_exceeds_limit(1024, 4));
        assert!(count_size_exceeds_limit(4097, 1));
        assert!(count_size_exceeds_limit(1025, 4));
    }

    #[test]
    fn count_size_exceeds_limit_does_not_overflow_on_maximal_inputs() {
        // The exact hazard this guards: a rep-prefixed instruction can
        // set count to u32::MAX. u32*u32 in 32-bit arithmetic would wrap
        // around to something small and falsely look safe.
        assert!(count_size_exceeds_limit(u32::MAX, u32::MAX));
        assert!(count_size_exceeds_limit(u32::MAX, 1));
    }

    #[test]
    fn sentinel_response_is_all_ones_for_reads_and_echo_for_writes() {
        assert_eq!(sentinel_response(true, 4, 0x1234), 0xFFFF_FFFF);
        assert_eq!(sentinel_response(false, 4, 0x1234), 0x1234);
    }

    #[test]
    fn dispatch_with_panic_safety_returns_the_real_response_on_success() {
        let outcome = dispatch_with_panic_safety(true, 4, 0, || 0xDEAD_BEEF);
        match outcome {
            DispatchOutcome::Completed(v) => assert_eq!(v, 0xDEAD_BEEF),
            DispatchOutcome::Panicked { .. } => panic!("handler did not panic, should be Completed"),
        }
    }

    #[test]
    fn dispatch_with_panic_safety_completes_with_a_sentinel_on_panic() {
        // The exact scenario R1 exists for: this must NOT propagate the
        // panic past this call, and it must still hand back an answer.
        let outcome = dispatch_with_panic_safety(true, 4, 0, || {
            panic!("simulated handler bug — this must not leave the guest hanging");
        });
        match outcome {
            DispatchOutcome::Completed(_) => panic!("handler panicked, should be Panicked"),
            DispatchOutcome::Panicked { response, panic_message } => {
                assert_eq!(response, 0xFFFF_FFFF, "a read must still get all-ones back");
                assert!(panic_message.contains("simulated handler bug"));
            }
        }
    }

    #[test]
    fn dispatch_with_panic_safety_on_a_panicking_write_echoes_the_write_data() {
        let outcome = dispatch_with_panic_safety(false, 4, 0x5555, || {
            panic!("bug in the write path");
        });
        match outcome {
            DispatchOutcome::Panicked { response, .. } => assert_eq!(response, 0x5555),
            DispatchOutcome::Completed(_) => panic!("handler panicked, should be Panicked"),
        }
    }

    #[test]
    fn dispatch_with_panic_safety_does_not_poison_subsequent_calls() {
        // Prove the process (or at least this function) keeps working
        // after a panic — R1's point is "leave the ioreq answered AND
        // keep serving future ones", not "die gracefully once".
        let _ = dispatch_with_panic_safety(true, 4, 0, || panic!("first"));
        let after = dispatch_with_panic_safety(true, 4, 0, || 42);
        match after {
            DispatchOutcome::Completed(v) => assert_eq!(v, 42),
            DispatchOutcome::Panicked { .. } => panic!("second call should succeed cleanly"),
        }
    }
}
