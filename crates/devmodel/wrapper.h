/* Bindgen input for the dm_op/ioreq device-model ABI — deliberately NOT
 * libxl. This crate talks to Xen's stable, versioned ioreq surface
 * directly (xendevicemodel/xenforeignmemory/xenevtchn/xenctrl), the same
 * ABI every HVM/PVH device model (including QEMU) runs on. See build.rs
 * for why this gets no libxl-style per-minor-version cfg detection.
 *
 * __XEN_TOOLS__ must be defined BEFORE the first #include of xen/xen.h —
 * xenctrl.h defines it too, but only after it has already pulled in
 * xen/xen.h transitively via xendevicemodel.h below; the header guard on
 * xen/xen.h then skips its __XEN_TOOLS__-gated content (int64_aligned_t
 * and friends) on that later, too-late include. Defining it here first
 * means the FIRST expansion of xen/xen.h already sees it.
 */
#define __XEN_TOOLS__ 1
#include <xendevicemodel.h>
#include <xenforeignmemory.h>
#include <xenevtchn.h>
#include <xenctrl.h>
#include <xen/hvm/dm_op.h>
#include <xen/hvm/ioreq.h>
#include <xen/hvm/e820.h>
#include <xen/memory.h>

/* The link to xen-pciback (src/pciback.rs). */
#include <xenstore.h>
#include <xengnttab.h>
#include <xen/io/pciif.h>
