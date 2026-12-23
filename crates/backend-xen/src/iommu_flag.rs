//! Create a PVH guest with an IOMMU context, which libxl refuses to do.
//!
//! Xen accepts the combination: `XEN_DOMCTL_CDF_iommu` is one bit of
//! createdomain, and it cannot be set afterwards. libxl 4.20 stops at
//! "passthrough not yet supported for x86 PVH guests" because it has no way
//! to show such a guest a device; we do (`rotten-apple passthrough`).
//!
//! libxl creates every domain through libxenctrl's `xc_domain_create`. The
//! dynamic linker looks in the program before any library, so the function
//! below is the one libxl calls. It adds the bit when asked and passes the
//! call on. No library is patched, and other guests are not affected.

use std::cell::Cell;
use std::os::raw::{c_int, c_void};

const CDF_IOMMU: u32 = 1 << 5;

/// The start of `struct xen_domctl_createdomain`, which is all we touch.
#[repr(C)]
struct CreateDomain {
    ssidref: u32,
    handle: [u8; 16],
    flags: u32,
}

#[derive(Clone, Copy, PartialEq)]
enum Request { No, Asked, Done }

thread_local!(static REQUEST: Cell<Request> = const { Cell::new(Request::No) });

/// Run `create` with every domain it creates given an IOMMU context. The
/// second value says whether that happened.
pub(crate) fn with_iommu<T>(create: impl FnOnce() -> T) -> (T, bool) {
    REQUEST.set(Request::Asked);
    let r = create();
    (r, REQUEST.replace(Request::No) == Request::Done)
}

type Create = unsafe extern "C" fn(*mut c_void, *mut u32, *mut CreateDomain) -> c_int;

/// # Safety
/// As the libxenctrl function of the same name.
#[unsafe(no_mangle)]
unsafe extern "C" fn xc_domain_create(xch: *mut c_void, domid: *mut u32, config: *mut CreateDomain) -> c_int {
    // SAFETY: the next definition is libxenctrl's, with this signature.
    unsafe {
        let next = libc::dlsym(libc::RTLD_NEXT, c"xc_domain_create".as_ptr());
        if next.is_null() {
            *libc::__errno_location() = libc::ENOSYS;
            return -1;
        }
        if REQUEST.get() != Request::No {
            (*config).flags |= CDF_IOMMU;
            REQUEST.set(Request::Done);
        }
        std::mem::transmute::<*mut c_void, Create>(next)(xch, domid, config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_flag_is_where_the_header_says() {
        let h = std::fs::read_to_string("/usr/include/xen/domctl.h").unwrap();
        let s = &h[h.find("struct xen_domctl_createdomain {").unwrap()..];
        let fields: Vec<&str> = s.lines().skip(1).map(str::trim)
            .filter(|l| l.ends_with(';')).take(3).collect();
        assert_eq!(fields, ["uint32_t ssidref;", "xen_domain_handle_t handle;", "uint32_t flags;"]);
        assert!(s.contains("#define _XEN_DOMCTL_CDF_iommu         5"));
        assert_eq!(std::mem::offset_of!(CreateDomain, flags), 20);
    }

    #[test]
    fn only_the_wrapped_create_asks() {
        assert!(REQUEST.get() == Request::No);
        let (asked, done) = with_iommu(|| REQUEST.get() == Request::Asked);
        assert!(asked && !done);
        assert!(REQUEST.get() == Request::No);
    }
}
