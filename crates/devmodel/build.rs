//! Generate Rust bindings for Xen's dm_op/ioreq device-model ABI.
//!
//! Unlike `backend-xen`'s build.rs, this does NOT detect and gate on the
//! installed Xen minor version. `libxl`'s own struct field layouts shift
//! across minor releases (that's what backend-xen's `xen_4_NN` cfg flags
//! are for); the dm_op hypercall ABI this crate calls is a *stable,
//! versioned* interface — every HVM/PVH device model on every Xen host
//! runs on it, unchanged across the 4.17–4.20 range this project targets.
//! If that stops being true, add the same detection back; don't pay for
//! it speculatively (Ra XXXII, msg 1165: "I do NOT think you need it
//! here... if you disagree, argue" — I don't; this is the reasoning).
//!
//! Build dependencies on the host:
//!   - libxen-dev (headers under /usr/include/xen{devicemodel,
//!     foriegnmemory,evtchn,ctrl}.h and /usr/include/xen/hvm/{dm_op,
//!     ioreq}.h)
//!   - clang (libclang for bindgen)
//!   - libxendevicemodel / libxenforeignmemory / libxenevtchn / libxenctrl
//!     (linked at runtime; provided by xen-utils-common etc.)

use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=wrapper.h");
    println!("cargo:rerun-if-changed=build.rs");

    // Link against the four libraries whose headers wrapper.h pulls in.
    // Names match the .so basenames (pkg-config confirms: xendevicemodel,
    // xenforeignmemory, xenevtchn are pkg-config modules of the same
    // name; xenctrl's pkg-config module is oddly named "xencontrol" but
    // the library and link name are "xenctrl").
    println!("cargo:rustc-link-lib=xendevicemodel");
    println!("cargo:rustc-link-lib=xenforeignmemory");
    println!("cargo:rustc-link-lib=xenevtchn");
    println!("cargo:rustc-link-lib=xenctrl");
    println!("cargo:rustc-link-lib=xenstore");
    println!("cargo:rustc-link-lib=xengnttab");

    let bindings = bindgen::Builder::default()
        .header("wrapper.h")
        // Headers are in /usr/include directly; no extra -I needed on Ubuntu.
        .allowlist_function("xendevicemodel_.*")
        .allowlist_function("xenforeignmemory_.*")
        .allowlist_function("xenevtchn_.*")
        .allowlist_function("xc_interface_open")
        .allowlist_function("xc_interface_close")
        .allowlist_function("xc_domain_getinfo_single")
        .allowlist_function("xc_domain_populate_physmap_exact")
        .allowlist_var("XEN_DOMINF_(dying|shutdown)")
        // Handing a real PCI device to a guest (passthrough.rs).
        .allowlist_function("xc_(de)?assign_device")
        .allowlist_function("xc_domain_(iomem_permission|memory_mapping)")
        .allowlist_function("xc_physdev_(map_pirq_msi|unmap_pirq)")
        .allowlist_function("xc_domain_(update|unbind)_msi_irq")
        // The link to xen-pciback (pciback.rs).
        .allowlist_function("xs_(open|close|read|write|rm)")
        .allowlist_function("xengntshr_(open|close|share_pages|unshare)")
        .allowlist_type("xen_pci_sharedinfo")
        .allowlist_type("xendevicemodel_.*")
        .allowlist_type("xenforeignmemory_.*")
        .allowlist_type("xenevtchn_.*")
        .allowlist_type("xc_interface")
        .allowlist_type("xc_domaininfo_t")
        .allowlist_type("xen_domctl_getdomaininfo.*")
        .allowlist_type("xentoollog_logger")
        .allowlist_type("ioreq(_t)?")
        .allowlist_type("shared_iopage(_t)?")
        .allowlist_type("domid_t")
        .allowlist_type("ioservid_t")
        .allowlist_type("evtchn_port_t")
        .allowlist_type("evtchn_port_or_error_t")
        .allowlist_type("xen_pfn_t")
        .allowlist_var("HVM_IOREQSRV_.*")
        .allowlist_var("XEN_DMOP_IO_RANGE_.*")
        .allowlist_var("XENMEM_resource_ioreq_server")
        .allowlist_var("STATE_IOREQ.*")
        .allowlist_var("STATE_IORESP.*")
        .allowlist_var("IOREQ_TYPE_.*")
        .allowlist_var("IOREQ_READ")
        .allowlist_var("IOREQ_WRITE")
        // BAR0's base — a derived Xen ABI constant (ruling 2103335a: not
        // a literal in our source), not our own invention.
        .allowlist_var("HVM_BELOW_4G_.*")
        .allowlist_var("XEN_DOMCTL_.*") // pulled in only as needed by getdomaininfo
        .default_enum_style(bindgen::EnumVariation::Rust { non_exhaustive: false })
        .derive_debug(true)
        .derive_default(true)
        // The ioreq/shared_iopage/domaininfo structs use C bitfields;
        // don't fight bindgen's layout tests over packing we don't rely
        // on beyond field access.
        .layout_tests(false)
        .clang_arg("-D_GNU_SOURCE")
        .generate()
        .expect("bindgen failed to generate xen devicemodel bindings");

    let out_path = PathBuf::from(env::var("OUT_DIR").unwrap()).join("devmodel_sys.rs");
    bindings.write_to_file(&out_path).expect("write bindings");
    println!("cargo:warning=devmodel bindings written to {}", out_path.display());
}
