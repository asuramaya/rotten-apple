//! libxl must find our `xc_domain_create` (backend-xen's iommu_flag.rs) before
//! libxenctrl's, so the program has to export it.
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-link-arg-bins=-Wl,--export-dynamic-symbol=xc_domain_create");
}
