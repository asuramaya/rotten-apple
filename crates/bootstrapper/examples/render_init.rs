//! Dump the working tree's /init script to stdout. Used by
//! scripts/sim/build-overlay.sh to assemble a sim overlay that tests /init
//! changes against the STAGED base cpio without re-lifting /boot.

fn main() {
    print!(
        "{}",
        rotten_apple_bootstrapper::thin_dom0_rootfs::render_init_script()
    );
}
