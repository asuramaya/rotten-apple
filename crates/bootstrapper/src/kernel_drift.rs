//! Has the host's kernel moved on since the dom0 assets were staged?
//!
//! The dom0 kernel and initrd on the ESP are written by the lift, which
//! derives the kernel from `uname_release()` at plan time — so **a lift always
//! stages the running kernel and never creates drift.** Drift opens
//! *afterwards*, when the host takes a kernel update and the staged assets do
//! not. That is why this belongs where a machine is INSPECTED rather than
//! where it is built, and why it follows `check-boot`'s shape: an on-demand
//! verdict about an already-lifted machine, needing no root and no reboot.
//!
//! Found live on the operator's machine (Ptah VIII, ruling `9ff89ac1`):
//! staged `7.0.0-27-generic`, running `7.0.0-29-generic`.
//!
//! ## Why this uses a RECORDED VERSION where the Secure Boot check uses a DIGEST
//!
//! These two instruments answer the same shape of question — "did this
//! artifact drift from its source?" — and take **opposite** designs. For
//! `xen.efi` a recorded-provenance file was rejected precisely because it
//! makes correctness depend on two files moving in lockstep, and an
//! Authenticode digest is derivable from the bytes themselves
//! (`authenticode::Provenance`).
//!
//! Here the opposite is correct, and the discriminator is exact:
//! **does the source survive?**
//!
//! The Xen package binary persists at `/boot/xen-*.efi`, so a digest is always
//! computable. **Old kernel images are deliberately garbage-collected by apt**
//! — that is how a machine avoids filling `/boot`, not a bug — so frequently
//! there is no source left to hash. On this very host
//! `/boot/vmlinuz-7.0.0-27-generic` is ALREADY GONE while
//! `/lib/modules/7.0.0-27-generic` lingers. A digest strategy is not merely
//! inferior here, it is **unavailable**.
//!
//! The transferable question for any future drift instrument: *does the thing
//! you would compare against still exist when you need to ask?* Neither of us
//! would have reached it from the Secure Boot case alone, where the answer is
//! always yes.
//!
//! ## Three states, because two describe this machine wrongly
//!
//! The third is the one nobody writes, because on a dev box you usually still
//! have the kernel you staged — and this host is IN it.

use std::path::{Path, PathBuf};

/// What the staged dom0 kernel is, relative to the running one.
///
/// Exactly one variant ([`Self::Unreadable`]) means "I could not look";
/// the rest are statements about the machine. Same discipline as
/// `authenticode::SignatureState`, and a guard test pins it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelDrift {
    /// Staged kernel == running kernel.
    Current { release: String },
    /// Drifted, and the staged kernel image is STILL on the host — so a
    /// re-lift reproduces it and the staged artifact remains verifiable
    /// against its source.
    Drifted { staged: String, running: String, source: PathBuf },
    /// Drifted AND the staged kernel image is GONE from `/boot` (apt
    /// garbage-collects old images). The staged artifact is no longer
    /// reproducible or verifiable against any source on this machine — only
    /// identifiable, from the version string inside the image itself.
    ///
    /// **A FINDING, and the sharpest one this detector can return**: a re-lift
    /// will produce a DIFFERENT dom0 than the one currently staged, and
    /// nothing on the host can reconstruct the old one.
    DriftedSourceGone { staged: String, running: String },
    /// A genuine inability: no staged kernel, or its version unreadable.
    Unreadable(String),
}

impl KernelDrift {
    /// Whether this is a statement about the machine rather than a confession
    /// about the instrument.
    pub fn is_finding(&self) -> bool {
        !matches!(self, Self::Unreadable(_))
    }
}

/// Read the kernel release out of an x86 bzImage.
///
/// **Works in the source-gone state**, which is the whole reason it is done
/// this way rather than by consulting a manifest: the version string lives
/// INSIDE the staged image, so what is staged stays identifiable even when
/// the host no longer has that kernel at all. The detector needs the source
/// only to REPRODUCE the artifact, never to identify it.
///
/// x86 boot protocol: `boot_flag` 0xAA55 at 0x1FE, `"HdrS"` at 0x202, and a
/// u16 at 0x20E holding the version string's offset minus 0x200.
pub fn bzimage_release(bytes: &[u8]) -> Result<String, String> {
    let at_u16 = |o: usize| -> Option<u16> {
        Some(u16::from_le_bytes(bytes.get(o..o + 2)?.try_into().ok()?))
    };
    if at_u16(0x1fe) != Some(0xaa55) {
        return Err("no 0xAA55 boot flag — not an x86 bzImage".into());
    }
    if bytes.get(0x202..0x206) != Some(b"HdrS") {
        return Err("no HdrS magic — not a Linux setup header".into());
    }
    let off = at_u16(0x20e).ok_or("truncated before kernel_version")? as usize + 0x200;
    let tail = bytes.get(off..).ok_or("kernel_version points past EOF")?;
    let end = tail.iter().position(|b| *b == 0).unwrap_or(tail.len());
    let text = std::str::from_utf8(&tail[..end])
        .map_err(|e| format!("kernel_version is not UTF-8: {e}"))?;
    // "7.0.0-27-generic (buildd@...) #27-Ubuntu SMP ..." — the release is the
    // first token; the rest is build provenance we deliberately drop.
    let release = text.split_whitespace().next().unwrap_or("").trim();
    if release.is_empty() {
        return Err("kernel_version string is empty".into());
    }
    Ok(release.to_string())
}

/// Compare the staged dom0 kernel against the running one.
///
/// `staged_vmlinuz` is the ESP copy, `boot_dir` is where host kernel images
/// live, `running` is `uname -r`.
pub fn kernel_drift(staged_vmlinuz: &Path, boot_dir: &Path, running: &str) -> KernelDrift {
    let bytes = match std::fs::read(staged_vmlinuz) {
        Ok(b) => b,
        Err(e) => {
            return KernelDrift::Unreadable(format!("{}: {e}", staged_vmlinuz.display()))
        }
    };
    let staged = match bzimage_release(&bytes) {
        Ok(r) => r,
        Err(why) => {
            return KernelDrift::Unreadable(format!("{}: {why}", staged_vmlinuz.display()))
        }
    };
    if staged == running {
        return KernelDrift::Current { release: staged };
    }
    let source = boot_dir.join(format!("vmlinuz-{staged}"));
    if source.exists() {
        KernelDrift::Drifted { staged, running: running.to_string(), source }
    } else {
        KernelDrift::DriftedSourceGone { staged, running: running.to_string() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal bzImage carrying `release` in its setup header.
    fn bzimage(release: &str) -> Vec<u8> {
        let str_at = 0x4500usize;
        let mut b = vec![0u8; str_at + 128];
        b[0x1fe..0x200].copy_from_slice(&0xaa55u16.to_le_bytes());
        b[0x202..0x206].copy_from_slice(b"HdrS");
        b[0x20e..0x210].copy_from_slice(&((str_at - 0x200) as u16).to_le_bytes());
        let text = format!("{release} (buildd@host) #27-Ubuntu SMP PREEMPT_DYNAMIC");
        b[str_at..str_at + text.len()].copy_from_slice(text.as_bytes());
        b
    }

    #[test]
    fn the_release_is_the_first_token_not_the_whole_build_string() {
        assert_eq!(bzimage_release(&bzimage("7.0.0-27-generic")).unwrap(),
                   "7.0.0-27-generic");
    }

    #[test]
    fn a_non_bzimage_is_unreadable_never_a_guess() {
        assert!(bzimage_release(&[]).is_err());
        assert!(bzimage_release(&vec![0u8; 0x5000]).is_err());
        let mut no_hdrs = bzimage("7.0.0-27-generic");
        no_hdrs[0x202] = b'X';
        assert!(bzimage_release(&no_hdrs).is_err());
    }

    /// THE STATE THIS HOST IS IN, and the reason two states are not enough.
    #[test]
    fn a_drifted_kernel_whose_image_apt_deleted_is_its_own_state() {
        let d = tempfile::tempdir().unwrap();
        let esp = d.path().join("vmlinuz");
        std::fs::write(&esp, bzimage("7.0.0-27-generic")).unwrap();
        let boot = d.path().join("boot");
        std::fs::create_dir_all(&boot).unwrap();
        // /boot has the NEW kernels but not the staged one -- exactly what apt
        // leaves behind after a couple of upgrades.
        for k in ["vmlinuz-7.0.0-28-generic", "vmlinuz-7.0.0-29-generic"] {
            std::fs::write(boot.join(k), b"x").unwrap();
        }
        assert_eq!(
            kernel_drift(&esp, &boot, "7.0.0-29-generic"),
            KernelDrift::DriftedSourceGone {
                staged: "7.0.0-27-generic".into(),
                running: "7.0.0-29-generic".into(),
            }
        );
    }

    /// Drift with the source still present is a DIFFERENT state: recoverable
    /// by a re-lift that reproduces what is staged. Collapsing it into the
    /// one above would overstate the damage on the commoner machine.
    #[test]
    fn drift_with_the_source_still_present_is_the_recoverable_state() {
        let d = tempfile::tempdir().unwrap();
        let esp = d.path().join("vmlinuz");
        std::fs::write(&esp, bzimage("7.0.0-27-generic")).unwrap();
        let boot = d.path().join("boot");
        std::fs::create_dir_all(&boot).unwrap();
        std::fs::write(boot.join("vmlinuz-7.0.0-27-generic"), b"x").unwrap();
        assert!(matches!(
            kernel_drift(&esp, &boot, "7.0.0-29-generic"),
            KernelDrift::Drifted { .. }
        ));
    }

    #[test]
    fn a_matching_kernel_is_current() {
        let d = tempfile::tempdir().unwrap();
        let esp = d.path().join("vmlinuz");
        std::fs::write(&esp, bzimage("7.0.0-29-generic")).unwrap();
        assert_eq!(
            kernel_drift(&esp, &d.path().join("boot"), "7.0.0-29-generic"),
            KernelDrift::Current { release: "7.0.0-29-generic".into() }
        );
    }

    #[test]
    fn a_missing_staged_kernel_is_unreadable_not_drift() {
        let d = tempfile::tempdir().unwrap();
        assert!(matches!(
            kernel_drift(&d.path().join("nope"), d.path(), "7.0.0-29-generic"),
            KernelDrift::Unreadable(_)
        ));
    }

    /// THE GUARD, same discipline as authenticode's.
    #[test]
    fn exactly_one_variant_is_an_inability() {
        let all = [
            KernelDrift::Current { release: String::new() },
            KernelDrift::Drifted {
                staged: String::new(), running: String::new(), source: PathBuf::new(),
            },
            KernelDrift::DriftedSourceGone {
                staged: String::new(), running: String::new(),
            },
            KernelDrift::Unreadable(String::new()),
        ];
        assert_eq!(all.iter().filter(|s| !s.is_finding()).count(), 1);
    }

    /// THE HOST ORACLE: our pure-Rust reader must agree with `file` on the
    /// operator's real staged image. Skips where absent or unreadable.
    ///
    /// It ASKS `file` rather than asserting a literal. The literal version
    /// was "7.0.0-27-generic" — true when written, false the moment a lift
    /// resynced the staged kernel to -29, and it failed claiming our
    /// PARSER was wrong when the parser was right and the machine had
    /// moved. That is the fixture trap in the test written to be an
    /// oracle: an oracle that hardcodes the answer is not consulting
    /// anything.
    #[test]
    fn agrees_with_file_on_this_hosts_staged_kernel() {
        let p = Path::new("/boot/efi/EFI/xen/vmlinuz");

        // FOUR OF THE FIVE EXITS BELOW MEAN "THE ORACLE IS UNAVAILABLE"
        // AND ARE LEGITIMATE SKIPS. ONE MEANS "THE CODE UNDER TEST FAILED"
        // AND MUST NOT BE (Ptah IX, 3dbd01d0).
        //
        // The synthetic tests prove the parser handles OUR FIXTURE. This
        // one exists to prove it handles a REAL bzImage — the single thing
        // a fixture cannot establish. So a parse failure HERE is the exact
        // outcome the test was written to catch, and returning on it made
        // the oracle green for the one reason it exists.
        //
        // That is the other half of the defect this test already had: the
        // first version hardcoded the answer and could not see the machine
        // move; the second could not see the parser break. Both are an
        // oracle consulting nothing.
        //
        // Rust has no skipped state, so an unavailable oracle and a
        // passing one look identical from the outside — which is how five
        // exits went unnoticed. Each says so on the way out.
        let Ok(bytes) = std::fs::read(p) else {
            eprintln!("SKIP oracle: {} unreadable (absent, or 0600 root)", p.display());
            return;
        };
        let ours = bzimage_release(&bytes).unwrap_or_else(|e| panic!(
            "PARSER FAILED ON A REAL KERNEL: bzimage_release({}) -> {e}. This is the \
             one failure this test exists to catch; a fixture cannot establish it.",
            p.display()));

        let Ok(out) = std::process::Command::new("file").arg("-b").arg(p).output() else {
            eprintln!("SKIP oracle: `file` not spawnable");
            return;
        };
        if !out.status.success() {
            eprintln!("SKIP oracle: `file` exited {}", out.status);
            return;
        }
        let said = String::from_utf8_lossy(&out.stdout);
        // `file` prints "... version 7.0.0-29-generic (buildd@...) ..."
        let Some(theirs) = said.split_whitespace()
            .skip_while(|w| *w != "version").nth(1)
        else {
            eprintln!("SKIP oracle: no \"version\" token in `file` output: {}", said.trim());
            return;
        };
        eprintln!("ORACLE: parser {ours:?} vs file {theirs:?}");

        assert_eq!(ours, theirs,
                   "our reader and `file` disagree on {}: we say {ours:?}, \
                    file says {theirs:?} (full: {})", p.display(), said.trim());
    }
}
