//! rotten-apple CLI.
//!
//! One binary, multiple subcommands. Subcommands grow as crates land
//! (`detect` and `manifest validate` ship with this skeleton; `lift`,
//! `unlift`, `verify`, `wizard`, `harness`, `orchestrator` follow per
//! the roadmap).

use clap::{Parser, Subcommand, ValueEnum};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

mod build_dom0;
mod build_receipt;
mod enroll;
mod guest_unlock;
mod input_clone;
mod sleep;
mod key_bridge;
mod alsa;
mod passthrough;
mod power;
mod sound;
mod submit;
mod gpu;
mod manage;
mod pci;
mod usb;
mod usbip_yubikey;
mod virtio_screen;

use rotten_apple_backend::HypervisorBackend;
use rotten_apple_backend_xen::XenBackend;
use rotten_apple_bootstrapper::boot_mode;
use rotten_apple_detect::{CpuTopology, Detection, LiftReadiness, plan};
use rotten_apple_manifest::{BackendCapabilities, Profile};

#[derive(Parser)]
#[command(
    name = "rotten-apple",
    version,
    about = "Hypervisor-agnostic resource orchestrator for Linux + Windows guests.",
    long_about = "rotten-apple lifts a stock Ubuntu install onto a thin hypervisor \
                  (Xen today, Hyper-V later) and presents Linux + Windows + appliance \
                  guests as a unified desktop. See design/architecture.md for the \
                  contract; ROADMAP.md for what's done and next."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Inspect host state: distro, UEFI, IOMMU, GPU, disk space, etc.
    Detect,

    /// Hand a real PCI function to a PVH guest that has not started yet, and
    /// serve it until the guest is gone (dom0; the cockpit runs this).
    Passthrough {
        domid: u32,
        /// The function's address in dom0, e.g. 0000:00:02.1
        bdf: String,
        /// The PCI slot the guest finds it in, 2 to 6.
        #[arg(long, default_value_t = 2)]
        slot: u8,
    },

    /// Be a guest's sound card, playing on dom0's. The cockpit starts this.
    #[command(hide = true)]
    Sound {
        #[arg(required_unless_present = "list")]
        domid: Option<u32>,
        /// Only say what there is to play on and to record from.
        #[arg(long)]
        list: bool,
    },

    /// Let the computer sleep: `sleep now`, or whenever the lid is closed.
    Sleep {
        #[command(subcommand)]
        action: Option<sleep::Action>,
    },

    /// Give a running guest a PCI device, or take it back.
    Pci {
        #[command(subcommand)]
        action: Option<pci::Action>,
    },

    /// The second graphics card: who has it, and who waits.
    Gpu {
        #[command(subcommand)]
        action: Option<gpu::Action>,
    },

    /// Guests that may manage this machine.
    Manage {
        #[command(subcommand)]
        action: Option<manage::Action>,
    },

    /// USB devices: what is plugged in, and which guest has it.
    Usb {
        #[command(subcommand)]
        action: Option<usb::Action>,
    },

    /// Show a guest the laptop's batteries. The cockpit starts this.
    #[command(hide = true)]
    Power { domid: u32 },

    /// Interim guest-desktop presenter (dom0): minimal VNC client that
    /// paints a guest's headless desktop onto /dev/fb0 (VT2) and injects
    /// dom0's keyboard (grabbed) + mouse. Super+Shift+Esc detaches back to
    /// the cockpit on VT1. The product path is the displif presenter (#19);
    /// this exists so a desktop reaches the panel with no reboot.
    Fbview {
        /// VNC server address, e.g. 10.42.0.125:5900 (the guest's vif IP)
        addr: String,
        /// Handshake only: print the server's geometry and exit. Safe
        /// anywhere — needs no framebuffer, no VT, no input devices.
        #[arg(long)]
        probe: bool,
    },

    /// displif backend daemon (dom0, #19 increment 1): drives the XenBus
    /// handshake for a vdispl device against the guest's drm_xen_front,
    /// to Connected — the point where the guest grows a real /dev/dri
    /// card. Pair with `xl vdispl-attach <domid> connectors='0:WxH'`.
    /// Frame presentation is the next increment.
    Presenter {
        /// Frontend domain id (the guest showing the desktop).
        domid: u32,
        /// vdispl device id (default 0, the first display device).
        #[arg(long, default_value_t = 0)]
        devid: u32,
        /// VT to take over for the desktop (KD_GRAPHICS). Default 2 keeps
        /// the cockpit on tty1; the presenter restores it on exit.
        #[arg(long, default_value_t = 2)]
        vt: i32,
        /// Drive the panel but leave dom0's keyboard/mouse alone. For
        /// debugging what the panel actually shows while the operator is
        /// still using dom0's console — grabbing input would cut off the
        /// very session asking the question.
        #[arg(long)]
        no_input: bool,
        /// PROVE-FIRST MODE: never touch the panel. Frames are counted,
        /// measured for actual content, and the first few dumped here as
        /// PPM. Use this to confirm the guest is really drawing before
        /// letting the presenter own the screen.
        #[arg(long)]
        capture: Option<PathBuf>,
        /// Give the guest a virtio-gpu instead of serving vdispl. Only for a
        /// guest that is still paused: it looks for PCI devices once, at boot.
        #[arg(long, conflicts_with = "capture")]
        virtio_gpu: bool,
    },

    /// TPM-sealed key delivery so a guest's LUKS disk unlocks without a
    /// passphrase: `enroll` (install time), `prepare` (dom0 boot),
    /// `release` (after the guest has read the key).
    GuestUnlock {
        #[command(subcommand)]
        action: guest_unlock::Action,
    },

    /// Guest-side USB key-bridge watcher (ruling 3f874cdb): keeps a
    /// Yubico master signing key attached from dom0 into THIS guest,
    /// mirroring dom0's own usb-key-export.sh — rediscover fresh every
    /// ~3s, remember nothing, because the busid renumbers on every
    /// replug. Installed as a root systemd unit by `rotten-apple
    /// install`; `seal` performs no privileged action anymore — it only
    /// checks whether this watcher has done its job.
    KeyBridge {
        /// Run the watch loop forever. A flag rather than a bare
        /// subcommand so a future one-shot `key-bridge status` has room
        /// to land beside it without a breaking rename.
        #[arg(long)]
        watch: bool,
        /// Block until the bridged key is visible, then exit 0 — the unit
        /// display-manager waits behind, so the greeter never appears
        /// before the key that is the ONLY way to answer it (ruling
        /// eb9e6e03). Exits 0 on every path including timeout: a gate that
        /// can hang boot is worse than the race it closes. Returns
        /// immediately when no hypervisor is under us, so the same unit on
        /// the same shared rootfs costs a bare-metal boot nothing.
        #[arg(long)]
        gate: bool,
        /// How long `--gate` waits before giving up and releasing the
        /// login screen anyway.
        #[arg(long, default_value_t = 45)]
        timeout_secs: u64,
        /// The desktop user whose hidraw ACL gets re-applied after every
        /// attach. Baked into the systemd unit at install time — a root
        /// daemon started by systemd has no SUDO_USER to fall back on.
        #[arg(long)]
        user: String,
    },

    /// Guest-side evdev cloning client: connects to dom0's presenter
    /// (evclone) and re-creates its touchpad/touchscreen/mice through
    /// uinput so the guest's own libinput drives them. Runs as a root
    /// systemd unit; a no-op (exit 0) on bare metal and in dom0.
    InputClone {
        /// dom0's evclone endpoint.
        #[arg(long, default_value = "10.42.0.1:7845")]
        connect: String,
    },

    /// Print this node's mesh identity: NodeId + Ed25519 pubkey
    /// fingerprint. Bootstraps the keypair on first run (writes to
    /// /var/lib/rotten-apple/node.key, mode 0600). Use this to wire
    /// up `[[peers]]` entries on other nodes — paste the hex pubkey
    /// into their mesh.toml.
    NodeInfo {
        /// Override key path (default: /var/lib/rotten-apple/node.key).
        /// Useful in tests / dev — production should use the default.
        #[arg(long)]
        key_path: Option<PathBuf>,
        /// Override node-id file path (default: /etc/rotten-apple/node-id).
        #[arg(long)]
        node_id_path: Option<PathBuf>,
        /// Print the full pubkey hex in addition to the short fingerprint.
        /// Required when registering this node in another node's mesh.toml
        /// under `trust.mode = "config"`.
        #[arg(long)]
        full_pubkey: bool,
    },

    /// Lift-specific probes: partition layout, LUKS, IOMMU groups, GRUB.
    LiftReadiness,

    /// Will the hypervisor on the ESP still boot, and is it still the one we
    /// signed? Read-only, no root, runs identically here and inside dom0.
    ///
    /// Answers TWO questions, because a signature-only check reports green
    /// while the machine runs a stale hypervisor with a reseal primed to
    /// break it: (1) is the ESP artifact signed, (2) has the package binary
    /// moved since that artifact was signed.
    ///
    /// Exit codes keep findings and inabilities apart: 0 clean, 1 a finding
    /// about the machine, 2 something we could not establish. A caller must
    /// never read 2 as "fine" or as "broken".
    CheckBoot {
        /// ESP mount point (default: /boot/efi).
        #[arg(long, value_name = "PATH")]
        esp: Option<PathBuf>,
        /// Where the hypervisor package lives (default: /boot).
        #[arg(long, value_name = "PATH")]
        boot: Option<PathBuf>,
    },

    /// Snapshot firmware + shim state and diff it against a recorded
    /// baseline; flag shim debug toggles (SHIM_VERBOSE can hang the boot).
    /// Read-only. Exit 0 clean, 1 drift or warnings, 2 could not read
    /// enough to judge.
    FirmwareDrift {
        /// Write the current snapshot as the new baseline.
        #[arg(long)]
        record: bool,
        /// Baseline file (default: /var/lib/rotten-apple/firmware-baseline.tsv).
        #[arg(long, value_name = "PATH")]
        baseline: Option<PathBuf>,
    },

    /// PROVE the way back before spending a Xen boot, and back up Ubuntu's
    /// own boot files so the one real failure path is recoverable.
    ///
    /// Read-only apart from the backup, which is written OUTSIDE the ESP.
    /// Exit code is the verdict: 0 clear, 1 warnings, 2 something could not
    /// be checked, 3 do not boot.
    Preflight {
        /// ESP mount point (default: /boot/efi).
        #[arg(long, value_name = "PATH")]
        esp: Option<PathBuf>,
        /// Where to write the backup (default: /var/lib/rotten-apple).
        /// Refused if it lives on the ESP — the failure this guards
        /// against is damage to that filesystem.
        #[arg(long, value_name = "PATH")]
        backup_to: Option<PathBuf>,
        /// Check only; write no backup.
        #[arg(long)]
        no_backup: bool,
    },

    /// Print what `lift` WOULD do on this host, without touching anything.
    /// Reads /proc/self/mountinfo, /dev/disk/by-uuid, and the host's
    /// running kernel to fill in the install plan, then renders it.
    /// Includes the recommended dom0/domU resource split.
    PlanLift,

    /// Execute the lift: turn this Ubuntu install into a ThinDom0 host.
    /// Builds a tiny dom0 cpio.gz (mmdebstrap + busybox + xen-tools +
    /// rotten-apple), drops a GRUB entry that boots Xen + that cpio.gz,
    /// stages the user-desktop guest manifest. Defaults to dry-run.
    /// Bare-metal Ubuntu menuentry is preserved as the recovery path.
    Lift {
        /// Actually run the steps. Without this, prints the steps and exits.
        #[arg(long)]
        execute: bool,
        /// Recovery mode: skip apt-install + rootfs build + kernel copy.
        /// Just rewrite /etc/grub.d/41_rotten_apple_thindom0, run
        /// update-grub, and verify dual entries. Use after a previous
        /// `--execute` got far enough to land the cpio.gz but the GRUB
        /// step bombed (e.g. a renderer bug). Implies `--execute`.
        #[arg(long)]
        grub_only: bool,
        /// Write the /init script (render_init_script()) to PATH and exit
        /// immediately — no root, no mmdebstrap, no filesystem writes.
        /// Lets scripts/simulate_thindom0_qemu.sh's --init-overlay swap a
        /// fixed /init into a previously-staged cpio without a rebuild.
        #[arg(long, value_name = "PATH")]
        emit_init: Option<PathBuf>,
        /// Write the guest's early screen and keyboard drivers, for the kernel
        /// `--kver`, to PATH and exit. For the simulator, like --emit-init.
        #[arg(long, value_name = "PATH", requires = "kver")]
        emit_guest_early: Option<PathBuf>,
        #[arg(long, value_name = "VERSION")]
        kver: Option<String>,
        /// Write the guest's battery table, as an initrd, to PATH and exit.
        /// For the simulator, like --emit-init.
        #[arg(long, value_name = "PATH")]
        emit_guest_power: Option<PathBuf>,
        /// Put what dom0 needs for sound on this host under DIR and exit.
        /// For the simulator, like --emit-init.
        #[arg(long, value_name = "DIR")]
        emit_sound: Option<PathBuf>,
    },

    /// Enroll a signing identity into the release/stage trust root
    /// (release-signing/allowed_signers). Walks tier choice (hardware
    /// FIDO2 / software ed25519 / none), generates the key, REBUILDS the
    /// trust root from every on-disk .pub (never appends), and closes
    /// with a sign→verify round-trip through both verifiers. The key is
    /// an AUTHORING credential: no tier ever gates booting.
    Enroll {
        /// Fleet key home holding the handles + .pub files — OUTSIDE every
        /// repo. Default: ~/.ssh/asuramaya-master.
        #[arg(long)]
        dir: Option<PathBuf>,
        /// The trust-root file to (re)write — the ONLY signing artifact a
        /// repo carries; each pin line embeds the full public key.
        #[arg(long, default_value = "release-signing/allowed_signers")]
        signers_out: PathBuf,
        /// Trust posture. Prompted interactively when omitted.
        #[arg(long, value_enum)]
        tier: Option<enroll::Tier>,
        /// Identity number to enroll. Default: max existing + 1 (numbers
        /// are identity history — gaps from revoked keys are never
        /// reused). Re-using an existing number REPLACES that pin.
        #[arg(long)]
        number: Option<u32>,
        /// FIDO2 application (RP ID) for the hardware tier. Default:
        /// ssh:<user>-master-<n> — numbered so credentials read
        /// distinctly when browsing the device.
        #[arg(long)]
        application: Option<String>,
        /// Skip confirmations (the PIN/touch prompts still happen).
        #[arg(long)]
        yes: bool,
    },

    /// Build a new dom0 boot cpio from INSIDE the guest (dev-from-inside,
    /// #20). Default is a fast REPACK: unpack the current dom0 image, swap
    /// in a freshly-built rotten-apple binary, repack — seconds, no mirror.
    /// Fetch the current image once from dom0 over dropbear (the command
    /// prints how). Follow with `seal`.
    BuildDom0 {
        /// The current dom0 cpio to repack (fetch from dom0:
        /// /boot/efi/EFI/xen/initrd.cpio.gz over dropbear).
        #[arg(long)]
        from: Option<PathBuf>,
        /// Binary to bake in. Default: the running executable (so a dev
        /// `cargo build --release && target/release/rotten-apple build-dom0`
        /// bakes what they just built).
        #[arg(long)]
        binary: Option<PathBuf>,
        /// Output cpio path. Default: /run/rotten-apple/build/thin-dom0.cpio.gz.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Full rebuild via mmdebstrap from lift-inputs.json (suite/module
        /// changes). Not wired yet — repack is the dev loop.
        #[arg(long)]
        full: bool,
    },

    /// Emit the binary-owned baked artifacts: /init and the RA scripts this
    /// binary renders from its own compile-time constants. Plumbing for
    /// build-dom0's repack — the BAKED binary emits its own boot files, so
    /// the binary and /init are versioned together by construction and can
    /// never skew (thread b93d0499).
    EmitBaked {
        /// Artifact name to print on stdout (see --list for the names).
        name: Option<String>,
        /// List the artifacts: name, tree path, mode.
        #[arg(long)]
        list: bool,
        /// Write ALL artifacts into a rootfs tree rooted at this directory.
        #[arg(long, value_name = "DIR")]
        into: Option<PathBuf>,
    },

    /// Regenerate `/etc/rotten-apple/user-desktop.toml` (+ the visible/
    /// debug sibling) in an unpacked dom0 rootfs tree from its persisted
    /// host facts (lift-inputs.json v2+), or — for an image lifted before
    /// v2 existed — by parsing them back out of the tree's own currently-
    /// deployed manifest. Plumbing for build-dom0's repack: invoked on the
    /// TARGET binary (like `emit-baked`) so config always renders with the
    /// SAME binary as /init, never build-dom0's own running process
    /// (thread 94e6c9b8).
    EmitUserDesktopManifest {
        /// Unpacked dom0 rootfs tree to read from and write into.
        #[arg(long, value_name = "DIR")]
        root: PathBuf,
    },

    /// Seal a candidate with the master key — the mudra-shaped signer for
    /// dev-from-inside (#20), and (ruling 875f4b8b) the ONE operator-
    /// facing verb for shipping a dev build: `submit` no longer exists as
    /// a separate command. Shells to `ssh-keygen -Y sign` under the
    /// rotten-apple-stage namespace; never holds key material, and the one
    /// act it will not do is the touch (that is the operator's hand).
    ///
    /// FOUR modes:
    /// - ASSETS given (the courier / non-dom0-core rune): assembles a
    ///   candidate, pushes it to dom0's pending area over ssh (ruling
    ///   943edd00 — no shared outbox block device), then signs the
    ///   SHA256SUMS it just computed locally and pushes the signature —
    ///   one command, one touch. Pass --sig to attach a signature made
    ///   elsewhere instead (skips local signing — the courier case).
    /// - --sums PATH: signs that file in place; delivery to dom0 is yours
    ///   (the mudra-desk / any-machine-with-a-key courier flow).
    /// - neither, no --pending (the everyday rune, operator-directed
    ///   2026-07-22): reads the receipt `build-dom0` just wrote — path,
    ///   hash, kind — and seals THAT, so the operator never retypes a
    ///   60-character path. Refuses if the file changed since the build,
    ///   or if that candidate is already promoted on dom0.
    /// - --pending: the recovery path — signs whatever's already
    ///   pending-and-unsigned on dom0, for when a push landed but signing
    ///   didn't. This was the zero-arg default before 2026-07-22; the
    ///   build→seal loop is the common case now, so it owns the short
    ///   form and recovery takes the explicit flag.
    ///
    /// Run WITHOUT sudo except for --sums: the push goes over YOUR ssh
    /// key (via your agent), which sudo's $HOME=/root can't reach.
    Seal {
        /// Asset files to push (flat basenames become the candidate's
        /// asset names — for a dom0-core update: vmlinuz, initrd.cpio.gz,
        /// …). Omit to sign what's already pending on dom0, or pair with
        /// --sums to sign a specific file instead.
        assets: Vec<PathBuf>,
        /// Candidate kind, e.g. "dom0-core" or "daemon:orchestratord".
        /// Only meaningful with ASSETS.
        #[arg(long, default_value = "dom0-core")]
        kind: String,
        /// Sign this SHA256SUMS file directly (the courier/mudra-desk
        /// flow — the .sig lands beside it, delivery is yours) instead of
        /// pushing ASSETS or signing what's pending on dom0.
        #[arg(long, conflicts_with = "assets")]
        sums: Option<PathBuf>,
        /// SSHSIG namespace. Default rotten-apple-stage (the boot-asset
        /// gate); rotten-apple-release for distribution artifacts.
        #[arg(long, default_value = rotten_apple_signing::NS_STAGE)]
        namespace: String,
        /// Signing key handle (ssh-keygen -f). Default: the canonical fleet
        /// key home's first handle (~/.ssh/asuramaya-master/id_asuramaya_master_1),
        /// overridable by MUDRA_SIGN_KEY for parity with the mudra desk.
        #[arg(long)]
        key: Option<PathBuf>,
        /// Which enrolled master key you plugged in (1-4). Each handle is
        /// bound to ONE physical key — `-n 4` signs with handle _4.
        /// Shorthand for --key <key-home>/id_asuramaya_master_<n>.
        #[arg(long, short = 'n', conflicts_with = "key")]
        key_number: Option<u32>,
        /// With ASSETS, or the zero-arg receipt flow: local candidate
        /// directory name (default: the kind). With --pending: the
        /// candidate id to disambiguate, only needed when more than one
        /// pending candidate qualifies.
        #[arg(long)]
        label: Option<String>,
        /// A pre-made SHA256SUMS.sig to push alongside ASSETS instead of
        /// signing locally — the guest is a courier, never a signer, in
        /// this mode (verification is dom0's). Only meaningful with
        /// ASSETS.
        #[arg(long)]
        sig: Option<PathBuf>,
        /// Remove this guest's local push scratch first. With ASSETS,
        /// cleans then continues; alone, just cleans. dom0's single-
        /// candidate-per-kind reap (after every push) is what actually
        /// supersedes anything already pending on dom0's side.
        #[arg(long)]
        clean: bool,
        /// Recovery path: sign whatever's already pending-and-unsigned on
        /// dom0, instead of reading build-dom0's receipt. This was the
        /// zero-arg default before 2026-07-22 — reach for it when a push
        /// landed but the sign step didn't (the touch failed, or was
        /// interrupted), not for the everyday build→seal loop.
        #[arg(long, conflicts_with_all = ["assets", "sums"])]
        pending: bool,
    },

    /// Operate on profile manifests.
    Manifest {
        #[command(subcommand)]
        action: ManifestAction,
    },

    /// Xen backend smoke tests — talk to libxl directly.
    Xen {
        #[command(subcommand)]
        action: XenAction,
    },

    /// Manage the local image catalog: pull cloud images, list, remove.
    /// The catalog lives at /var/lib/rotten-apple/images/index.toml and
    /// is the input to `instance new` (separate command).
    Image {
        #[command(subcommand)]
        action: ImageAction,
    },

    /// Manage instances: a base image plus a copy-on-write overlay equals
    /// a domain that can be created, started, destroyed, forked without
    /// touching the base. Sub-second create.
    Instance {
        #[command(subcommand)]
        action: InstanceAction,
    },

    /// Install or update rotten-apple system-wide. Idempotent and
    /// self-verifying: detects what's already done, only does what's
    /// needed, ends with a daemon round-trip smoke test. Use this for
    /// every build update — `rotten-apple update` is an alias.
    ///
    /// Steps (each conditional):
    ///   · cli + orchestratord + mcp binaries → /usr/local/bin
    ///   · desktop launcher
    ///   · legacy --check systemd unit removed
    ///   · daemon stopped, binary swapped, restarted
    ///   · ~/.claude.json gets mcpServers.rotten-apple (created if absent)
    ///   · GRUB cmdline refreshed if drifted (update-grub if so)
    ///   · daemon round-trip verified
    Install {
        /// Print steps without acting.
        #[arg(long)]
        dry_run: bool,
    },

    /// Alias for `install` — same code path, intent-explicit name for
    /// "I'm refreshing a working install with a new build."
    Update {
        /// Print steps without acting.
        #[arg(long)]
        dry_run: bool,
    },

    /// Interactive TUI cockpit. Auto-detects host state: shows the
    /// pre-lift inspection + lift action on a virgin Ubuntu, an
    /// awaiting-reboot screen if Xen is installed but not booted,
    /// or the live domain UI in dom0.
    Cockpit {
        /// Manifest used by the [c]reate keybinding (Active mode) and
        /// installed into dom0 by the lift (PreLift mode).
        ///
        /// Default = the user-desktop GUEST, never active.toml: active.toml
        /// describes dom0 itself, and a cockpit that defaults to it will
        /// happily offer "press ENTER to create dom0" — which is exactly
        /// what metal boot #6 did after a console-attach bounce re-exec'd
        /// the cockpit without --manifest (2026-07-14).
        #[arg(long, default_value = "/etc/rotten-apple/user-desktop.toml")]
        manifest: PathBuf,
        /// Path to the orchestrator binary the lift will install into
        /// dom0. If omitted, the cockpit looks next to itself.
        #[arg(long)]
        orchestrator: Option<PathBuf>,
    },

    /// Toggle the next-boot UI between the standard Ubuntu desktop and
    /// rotten-apple's cockpit on tty1. Reversible. Reboot to apply.
    ///
    ///   cockpit  — mask the display manager + drop a getty@tty1 override
    ///              that execs `rotten-apple cockpit` directly.
    ///   desktop  — undo the above; restore normal boot.
    ///   status   — print the current setting (no side-effects).
    BootMode {
        /// Which boot mode to set, or `status` to query.
        target: BootModeArg,
        /// After a successful cockpit/desktop change, run `systemctl reboot`.
        /// One-command "flip and go" — typing-friendly when no clipboard.
        #[arg(long)]
        reboot: bool,
        /// Console font loaded by `setfont` before cockpit starts on tty1.
        /// Default `Uni3-TerminusBold32x16` is large + Unicode-capable;
        /// good for 4K. Try `Uni3-TerminusBold24x12` on 1080p, or
        /// `Lat15-TerminusBold20x10` if the default is too big. Only
        /// meaningful with the `cockpit` target.
        #[arg(long, default_value = "Uni3-TerminusBold32x16")]
        font: String,
    },

    /// One-command "I just changed code, push the new build to my host".
    /// Runs `cargo build --workspace --release` from the source dir, then
    /// re-execs as `sudo rotten-apple update` to install the fresh binary.
    /// Single password prompt; fewer keystrokes than the manual sequence.
    Rebuild {
        /// Path to the workspace root. Default: walk up from CWD looking
        /// for the workspace's Cargo.toml. Fails clearly if not found.
        #[arg(long)]
        source: Option<PathBuf>,
    },

    /// One-command panic-button: undo cockpit-boot mode, unmask gdm,
    /// start the graphical session. Use this to escape a stranded
    /// cockpit-on-tty1 state without remembering the three-step dance.
    Recover,

    /// Print a non-TUI diagnostic of what cockpit-boot would do right
    /// now: detection summary, daemon socket reachability, libxl status,
    /// last few cockpit boot-log lines. Safe to run from any shell —
    /// useful from a recovery getty when cockpit's TUI itself fails.
    CockpitDiag,

    /// dom0 memory governor loop (internal — spawned from /init on a
    /// ThinDom0). dom0 boots high enough to unpack the initramfs, then this
    /// balloons Domain-0 down to a steady floor and back up on demand, using
    /// `xl mem-set 0`. Runs until killed. Defaults mirror the ThinDom0
    /// doctrine (1 GiB steady) and the `dom0_mem=...,max:` cmdline ceiling;
    /// keep `--max-mb` in sync with that ceiling.
    Dom0Memd {
        #[arg(long, default_value_t = 1024)]
        steady_mb: u64,
        #[arg(long, default_value_t = 4096)]
        max_mb: u64,
        #[arg(long, default_value_t = 256)]
        per_guest_mb: u64,
        /// Grow when MemAvailable drops below this many MiB (absolute, not a
        /// percent — a percent of a shrinking denominator approves its own
        /// starvation).
        #[arg(long, default_value_t = 384)]
        grow_below_avail_mb: u64,
        /// Reclaim toward the floor only while MemAvailable exceeds this
        /// many MiB.
        #[arg(long, default_value_t = 768)]
        shrink_above_avail_mb: u64,
        /// Floor margin above dom0's used memory — protects the RAM-rooted
        /// initramfs and absorbs the balloon's command-vs-MemTotal bias.
        #[arg(long, default_value_t = 512)]
        headroom_mb: u64,
        #[arg(long, default_value_t = 256)]
        step_mb: u64,
        #[arg(long, default_value_t = 128)]
        dead_band_mb: u64,
        #[arg(long, default_value_t = 2)]
        tick_secs: u64,
        /// Directory of create-in-flight reservation files (#17). The
        /// governor sums active reservations into its floor and suppresses
        /// shrink while any is held, so a guest create can't race a dom0
        /// balloon-down. Empty string disables the channel.
        #[arg(long, default_value = rotten_apple_dom0_memd::DEFAULT_RESERVATIONS_DIR)]
        reservations_dir: String,
    },
}

/// CLI-side enum for `rotten-apple boot-mode <…>`. Mirrors
/// `boot_mode::BootMode` but adds a `Status` query variant. Kept in
/// main.rs because clap's ValueEnum derive lives at the binary edge.
#[derive(Debug, Clone, Copy, ValueEnum)]
enum BootModeArg {
    /// Mask the DM + override getty@tty1 to spawn the cockpit.
    Cockpit,
    /// Restore normal Ubuntu desktop boot.
    Desktop,
    /// Print the current boot mode without changing it.
    Status,
}

#[derive(Subcommand)]
enum XenAction {
    /// List domains visible to dom0 via libxl.
    List,

    /// Attempt to create a guest from a manifest. Will fail with a typed
    /// error on non-Xen hosts; useful for proving the path is wired
    /// before the lift.
    TryCreate {
        /// Path to a manifest TOML file.
        path: PathBuf,
    },
}

#[derive(Subcommand)]
enum ManifestAction {
    /// Load a manifest TOML and validate against reference backend caps.
    Validate {
        /// Path to a manifest TOML file.
        path: PathBuf,
    },
}

#[derive(Subcommand)]
enum ImageAction {
    /// Print the catalog's current entries.
    List,

    /// Download a known cloud image and register it in the catalog.
    /// Names are shorthand like `ubuntu:24.04`; see `image list-known`.
    Pull {
        /// Source shorthand (e.g. `ubuntu:24.04`, `debian:12`).
        name: String,
        /// Print the curl invocation without downloading.
        #[arg(long)]
        dry_run: bool,
    },

    /// Remove an entry from the catalog and unlink its backing file.
    Rm {
        /// Catalog entry name (the `name` field in index.toml).
        name: String,
    },

    /// Print the hard-coded list of supported sources.
    ListKnown,
}

#[derive(Subcommand)]
enum InstanceAction {
    /// Create a new instance: write a CoW overlay on top of <base>, drop
    /// a generated Profile manifest into /etc/rotten-apple/manifests.d/,
    /// then ask orchestratord to start it. Use `--no-start` to skip the
    /// daemon hop and start the instance later.
    New {
        /// Instance id — also the manifest filename and registry key.
        id: String,
        /// Base image catalog entry (must exist; pull with `image pull`).
        #[arg(long)]
        base: String,
        /// Memory in MB. Defaults to 4096.
        #[arg(long)]
        memory: Option<u64>,
        /// Virtual CPU count. Defaults to 2.
        #[arg(long)]
        vcpus: Option<u32>,
        /// Mark for auto-cleanup on shutdown.
        #[arg(long)]
        ephemeral: bool,
        /// Print steps without writing anything.
        #[arg(long)]
        dry_run: bool,
        /// Skip the post-create domain.create call to the daemon.
        #[arg(long)]
        no_start: bool,
    },

    /// Fork an existing instance: create a child overlay backed by the
    /// parent's overlay. The parent SHOULD NOT be running at the moment
    /// of fork — qcow2 backing-file integrity requires the parent
    /// quiesced.
    Fork {
        parent_id: String,
        new_id: String,
        /// Print steps without writing anything.
        #[arg(long)]
        dry_run: bool,
    },

    /// Destroy an instance: unlink overlay + manifest, drop from registry.
    Rm {
        id: String,
        /// Print steps without acting.
        #[arg(long)]
        dry_run: bool,
    },

    /// List registered instances.
    List,

    /// Start an existing instance via the daemon (`domain.create` against
    /// the generated manifest). Convenience for the `--no-start` path.
    Start {
        id: String,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Detect => cmd_detect(),
        Commands::NodeInfo { key_path, node_id_path, full_pubkey } =>
            cmd_node_info(key_path, node_id_path, full_pubkey),
        Commands::LiftReadiness => cmd_lift_readiness(),
        Commands::CheckBoot { esp, boot } => cmd_check_boot(esp, boot),
        Commands::FirmwareDrift { record, baseline } => cmd_firmware_drift(record, baseline),
        Commands::Preflight { esp, backup_to, no_backup } =>
            cmd_preflight(esp, backup_to, no_backup),
        Commands::PlanLift => cmd_plan_lift(),
        Commands::Lift { emit_guest_power: Some(path), .. } => {
            match std::fs::write(&path, rotten_apple_bootstrapper::guest_early::power_archive()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => { eprintln!("{}: {e}", path.display()); ExitCode::FAILURE }
            }
        }
        Commands::Lift { emit_sound: Some(dir), .. } => {
            let loaded = rotten_apple_bootstrapper::thin_dom0::host_loaded_modules();
            match rotten_apple_bootstrapper::sound::bundle(&dir, &loaded) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => { eprintln!("{}: {e}", dir.display()); ExitCode::FAILURE }
            }
        }
        Commands::Lift { execute, grub_only, emit_init, emit_guest_early, kver, emit_sound: None, emit_guest_power: None } => match (emit_init, emit_guest_early) {
            (Some(path), _) => cmd_emit_init(&path),
            (None, Some(path)) => {
                let (archive, missing) = rotten_apple_bootstrapper::thin_dom0_rootfs::guest_early_archive(&kver.unwrap_or_default());
                if !missing.is_empty() { eprintln!("missing: {missing:?}"); }
                match std::fs::write(&path, archive) {
                    Ok(()) if missing.is_empty() => ExitCode::SUCCESS,
                    Ok(()) => ExitCode::FAILURE,
                    Err(e) => { eprintln!("{}: {e}", path.display()); ExitCode::FAILURE }
                }
            }
            (None, None) => cmd_lift(!execute && !grub_only, grub_only),
        },
        Commands::Enroll { dir, signers_out, tier, number, application, yes } =>
            enroll::cmd_enroll(
                dir.unwrap_or_else(rotten_apple_signing::enroll::default_key_home),
                signers_out, tier, number, application, yes,
            ),
        Commands::BuildDom0 { from, binary, out, full } =>
            build_dom0::cmd_build_dom0(from, binary, out, full),
        Commands::EmitBaked { name, list, into } => cmd_emit_baked(name, list, into),
        Commands::EmitUserDesktopManifest { root } => cmd_emit_user_desktop_manifest(&root),
        Commands::Seal { assets, kind, sums, namespace, key, key_number, label, sig, clean, pending } =>
            submit::cmd_seal(assets, kind, sums, namespace, key, key_number, label, sig, clean, pending),
        Commands::Manifest { action } => match action {
            ManifestAction::Validate { path } => cmd_manifest_validate(&path),
        },
        Commands::Xen { action } => match action {
            XenAction::List              => cmd_xen_list(),
            XenAction::TryCreate { path } => cmd_xen_try_create(&path),
        },
        Commands::Image { action } => match action {
            ImageAction::List              => cmd_image_list(),
            ImageAction::Pull { name, dry_run } => cmd_image_pull(&name, dry_run),
            ImageAction::Rm { name }       => cmd_image_rm(&name),
            ImageAction::ListKnown         => cmd_image_list_known(),
        },
        Commands::Instance { action } => match action {
            InstanceAction::New {
                id, base, memory, vcpus, ephemeral, dry_run, no_start,
            } => cmd_instance_new(
                id, base, memory, vcpus, ephemeral, dry_run, no_start),
            InstanceAction::Fork { parent_id, new_id, dry_run } =>
                cmd_instance_fork(&parent_id, &new_id, dry_run),
            InstanceAction::Rm { id, dry_run } =>
                cmd_instance_rm(&id, dry_run),
            InstanceAction::List => cmd_instance_list(),
            InstanceAction::Start { id } => cmd_instance_start(&id),
        },
        Commands::Install { dry_run } => cmd_install(dry_run),
        Commands::Update  { dry_run } => cmd_install(dry_run),
        Commands::Cockpit { manifest, orchestrator } =>
            cmd_cockpit(manifest, orchestrator),
        Commands::Fbview { addr, probe } => {
            match rotten_apple_cockpit::fbview::run(&addr, probe) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("fbview: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Commands::Manage { action } => match manage::run(action.unwrap_or(manage::Action::List)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => { eprintln!("manage: {e}"); ExitCode::FAILURE }
        },
        Commands::Sleep { action } => match sleep::run(action.unwrap_or(sleep::Action::Status)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => { eprintln!("sleep: {e}"); ExitCode::FAILURE }
        },
        Commands::Pci { action } => match pci::run(action.unwrap_or(pci::Action::List)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => { eprintln!("pci: {e}"); ExitCode::FAILURE }
        },
        Commands::Gpu { action } => match gpu::run(action.unwrap_or(gpu::Action::Status)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => { eprintln!("gpu: {e}"); ExitCode::FAILURE }
        },
        Commands::Usb { action } => match usb::run(action.unwrap_or(usb::Action::List)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => { eprintln!("usb: {e}"); ExitCode::FAILURE }
        },
        Commands::Sound { domid, .. } => match domid.map_or_else(sound::list, sound::run) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("sound: {e}");
                ExitCode::FAILURE
            }
        },
        Commands::Power { domid } => match power::run(domid) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("power: {e}");
                ExitCode::FAILURE
            }
        },
        Commands::Passthrough { domid, bdf, slot } => match passthrough::run(domid, &bdf, slot) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("passthrough: {e}");
                ExitCode::FAILURE
            }
        },
        Commands::Presenter { domid, devid, vt, capture, no_input, virtio_gpu } => {
            match &capture {
                Some(d) => println!(
                    "==> presenter backend for domid {domid} devid {devid} \
                     (CAPTURE mode → {} — the panel is never touched)", d.display()),
                None => println!(
                    "==> presenter backend for domid {domid} devid {devid} (VT{vt})"),
            }
            // The presenter is a resident service (ruling 58b0d7e3): panel
            // POSSESSION and process LIFETIME are separate controls.
            //   - Super+Shift+Esc (break-glass, the only key dom0 swallows)
            //     clears `want`: panel + input return to the console, but
            //     the backend keeps serving so the guest desktop survives
            //     and its dbuf maps are never lost.
            //   - SIGUSR1 raises `want`: panel re-taken, last frame
            //     repainted instantly (cockpit's desktop key sends this).
            //   - SIGINT/SIGTERM quit outright, so `pkill` over SSH always
            //     works; the sink's Drop hands the VT back on every exit.
            //   - The sink still seizes the panel only on a real frame —
            //     no frame, no takeover (the black-screen incident rule).
            use std::sync::atomic::{AtomicBool, Ordering};
            use std::sync::{Arc, OnceLock};
            static QUIT: OnceLock<Arc<AtomicBool>> = OnceLock::new();
            static WANT: OnceLock<Arc<AtomicBool>> = OnceLock::new();
            let quit = Arc::new(AtomicBool::new(false));
            let want = Arc::new(AtomicBool::new(true));
            let _ = QUIT.set(quit.clone());
            let _ = WANT.set(want.clone());
            extern "C" fn stop(_: i32) {
                if let Some(q) = QUIT.get() {
                    q.store(true, Ordering::Relaxed);
                }
            }
            extern "C" fn retake(_: i32) { rotten_apple_presenter::front::ask(); }
            // Another desktop comes to the front.
            extern "C" fn give_way(_: i32) {
                if let Some(w) = WANT.get() {
                    w.store(false, Ordering::Relaxed);
                }
            }
            unsafe {
                let h = stop as *const () as usize;
                libc::signal(libc::SIGINT, h);
                libc::signal(libc::SIGTERM, h);
                libc::signal(libc::SIGUSR1, retake as *const () as usize);
                libc::signal(libc::SIGUSR2, give_way as *const () as usize);
            }
            // Before the first thread, because it forks. It takes nothing:
            // the panel is only opened once the hatch below is armed.
            let virtio = match virtio_gpu.then(|| virtio_screen::prepare(domid)).transpose() {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("presenter: virtio-gpu: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if capture.is_none() {
                rotten_apple_presenter::front::start(domid, want.clone(), |line| println!("    [presenter] {line}"));
            }
            // ARM THE ESCAPE HATCH FIRST — unconditionally, before anything
            // can take the panel (ruling 1b3c4cfa). Trap incident #2 cost a
            // power cycle because the watcher was spawned ONLY when input
            // forwarding was off: forwarding was attempted, failed on a
            // missing vkbd, and the panel was seized with no way out. The
            // hatch must never depend on another subsystem succeeding.
            // Coexistence with the forwarder is safe by EVIOCGRAB semantics
            // (see spawn_escape_watcher).
            let escape_armed = rotten_apple_presenter::displif_backend::spawn_escape_watcher(
                want.clone(),
                |line| println!("    [presenter] {line}"),
            );
            if escape_armed == 0 && capture.is_none() {
                eprintln!("presenter: REFUSING to run a panel session — no keyboard");
                eprintln!("could be watched for Super+Shift+Esc, so the screen could");
                eprintln!("not be dismissed. dom0 needs an input driver (psmouse/");
                eprintln!("i2c-hid/usbhid). Use --capture <dir> to prove frames without");
                eprintln!("the panel, or --no-input to serve while leaving it alone.");
                return ExitCode::from(2);
            }

            // The presenter owns input exactly when it owns the panel.
            //
            // dom0's keyboard is the SAME keyboard the operator is typing
            // into dom0's console with. Forwarding it un-grabbed delivers
            // every keystroke to BOTH the console and the guest's login
            // screen at once — so capture mode (a debug aid, run while the
            // operator is still working) forwards nothing, and panel mode
            // grabs while `want` holds and swallows Super+Shift+Esc on the
            // way past.
            if capture.is_none() && !no_input && rotten_apple_presenter::evclone::EVCLONE_ENABLED {
                // Pointer/touchpad/touchscreen clones for the guest's own
                // libinput — an independent thread: no client, or a client
                // that drops, never touches the panel.
                let (q, w) = (quit.clone(), want.clone());
                std::thread::spawn(move || {
                    rotten_apple_presenter::evclone::serve(
                        domid, w, q, |line| println!("    [presenter] {line}"));
                });
            }
            let question = virtio_screen::Shared::default();
            if capture.is_none() && !no_input {
                let q = quit.clone();
                let w = want.clone();
                let question = question.clone();
                std::thread::spawn(move || {
                    match rotten_apple_presenter::kbdif_backend::serve_input(
                        domid, 0, w, q, &|key| virtio_screen::tap(&question, key) || rotten_apple_presenter::front::tap(key),
                        |line| println!("    [presenter] {line}"),
                    ) {
                        Ok(()) => {}
                        // NOT fatal, and NOT silent: the panel is still
                        // dismissable (the watcher above is armed), but the
                        // guest will have no keyboard/mouse — say so loudly
                        // so nobody mistakes a dead desktop for a hung one.
                        Err(e) => {
                            println!("    [presenter] INPUT UNAVAILABLE: {e}");
                            println!("    [presenter] the guest will not receive keyboard \
                                      or mouse. Super+Shift+Esc still releases the panel.");
                        }
                    }
                });
            }
            // (No else-branch: the watcher is armed unconditionally above.
            // That coupling is exactly what trapped the operator.)
            if let Some(v) = virtio {
                return match virtio_screen::serve(v, domid, question, vt, escape_armed, want, quit) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(e) => {
                        eprintln!("presenter: virtio-gpu: {e}");
                        ExitCode::FAILURE
                    }
                };
            }
            let quit_check = quit.clone();
            let log = |line: &str| println!("    [presenter] {line}");
            let outcome = match capture {
                // Prove-first: a sink with no access to the panel at all.
                Some(dir) => {
                    match rotten_apple_presenter::displif_backend::CaptureSink::new(
                        dir, 8, |line| println!("    [presenter] {line}"),
                    ) {
                        Ok(sink) => rotten_apple_presenter::metal::run_backend(
                            domid, devid, sink,
                            move || quit_check.load(Ordering::Relaxed), log,
                        ),
                        Err(e) => {
                            eprintln!("presenter: cannot open capture dir: {e}");
                            return ExitCode::FAILURE;
                        }
                    }
                }
                None => {
                    // PanelSink = zero-copy KMS scanout (decision 92ca3e14)
                    // with FbdevSink underneath as the automatic CPU fallback.
                    match rotten_apple_presenter::displif_backend::PanelSink::open(
                        vt, want.clone(), |l: &str| println!("    [presenter] {l}"),
                    ) {
                        Ok(mut sink) => {
                            // Prove the hatch to the sink; without this it
                            // refuses the panel no matter how many frames
                            // arrive ("no escape, no takeover").
                            sink.arm_escape(escape_armed);
                            rotten_apple_presenter::metal::run_backend(
                                domid, devid, sink,
                                move || quit_check.load(Ordering::Relaxed), log,
                            )
                        }
                        Err(e) => {
                            eprintln!("presenter: cannot open panel (VT{vt}/fb0): {e}");
                            return ExitCode::FAILURE;
                        }
                    }
                }
            };
            match outcome {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("presenter: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Commands::GuestUnlock { action } => guest_unlock::run(action),
        Commands::KeyBridge { watch, gate, timeout_secs, user } =>
            key_bridge::cmd_key_bridge(watch, gate, timeout_secs, user),
        Commands::InputClone { connect } => input_clone::cmd_input_clone(&connect),
        Commands::BootMode { target, reboot, font } =>
            cmd_boot_mode(target, reboot, font),
        Commands::Rebuild { source } => cmd_rebuild(source),
        Commands::Recover => cmd_recover(),
        Commands::CockpitDiag => cmd_cockpit_diag(),
        Commands::Dom0Memd {
            steady_mb, max_mb, per_guest_mb, grow_below_avail_mb,
            shrink_above_avail_mb, headroom_mb, step_mb, dead_band_mb,
            tick_secs, reservations_dir,
        } => cmd_dom0_memd(
            steady_mb, max_mb, per_guest_mb, grow_below_avail_mb,
            shrink_above_avail_mb, headroom_mb, step_mb, dead_band_mb,
            tick_secs, reservations_dir),
    }
}

/// `rotten-apple dom0-memd` — run the dom0 memory governor. Returns only on a
/// fatal error (loop is otherwise infinite); a dead governor leaves dom0 at
/// its last size, which is safe, so /init does not respawn it.
#[allow(clippy::too_many_arguments)]
fn cmd_dom0_memd(
    steady_mb: u64, max_mb: u64, per_guest_mb: u64, grow_below_avail_mb: u64,
    shrink_above_avail_mb: u64, headroom_mb: u64, step_mb: u64,
    dead_band_mb: u64, tick_secs: u64, reservations_dir: String,
) -> ExitCode {
    let cfg = rotten_apple_dom0_memd::GovernorConfig {
        steady_mb, max_mb, per_guest_mb, grow_below_avail_mb,
        shrink_above_avail_mb, headroom_mb, step_mb, dead_band_mb,
        tick: std::time::Duration::from_secs(tick_secs),
        // Empty string → disable the reservation channel.
        reservations_dir: if reservations_dir.is_empty() {
            None
        } else {
            Some(std::path::PathBuf::from(reservations_dir))
        },
    };
    match rotten_apple_dom0_memd::run(cfg) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("dom0-memd: fatal: {e}");
            ExitCode::from(1)
        }
    }
}

/// Non-TUI diagnostic: tells you what cockpit-boot WOULD see right now,
/// without launching the TUI. Designed to be runnable from a recovery
/// getty when the cockpit itself can't start.
fn cmd_cockpit_diag() -> ExitCode {
    use std::io::Read;
    println!("==> rotten-apple cockpit-diag");
    let det = rotten_apple_detect::Detection::run();
    println!();
    println!("host detection");
    println!("  kernel              {}", det.kernel);
    println!("  arch                {}", det.arch);
    println!("  distro              {} {}", det.distro_id, det.distro_version);
    println!("  running_under_xen   {}", det.running_under_xen);
    println!("  xen_already_installed {}", det.xen_already_installed);
    println!("  is_uefi             {}", det.is_uefi);
    println!("  iommu_in_cmdline    {}", det.iommu_in_cmdline);

    println!();
    println!("daemon transports");
    let sock = std::path::Path::new("/run/rotten-apple.sock");
    if sock.exists() {
        match std::os::unix::net::UnixStream::connect(sock) {
            Ok(_) => println!("  /run/rotten-apple.sock     reachable"),
            Err(e) => println!("  /run/rotten-apple.sock     UNREACHABLE: {e}"),
        }
    } else {
        println!("  /run/rotten-apple.sock     missing (orchestratord not started?)");
    }
    match rotten_apple_cockpit::daemon_client::DaemonClient::connect_default() {
        Ok(mut c) => match c.handshake() {
            Ok(()) => println!("  daemon default path        reachable (unix or vsock host fallback)"),
            Err(e) => println!("  daemon default path        HANDSHAKE FAILED: {e}"),
        }
        Err(e) => println!("  daemon default path        UNREACHABLE: {e}"),
    }
    let unit_state = std::process::Command::new("systemctl")
        .args(["is-active", "rotten-apple-orchestratord.service"])
        .output();
    if let Ok(o) = unit_state {
        let s = String::from_utf8_lossy(&o.stdout);
        println!("  orchestratord.service     {}", s.trim());
    }

    println!();
    println!("libxl direct (would the cockpit's fallback path work?)");
    match XenBackend::new() {
        Ok(_) => println!("  XenBackend::new()         ok"),
        Err(e) => println!("  XenBackend::new()         {e}"),
    }

    println!();
    println!("boot mode");
    println!("  current_boot_mode         {}", boot_mode::current_boot_mode().label());

    println!();
    println!("last cockpit-boot log lines (newest 5):");
    let log = "/var/log/rotten-apple-cockpit-boot.log";
    match std::fs::File::open(log) {
        Ok(mut f) => {
            let mut s = String::new();
            let _ = f.read_to_string(&mut s);
            let mut lines: Vec<&str> = s.lines().collect();
            let n = lines.len();
            for line in lines.split_off(n.saturating_sub(5)) {
                println!("  {line}");
            }
        }
        Err(e) => println!("  ({log}: {e})"),
    }

    println!();
    println!("==> diag complete. To launch the cockpit interactively:");
    println!("    sudo rotten-apple cockpit");
    ExitCode::SUCCESS
}

fn cmd_boot_mode(target: BootModeArg, reboot: bool, font: String) -> ExitCode {
    let outcome = match target {
        BootModeArg::Status => {
            let m = boot_mode::current_boot_mode();
            println!("current boot mode: {}", m.label());
            return ExitCode::SUCCESS;
        }
        BootModeArg::Cockpit => boot_mode::enable_cockpit_boot_with_font(false, &font),
        BootModeArg::Desktop => boot_mode::disable_cockpit_boot(false),
    };
    if let Err(e) = outcome {
        eprintln!("boot-mode: {e}");
        return ExitCode::from(2);
    }
    if reboot {
        eprintln!("==> rebooting (--reboot was set)...");
        let s = std::process::Command::new("systemctl").arg("reboot").status();
        if let Err(e) = s {
            eprintln!("systemctl reboot: {e}");
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}

/// `rotten-apple rebuild` — single command for "I changed code, push it".
/// Runs as the user (cargo build), then re-execs as sudo to install.
fn cmd_rebuild(source: Option<PathBuf>) -> ExitCode {
    // Don't run cargo as root: it'd create root-owned target/ files in
    // the user's source tree. Refuse gracefully and tell them how.
    let euid = unsafe { libc::geteuid() };
    if euid == 0 {
        eprintln!("rebuild: don't run me as root — cargo build would create");
        eprintln!("         root-owned target/ files in your source tree.");
        eprintln!("         Run as your normal user; I'll sudo for the install step.");
        return ExitCode::from(2);
    }
    let src = match source.or_else(find_workspace_root) {
        Some(p) => p,
        None => {
            eprintln!("rebuild: could not find workspace Cargo.toml — pass --source <path>");
            eprintln!("         or run from inside the rotten-apple source tree.");
            return ExitCode::from(2);
        }
    };
    eprintln!("==> cargo build --workspace --release  (from {})", src.display());
    let status = std::process::Command::new("cargo")
        .args(["build", "--workspace", "--release"])
        .current_dir(&src)
        .status();
    match status {
        Ok(s) if s.success() => {}
        Ok(s) => { eprintln!("cargo build exited {s}"); return ExitCode::from(2) }
        Err(e) => { eprintln!("cargo: {e}"); return ExitCode::from(2) }
    }
    let fresh = src.join("target/release/rotten-apple");
    if !fresh.exists() {
        eprintln!("rebuild: build succeeded but {} is missing — workspace layout drift?",
                  fresh.display());
        return ExitCode::from(2);
    }
    // Re-exec as sudo to drive the install. One password prompt for the
    // user; the freshly-built binary takes over.
    eprintln!("==> sudo {} update  (single password prompt incoming)", fresh.display());
    let s = std::process::Command::new("sudo")
        .arg(&fresh).arg("update")
        .status();
    match s {
        Ok(s) if s.success() => ExitCode::SUCCESS,
        Ok(s) => { eprintln!("install exited {s}"); ExitCode::from(2) }
        Err(e) => { eprintln!("sudo: {e}"); ExitCode::from(2) }
    }
}

/// Walk up from CWD looking for the workspace root (a Cargo.toml that
/// contains `[workspace]`). Returns the directory containing it.
fn find_workspace_root() -> Option<PathBuf> {
    let mut dir = std::env::current_dir().ok()?;
    loop {
        let cargo = dir.join("Cargo.toml");
        if cargo.exists()
            && let Ok(s) = std::fs::read_to_string(&cargo)
            && s.contains("[workspace]")
        {
            return Some(dir);
        }
        if !dir.pop() { return None; }
    }
}

/// `sudo rotten-apple recover` — one-command panic button. Undoes the
/// cockpit-boot override, unmasks gdm, starts gdm. The escape-hatch
/// equivalent of a Ctrl-Alt-F2 + boot-mode desktop + reboot dance.
fn cmd_recover() -> ExitCode {
    let euid = unsafe { libc::geteuid() };
    if euid != 0 {
        eprintln!("recover: needs root. Run: sudo rotten-apple recover");
        return ExitCode::from(2);
    }
    eprintln!("==> recover: undo cockpit-boot, unmask gdm, start the graphical session");
    let mut had_error = false;
    eprintln!("    [1/3] disable cockpit-boot (idempotent)");
    if let Err(e) = boot_mode::disable_cockpit_boot(false) {
        eprintln!("          {e} — continuing anyway");
        had_error = true;
    }
    // THIS IS THE RECOVERY PATH, which makes it the worst place in the tree
    // for a hardcoded list of display-manager names: whoever runs it is
    // already locked out of their desktop. It carried its own copy of the
    // same six names TWICE, missing greetd/xdm/nodm/slim/wdm — so on a sway
    // or Regolith host `recover` unmasked nothing relevant and started
    // nothing, while reporting each step as attempted.
    //
    // It now defers to boot_mode, which owns the list and DERIVES the
    // canonical unit from systemd. One definition, two consumers — the same
    // reason devmodel grew a lib.rs.
    eprintln!("    [2/3] unmask display managers (best-effort)");
    // The derived unit first: it is the one that actually matters, and on a
    // host running something outside the belt it is the ONLY one that will
    // match.
    if let boot_mode::DisplayManager::Found(canonical) = boot_mode::detect_display_manager() {
        eprintln!("          systemd names this host's DM: {canonical}");
        let _ = std::process::Command::new("systemctl")
            .args(["unmask", canonical.as_str()]).output();
    }
    for dm in boot_mode::KNOWN_DMS {
        let _ = std::process::Command::new("systemctl")
            .args(["unmask", dm]).output();
    }
    eprintln!("    [3/3] start a graphical session");
    // `display-manager.service` is tried FIRST here, unlike when masking.
    // systemd resolves the alias for start/stop/restart — only `mask`
    // refuses to act through the symlink — so on any distro that links it,
    // this starts the right thing without us having to name it.
    let start_order: Vec<&str> = std::iter::once("display-manager.service")
        .chain(boot_mode::KNOWN_DMS.iter().copied())
        .collect();
    let started = start_order.iter().find(|dm| {
        std::process::Command::new("systemctl")
            .args(["start", dm]).status()
            .map(|s| s.success()).unwrap_or(false)
    });
    match started {
        Some(dm) => eprintln!("          → {dm} started"),
        None => {
            // THE ZERO CASE, and it used to be reported as a failure.
            // Applying Ptah VIII's question from ruling 2c4d4d72 — "does the
            // derived answer have a zero case, and what happens there?" — to
            // this site rather than only to the one they found. On a host
            // that legitimately has NO display manager (sway/Hyprland/cage
            // from a getty autologin, startx, a user unit), every start above
            // fails because there is nothing to start, and this printed a
            // warning and set had_error. NOTHING WENT WRONG on such a host:
            // recover did its job, and the desktop is simply not started by a
            // unit. Calling a correct configuration an error is the same
            // defect family one step down — a report that is true about the
            // proximate fact and false about the situation.
            match boot_mode::detect_display_manager() {
                boot_mode::DisplayManager::None
                | boot_mode::DisplayManager::NoManagerButGraphicalSession(_) => {
                    eprintln!(
                        "          this host has no display-manager unit, so there \
                         was nothing to start — that is normal for a desktop \
                         launched from a TTY (sway, Hyprland, cage, startx) or a \
                         user-level unit. Log in on a TTY and start your \
                         compositor as usual. Not an error."
                    );
                }
                // We could not establish it, or there IS a unit and it would
                // not start. Both are real problems worth flagging.
                _ => {
                    eprintln!("          (no DM started cleanly — log in via tty1 or reboot)");
                    had_error = true;
                }
            }
        }
    }
    eprintln!();
    if had_error {
        eprintln!("==> recover finished with warnings; reboot if the desktop doesn't appear.");
    } else {
        eprintln!("==> recover complete. Graphical session should be appearing now.");
    }
    ExitCode::SUCCESS
}

fn cmd_cockpit(manifest: PathBuf, orchestrator: Option<PathBuf>) -> ExitCode {
    let config = rotten_apple_cockpit::CockpitConfig {
        manifest_path: manifest,
        orchestrator_path: orchestrator,
    };
    match rotten_apple_cockpit::run(config) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => { eprintln!("cockpit: {e}"); ExitCode::from(2) }
    }
}

// ---------------------------------------------------------------------------

fn cmd_detect() -> ExitCode {
    let d = Detection::run();
    println!("rotten-apple v{} — host detection report\n", env!("CARGO_PKG_VERSION"));
    println!("  distro:           {} {}", d.distro_id, d.distro_version);
    println!("  kernel:           {} ({})", d.kernel, d.arch);
    println!("  firmware:         {}", if d.is_uefi { "UEFI" } else { "BIOS/legacy" });
    println!("  secure boot:      {}", d.secure_boot);
    println!("  cpus:             {}", d.cpu_count);
    println!("  ram:              {} MB", d.mem_total_kb / 1024);
    let iommu = match (d.has_intel_iommu, d.has_amd_iommu) {
        (true,  _)     => "intel",
        (_,     true)  => "amd",
        _              => "?",
    };
    println!("  iommu:            {} ({})", iommu,
             if d.iommu_in_cmdline { "enabled in cmdline" } else { "not in cmdline" });
    // Hardware and driver are reported SEPARATELY, and "unknown" is printed
    // as unknown. The old single line said "open / not loaded" for three
    // different situations — no card, card on nouveau, and `lsmod` unreadable
    // — which is the whole reason the probe was wrong.
    println!("  nvidia card:      {}", match d.nvidia_present {
        rotten_apple_detect::Tri::Yes => "present",
        rotten_apple_detect::Tri::No => "none",
        rotten_apple_detect::Tri::Unknown => "unknown (could not enumerate PCI)",
    });
    println!("  nvidia driver:    {}", match d.nvidia_proprietary {
        rotten_apple_detect::Tri::Yes => "proprietary module loaded",
        rotten_apple_detect::Tri::No => "proprietary module not loaded",
        rotten_apple_detect::Tri::Unknown => "unknown (could not run lsmod)",
    });
    println!("  xen hypervisor:   {}", match d.xen_already_installed {
        rotten_apple_detect::Tri::Yes => "installed",
        rotten_apple_detect::Tri::No => "absent",
        rotten_apple_detect::Tri::Unknown => "unknown (could not run dpkg)",
    });
    println!("  running under xen: {}",
             if d.running_under_xen { "yes" } else { "no" });
    println!("  GRUB_DEFAULT:     {}", d.grub_default_raw.as_deref().unwrap_or("(unset)"));
    println!("  /boot free:       {} MB", d.boot_free_mb);
    println!("  / free:           {} MB", d.root_free_mb);
    match (&d.initramfs_path, d.initramfs_size_mb) {
        (Some(p), s) => println!("  initramfs:        {p} ({s} MB)"),
        (None, _)    => println!("  initramfs:        <none for this kernel>"),
    }
    println!();
    if !d.blockers.is_empty() {
        println!("BLOCKERS:");
        for b in &d.blockers { println!("  ! {b}"); }
        println!();
    }
    if !d.warnings.is_empty() {
        println!("warnings:");
        for w in &d.warnings { println!("  - {w}"); }
        println!();
    }
    if d.blockers.is_empty() {
        println!("ready. (lift not yet implemented in this binary; see ROADMAP.md.)");
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}

fn cmd_node_info(
    key_path: Option<PathBuf>,
    node_id_path: Option<PathBuf>,
    full_pubkey: bool,
) -> ExitCode {
    use rotten_apple_fabric::{KeyPair, NodeId};

    let kp_path = key_path.unwrap_or_else(||
        PathBuf::from("/var/lib/rotten-apple/node.key"));
    let nid_path = node_id_path.unwrap_or_else(||
        PathBuf::from("/etc/rotten-apple/node-id"));
    let mid_path = PathBuf::from("/etc/machine-id");

    // Best-effort role hint from /etc/hostname so first-run derivation
    // gives nodes recognizable display names ("laptop-...", "desk-box-...").
    let role_hint = std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let node_id = match NodeId::derive_from_paths(
        &nid_path, &mid_path, role_hint.as_deref(),
    ) {
        Ok(id) => id,
        Err(e) => {
            eprintln!("node-info: derive node-id: {e}");
            eprintln!("(running unprivileged? the default paths need root; try --node-id-path)");
            return ExitCode::from(2);
        }
    };

    let kp = match KeyPair::load_or_generate_at(&kp_path) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("node-info: load/generate keypair at {}: {e}", kp_path.display());
            eprintln!("(running unprivileged? the default path is 0600 in /var/lib/; try --key-path)");
            return ExitCode::from(2);
        }
    };
    let pk = kp.public();

    println!("rotten-apple v{} — node identity", env!("CARGO_PKG_VERSION"));
    println!();
    println!("  node id:           {}", node_id);
    println!("  hex suffix:        {}", node_id.hex_suffix());
    println!("  pubkey (short):    {}", pk.fingerprint_short());
    if full_pubkey {
        println!("  pubkey (full):     {}", pk.hex());
    }
    println!("  key path:          {}", kp_path.display());
    println!("  node-id path:      {}", nid_path.display());
    println!();
    println!("To register THIS node on another node, add to its /etc/rotten-apple/mesh.toml:");
    println!();
    println!("  [[peers]]");
    println!("  node_id = \"{}\"", node_id);
    println!("  addr    = [\"<host-or-ip>:7042\"]");
    if full_pubkey {
        println!("  pubkey  = \"{}\"  # required for trust.mode=\"config\"", pk.hex());
    } else {
        println!("  # pubkey  = \"<re-run with --full-pubkey to print>\"");
    }
    ExitCode::SUCCESS
}

/// The on-demand boot-signature verdict.
///
/// The FIRST surface for this measurement, and deliberately a command rather
/// than a nag or an apt hook (Alfred's shape, msg 5138): a command needs no
/// authorization, ships in the repo half we already own, and cannot suffer
/// alert fatigue because it only speaks when asked. Its one honest gap — it
/// cannot catch the case where nobody thinks to ask before a reseal — is what
/// the seal-path refusal and the apt hook are for. Those are now improvements
/// on a working instrument rather than preconditions for having one.
/// `preflight` — prove the way back, then protect it.
///
/// Ordered deliberately: every REFUSAL is reported before any backup is
/// attempted, so an operator whose Ubuntu boot path is already broken
/// learns that first rather than after a copy that could not have helped.
fn cmd_preflight(esp: Option<PathBuf>, backup_to: Option<PathBuf>, no_backup: bool)
    -> ExitCode
{
    use rotten_apple_signing::preflight::*;
    use std::process::Command;

    let esp = esp.unwrap_or_else(|| PathBuf::from("/boot/efi"));
    let state = backup_to.unwrap_or_else(|| PathBuf::from("/var/lib/rotten-apple"));
    // 128 MiB: the ESP promote path has been observed to want ~161M, so
    // this is a floor below which dom0 has no room to work at all.
    const NEED: u64 = 128 * 1024 * 1024;

    println!("rotten-apple v{} — preflight: is the way back proven?\n",
             env!("CARGO_PKG_VERSION"));

    let mut v = Verdict { findings: Vec::new() };

    // ---- boot order: the property that makes this a one-shot ----
    let nvram = Command::new("efibootmgr").output().ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string());
    match &nvram {
        Some(out) => {
            let ours = our_boot_entry_ids(out, "rotten-apple");
            let order = out.lines().find_map(|l| l.strip_prefix("BootOrder: "));
            v.findings.push(boot_order_verdict(order, &ours));
            if ours.is_empty() {
                v.findings.push(Finding {
                    severity: Severity::Warn,
                    line: "No rotten-apple entry in NVRAM — the firmware boot menu will \
                           not offer Xen at all. Not a danger; you simply cannot take the \
                           boot yet.".into(),
                });
            }
        }
        None => v.findings.push(Finding {
            severity: Severity::Unknown,
            line: "efibootmgr unavailable or failed (root is usually required). The \
                   one-shot property is UNVERIFIED — which is not the same as absent."
                .into(),
        }),
    }

    // ---- Ubuntu's own boot path ----
    v.findings.extend(ubuntu_files_verdict(&esp));

    // ---- ESP headroom: the one path from our failure to Ubuntu's ----
    v.findings.push(esp_headroom_verdict(esp_free_bytes(&esp), NEED));

    // ---- rescue media: the SECOND layer, the one BootOrder cannot cover ----
    let removable = scan_removable_devices();
    v.findings.push(rescue_media_verdict(&removable));
    for d in &removable {
        if let Some(why) = wipe_would_destroy_rescue_capability(d) {
            v.findings.push(Finding { severity: Severity::Warn, line: format!("DO NOT WIPE: {why}") });
        }
    }

    // ---- backup ----
    if no_backup {
        v.findings.push(Finding {
            severity: Severity::Warn,
            line: "--no-backup: Ubuntu's boot files were NOT copied. dom0 writes to the \
                   same vfat they live on.".into(),
        });
    } else {
        let stamp = std::fs::read_to_string("/proc/uptime").ok()
            .and_then(|s| s.split_whitespace().next().map(str::to_string))
            .unwrap_or_else(|| "unknown".into());
        let dest = backup_dir_for(&state, &format!("boot-{}", stamp.replace('.', "-")));
        let dv = backup_destination_verdict(&dest, &esp);
        let refused = dv.severity == Severity::Refuse;
        v.findings.push(dv);
        if !refused {
            v.findings.push(copy_ubuntu_boot_files(&esp, &dest));
        }
    }

    for f in &v.findings {
        let tag = match f.severity {
            Severity::Ok => "  ok    ",
            Severity::Warn => "  warn  ",
            Severity::Unknown => "  ?     ",
            Severity::Refuse => "  REFUSE",
        };
        println!("{tag} {}\n", f.line);
    }
    println!("verdict: {}", v.headline());

    match v.severity() {
        Severity::Ok => ExitCode::SUCCESS,
        Severity::Warn => ExitCode::from(1),
        Severity::Unknown => ExitCode::from(2),
        Severity::Refuse => ExitCode::from(3),
    }
}

/// The DEVICE behind the ESP mountpoint, for the restore note.
///
/// The note previously printed the mountpoint — "/boot/efi" — directly
/// above a sentence telling the reader not to trust the disk letter. To
/// someone stranded in a live environment that is worse than saying
/// nothing: it names a path that does not exist in their world, in the
/// place they most need a real device. Falls back to the mountpoint with
/// an explicit admission rather than inventing one.
fn esp_device_of(mountpoint: &std::path::Path) -> String {
    let want = mountpoint.to_string_lossy().to_string();
    std::fs::read_to_string("/proc/mounts").ok()
        .and_then(|m| m.lines()
            .find(|l| l.split_whitespace().nth(1) == Some(&want))
            .and_then(|l| l.split_whitespace().next().map(str::to_string)))
        .unwrap_or_else(|| format!("(unknown; mounted at {want})"))
}

/// Drop a RESTORE.txt beside the backup.
///
/// A backup nobody knows how to use is not protection. The person reading
/// this is, by construction, booted into a live environment after a
/// failed boot — no shell history, no notes, possibly not the person who
/// made the backup. Everything they need has to be in the directory
/// itself, including which device the ESP was, because the kernel renames
/// removable disks between boots (this stick was /dev/sdb and came back
/// as /dev/sda within one session).
fn write_restore_note(dest: &std::path::Path, esp: &std::path::Path, copied: &[&str])
    -> String
{
    let files = copied.iter().map(|f| format!("    {f}\n")).collect::<String>();
    let body = format!(
"HOW TO PUT THIS BACK
===================

These are copies of the files Ubuntu's own boot path needs, taken from
this machine's EFI System Partition while it was healthy.

YOU PROBABLY DO NOT NEED THEM. The rotten-apple Xen entry is a one-shot:
Ubuntu is first in the firmware's BootOrder, nothing sets BootNext, and
Xen is only reached by choosing it in the boot menu. If a Xen boot hangs
or blacks the screen, HOLD THE POWER BUTTON — the next boot is Ubuntu.

These exist for the narrower case: the ESP itself was damaged, so Ubuntu
will not boot either. dom0 writes its state to that same partition, which
is the one way a failed Xen boot can take Ubuntu with it.

TO RESTORE, from a live environment (this stick boots one):

  1. Find the ESP. It is the small vfat partition on the internal disk:
         lsblk -o NAME,SIZE,FSTYPE,PARTTYPENAME
     It was {esp_dev} when this backup was made, but DO NOT trust that
     name — the kernel renumbers disks between boots (the stick you are
     probably booted from moved from /dev/sdb to /dev/sda inside a single
     session). Confirm by the filesystem type and size, not the letter.

  2. Mount it and copy these back:
         sudo mkdir -p /mnt/esp && sudo mount /dev/<the-esp> /mnt/esp
         sudo cp -r ./EFI/. /mnt/esp/EFI/
         sudo sync && sudo umount /mnt/esp

  3. If the firmware has forgotten the entry as well:
         sudo efibootmgr -c -d /dev/<the-disk> -p <esp-partition-number> \\
              -L Ubuntu -l '\\EFI\\ubuntu\\shimx64.efi'

WHAT IS HERE
{files}
If a file above is missing from this directory, it was missing or
unreadable on the ESP when the backup ran — the backup reports partial
copies as partial rather than claiming to be whole.
",
        esp_dev = esp_device_of(esp), files = files);
    match std::fs::write(dest.join("RESTORE.txt"), body) {
        Ok(()) => " RESTORE.txt written beside them.".to_string(),
        Err(e) => format!(" (could not write RESTORE.txt: {e} — the files are there, \
                            but nothing beside them says how to use them)"),
    }
}

/// Removable block devices, read from sysfs and lsblk.
///
/// sysfs decides what is REMOVABLE (a kernel fact); lsblk fills in labels
/// and filesystem types. Anything that cannot be read is simply absent —
/// this feeds a Warn-at-worst check, so a partial scan understates the
/// way back rather than overstating it.
fn scan_removable_devices() -> Vec<rotten_apple_signing::preflight::RemovableDevice> {
    use rotten_apple_signing::preflight::RemovableDevice;
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir("/sys/block") else { return out };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if std::fs::read_to_string(e.path().join("removable"))
            .map(|s| s.trim() != "1").unwrap_or(true) { continue }
        let size_bytes = std::fs::read_to_string(e.path().join("size")).ok()
            .and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or(0) * 512;
        let (mut labels, mut fstypes) = (Vec::new(), Vec::new());
        if let Ok(o) = std::process::Command::new("lsblk")
            .args(["-rno", "LABEL,FSTYPE"]).arg(format!("/dev/{name}")).output()
            && o.status.success()
        {
            for line in String::from_utf8_lossy(&o.stdout).lines() {
                // -r escapes spaces as \x20; split on the LAST field so a
                // label containing spaces stays whole.
                let line = line.replace("\\x20", " ");
                let (l, f) = match line.rsplit_once(' ') {
                    Some((l, f)) => (l.to_string(), f.to_string()),
                    None => (String::new(), line.trim().to_string()),
                };
                labels.push(l.trim().to_string());
                fstypes.push(f.trim().to_string());
            }
        }
        out.push(RemovableDevice { name, size_bytes, labels, fstypes });
    }
    out
}

/// Free bytes on the filesystem holding `p`. `None` when it cannot be
/// determined — deliberately distinguishable from "plenty".
fn esp_free_bytes(p: &std::path::Path) -> Option<u64> {
    let out = std::process::Command::new("df")
        .args(["-B1", "--output=avail"]).arg(p).output().ok()?;
    if !out.status.success() { return None }
    String::from_utf8_lossy(&out.stdout).lines().nth(1)?.trim().parse().ok()
}

/// Copy Ubuntu's boot files off the ESP. Best effort per file, but the
/// RESULT is honest: a partial copy reports as partial, because a backup
/// believed complete and isn't is worse than no backup at all.
fn copy_ubuntu_boot_files(esp: &std::path::Path, dest: &std::path::Path)
    -> rotten_apple_signing::preflight::Finding
{
    use rotten_apple_signing::preflight::{Finding, Severity, UBUNTU_BOOT_FILES};
    let mut copied = Vec::new();
    let mut failed = Vec::new();
    for rel in UBUNTU_BOOT_FILES {
        let src = esp.join(rel);
        if !src.exists() { continue }
        let dst = dest.join(rel);
        let ok = dst.parent().map(|d| std::fs::create_dir_all(d).is_ok()).unwrap_or(false)
            && std::fs::copy(&src, &dst).is_ok();
        if ok { copied.push(*rel) } else { failed.push(*rel) }
    }
    if copied.is_empty() {
        return Finding {
            severity: Severity::Refuse,
            line: format!("BACKUP FAILED: nothing could be copied to {} (root is usually \
                           required). The ESP damage path is unprotected.", dest.display()),
        };
    }
    if failed.is_empty() {
        let note = write_restore_note(dest, esp, &copied);
        Finding {
            severity: Severity::Ok,
            line: format!("Backed up {} of Ubuntu's boot files to {} — if dom0 damages the \
                           ESP, these restore the default boot path.{note}",
                          copied.len(), dest.display()),
        }
    } else {
        Finding {
            severity: Severity::Warn,
            line: format!("PARTIAL BACKUP to {}: copied {:?}, FAILED {:?}. Treat this as \
                           incomplete — a backup believed whole and isn't is worse than \
                           none.", dest.display(), copied, failed),
        }
    }
}

fn print_toggles(t: &rotten_apple_signing::firmware_drift::Toggles) {
    for w in &t.warnings {
        println!("  WARNING {w}");
    }
    for n in &t.notes {
        println!("  note: {n}");
    }
    for u in &t.unreadable {
        println!("  could not read {u} (root-only?): unknown, NOT absent");
    }
}

fn cmd_firmware_drift(record: bool, baseline: Option<PathBuf>) -> ExitCode {
    use rotten_apple_signing::firmware_drift as fd;
    use std::path::Path;

    let baseline = baseline.unwrap_or_else(|| PathBuf::from(fd::DEFAULT_BASELINE));
    let snap = fd::snapshot(Path::new(fd::DEFAULT_EFIVARS), Path::new(fd::DEFAULT_DMI));
    let unread = fd::unreadable_keys(&snap);
    let tg = fd::toggles(&snap);
    println!("rotten-apple v{} — firmware + shim drift\n", env!("CARGO_PKG_VERSION"));

    if record {
        return match fd::record(&snap, &baseline) {
            Ok(()) => {
                println!("  recorded baseline: {} ({} items)", baseline.display(), snap.items.len());
                for k in &unread {
                    println!("  recorded {k} as unreadable (run as root for full coverage)");
                }
                print_toggles(&tg);
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("  could not write baseline {}: {e}", baseline.display());
                ExitCode::from(2)
            }
        };
    }

    let base = match fd::load(&baseline) {
        Ok(b) => b,
        Err(e) => {
            println!("  could not read baseline: {e}. Not a finding.");
            return ExitCode::from(2);
        }
    };
    let mut drift = false;
    match &base {
        None => {
            println!("  no baseline at {}: current state follows; run with --record to pin it.", baseline.display());
            print!("{}", fd::serialize(&snap).lines().map(|l| format!("  {}\n", l.replace('\t', " = "))).collect::<String>());
        }
        Some(b) => {
            let changes = fd::diff(b, &snap);
            for c in &changes {
                match c.kind {
                    fd::Kind::Changed => {
                        drift = true;
                        println!("  CHANGED {}: {} -> {}", c.key, c.old, c.new);
                    }
                    fd::Kind::Inconclusive => {
                        println!("  COULD NOT COMPARE {}: {} -> {} (unreadable on one side; not a finding)", c.key, c.old, c.new);
                    }
                }
            }
            if changes.is_empty() {
                println!("  no change since baseline.");
            }
        }
    }
    print_toggles(&tg);
    for k in &unread {
        println!("  unreadable: {k}");
    }
    let secureboot_known = !snap.items.get("SecureBoot").map_or(true, |v| v == "unreadable" || v == "absent");
    if drift || !tg.warnings.is_empty() {
        ExitCode::from(1)
    } else if !unread.is_empty() || !secureboot_known {
        println!("verdict: COULD NOT ESTABLISH — some state was unreadable or no efivars. NOT 'fine'.");
        ExitCode::from(2)
    } else if base.is_none() {
        ExitCode::SUCCESS
    } else {
        println!("verdict: OK");
        ExitCode::SUCCESS
    }
}

fn cmd_check_boot(esp: Option<PathBuf>, boot: Option<PathBuf>) -> ExitCode {
    use rotten_apple_signing::bootcheck::{check, Severity};

    let esp = esp.unwrap_or_else(|| PathBuf::from("/boot/efi"));
    let boot = boot.unwrap_or_else(|| PathBuf::from("/boot"));
    let v = check(&esp, &boot);

    println!(
        "rotten-apple v{} — boot signature + drift\n",
        env!("CARGO_PKG_VERSION")
    );
    for line in &v.lines {
        println!("  {line}\n");
    }
    // KERNEL DRIFT, in the same breath and for the same reason: this is an
    // inspection of an already-lifted machine, and the operator asks ONE
    // question about their boot state. Different mechanism from the signature
    // axis (a recorded version, not a digest -- see kernel_drift's docs for
    // why the discriminator is "does the source survive?"), same shape of
    // answer, same command.
    let drift = rotten_apple_bootstrapper::kernel_drift::kernel_drift(
        &esp.join("EFI/xen/vmlinuz"),
        &boot,
        &std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .unwrap_or_default()
            .trim()
            .to_string(),
    );
    let drift_sev = {
        use rotten_apple_bootstrapper::kernel_drift::KernelDrift as K;
        match &drift {
            K::Current { release } => {
                println!("  DOM0 KERNEL CURRENT: staged and running are both {release}.\n");
                Severity::Ok
            }
            K::Drifted { staged, running, source } => {
                println!(
                    "  DOM0 KERNEL DRIFTED: the ESP has {staged} while this host runs \
                     {running}. What boots today is FINE -- the staged dom0 is a \
                     coherent {staged} system. But it is not the kernel you are \
                     running, and a re-lift would stage {running} instead. The source \
                     image is still present ({}), so a re-lift reproduces what is \
                     there today if you need it.\n",
                    source.display()
                );
                Severity::Warn
            }
            K::DriftedSourceGone { staged, running } => {
                println!(
                    "  DOM0 KERNEL DRIFTED, AND THE SOURCE IS GONE: the ESP has \
                     {staged}, this host runs {running}, and /boot no longer has a \
                     vmlinuz-{staged} -- apt garbage-collects old kernel images. What \
                     boots today is still fine, but the staged dom0 CANNOT BE \
                     REPRODUCED from this machine: a re-lift will build a {running} \
                     dom0, and nothing here can reconstruct the {staged} one. If the \
                     staged assets matter, copy them off before re-lifting.\n"
                );
                Severity::Warn
            }
            K::Unreadable(why) => {
                println!("  COULD NOT LOOK at the staged dom0 kernel: {why}. Not a finding.\n");
                Severity::Unknown
            }
        }
    };
    let severity = v.severity.max(drift_sev);

    // Shim debug toggles: SHIM_VERBOSE left on hung every shim boot for two
    // weeks (obligation 060e8d7c). Same read as `firmware-drift`.
    {
        use rotten_apple_signing::firmware_drift as fd;
        let t = fd::toggles(&fd::snapshot(
            std::path::Path::new(fd::DEFAULT_EFIVARS),
            std::path::Path::new(fd::DEFAULT_DMI),
        ));
        print_toggles(&t);
        if !t.warnings.is_empty() {
            println!();
        }
    }

    println!(
        "verdict: {}",
        match severity {
            Severity::Ok => "OK — signed, and still the binary it was signed from.",
            Severity::Unknown =>
                "COULD NOT ESTABLISH — read the lines above. This is NOT \
                 'fine' and NOT 'broken'.",
            Severity::Warn => "FINDING — boots today, needs attention before the next reseal.",
            Severity::Refuse => "FINDING — this will not boot under Secure Boot.",
        }
    );
    match severity {
        Severity::Ok => ExitCode::SUCCESS,
        // Findings and inabilities get DIFFERENT codes on purpose: a caller
        // that cannot tell them apart will eventually treat one as the other,
        // which is the whole defect this check exists to avoid.
        Severity::Warn | Severity::Refuse => ExitCode::from(1),
        Severity::Unknown => ExitCode::from(2),
    }
}

fn cmd_lift_readiness() -> ExitCode {
    let r = LiftReadiness::run();
    println!("rotten-apple v{} — lift-readiness report\n", env!("CARGO_PKG_VERSION"));

    println!("partitions:");
    println!("  /     source:   {}", r.root_source.as_deref().unwrap_or("(unknown)"));
    println!("  /     fs:       {}", r.root_fs.as_deref().unwrap_or("(unknown)"));
    println!("  /     on LUKS:  {}", yesno_or_unknown(r.root_on_luks));
    if r.boot_separate {
        println!("  /boot source:   {}", r.boot_source.as_deref().unwrap_or("(unknown)"));
        println!("  /boot fs:       {}", r.boot_fs.as_deref().unwrap_or("(unknown)"));
        println!("  /boot on LUKS:  {}", yesno_or_unknown(r.boot_on_luks));
    } else {
        println!("  /boot:          (not a separate partition; lives on /)");
    }
    println!();

    println!("hibernation:");
    println!("  configured:     {}", yesno(r.hibernation_configured));
    if let Some(d) = &r.resume_device {
        println!("  resume device:  {d}");
    }
    println!();

    println!("grub flavor:      {}",
             if r.grub_flavor.is_empty() { "(none detected)".into() }
             else { r.grub_flavor.join(", ") });
    println!();

    println!("iommu groups:     {} total{}", r.iommu_groups.len(),
             match r.gpu_group {
                 Some(g) => format!(", gpu in group {g}"),
                 None    => " (no display controller mapped)".into(),
             });
    if let Some(gpu_grp) = r.gpu_group
        && let Some(g) = r.iommu_groups.iter().find(|g| g.id == gpu_grp)
    {
        println!("  group {} (gpu):", g.id);
        for d in &g.devices {
            let v = d.vendor_device.as_deref().unwrap_or("?");
            println!("    {}  [{}]  {}  ({})", d.addr, v, d.class_label, d.class_hex);
        }
    }
    println!();

    if !r.blockers.is_empty() {
        println!("BLOCKERS:");
        for b in &r.blockers { println!("  ! {b}"); }
        println!();
    }
    if !r.warnings.is_empty() {
        println!("warnings:");
        for w in &r.warnings { println!("  - {w}"); }
        println!();
    }
    if r.blockers.is_empty() {
        println!("ready to lift (modulo warnings).");
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}

fn yesno(b: bool) -> &'static str { if b { "yes" } else { "no" } }

/// Render a three-state answer WITHOUT collapsing the unknown into "no".
///
/// The rendering site is where `Unknown` variants go to die (ruling
/// `0e8ca44d`), so the printer gets its own function rather than an
/// `unwrap_or(false)` at each call. "unknown" must look different from "no"
/// on the operator's screen, because for /boot-on-LUKS they have opposite
/// consequences: "no" means pygrub is fine, "unknown" means check by hand or
/// the lift may ship a bootloader that cannot read the disk.
fn yesno_or_unknown(b: Option<bool>) -> &'static str {
    match b {
        Some(true) => "yes",
        Some(false) => "no",
        None => "UNKNOWN (could not determine — not the same as \"no\")",
    }
}

fn cmd_plan_lift() -> ExitCode {
    // The plan probes the host: /proc/self/mountinfo for the user's
    // root mount, /dev/disk/by-uuid for the UUID, uname -r + /boot
    // for the kernel and Xen images. dry_run is irrelevant here —
    // this command never executes — but we set it so the printed
    // summary is honest about what mode it's describing.
    use rotten_apple_bootstrapper::thin_dom0::ThinDom0Plan;
    use rotten_apple_bootstrapper::thin_dom0_manifest::{
        UserDesktopHostFacts, UserDesktopInputs, UserDesktopDisplayMode, render_user_desktop_manifest,
    };
    let lift_plan = match ThinDom0Plan::for_this_host(true) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("plan-lift: {e}");
            return ExitCode::from(2);
        }
    };

    // Host sizing recommendation block — what the legacy planner
    // produced. Useful as context next to the install recipe so the
    // user can sanity-check that the dom0/domU split fits the host.
    let d = Detection::run();
    let t = CpuTopology::probe();
    let p = plan(&d, &t);
    println!("host sizing recommendation:");
    println!("  total RAM:      {} MB", d.mem_total_kb / 1024);
    println!("  logical CPUs:   {}", t.logical_cpus);
    if t.is_hybrid {
        println!("  CPU layout:     hybrid (P {:?}, E {:?})", t.p_cores, t.e_cores);
    } else {
        println!("  CPU layout:     uniform ({} cores)", t.logical_cpus);
    }
    println!("  dom0 suggested: {} vcpus / {} MB",
             p.dom0.vcpus, p.dom0.memory_mb);
    println!("  domU suggested: {} vcpus / {} MB active",
             p.ubuntu_domu.vcpus, p.ubuntu_domu.memory_active_mb);
    println!();

    print!("{lift_plan}");
    println!();
    println!("Preview — /etc/rotten-apple/user-desktop.toml:");
    println!("─────────────────────────────────────────────");
    // Use the framebuffer GPU detected at plan time so the preview
    // matches what install will actually emit. Production default is
    // ParavirtOnly: dom0 keeps the iGPU so cockpit stays visible on the
    // laptop panel and the guest renders to a PV display. (Passthrough —
    // guest takes the iGPU, dom0 goes headless — is a later explicit step.)
    let lift_facts = UserDesktopHostFacts::from(&lift_plan);
    let manifest = render_user_desktop_manifest(&lift_facts, &UserDesktopInputs {
        gpu_bdf: lift_plan.framebuffer_gpu_bdf.clone(),
        display_mode: UserDesktopDisplayMode::ParavirtOnly,
        tpm_mode: rotten_apple_manifest::TpmMode::None,
        autostart_enabled: true,
        present_on_panel: true,
    });
    for line in manifest.lines() {
        println!("  {line}");
    }
    ExitCode::SUCCESS
}

fn cmd_lift(dry_run: bool, grub_only: bool) -> ExitCode {
    use rotten_apple_bootstrapper::thin_dom0::ThinDom0Plan;
    let mut plan = match ThinDom0Plan::for_this_host(dry_run) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("lift: pre-flight failed: {e}");
            return ExitCode::from(2);
        }
    };
    plan.dry_run = dry_run;
    let result = if grub_only {
        plan.execute_grub_only()
    } else {
        plan.execute()
    };
    if let Err(e) = result {
        eprintln!("lift: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// `lift --emit-init PATH`: write the rendered /init script to PATH and
/// exit — no root, no mmdebstrap, no filesystem writes anywhere else.
/// Lets the QEMU sim's `--init-overlay` swap a fixed /init into a
/// previously-staged cpio.gz without a full rebuild.
fn cmd_emit_init(path: &Path) -> ExitCode {
    use rotten_apple_bootstrapper::thin_dom0_rootfs::render_init_script;
    let script = render_init_script();
    match std::fs::write(path, &script) {
        Ok(()) => {
            eprintln!("wrote /init ({} bytes) -> {}", script.len(), path.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("emit-init: write {}: {e}", path.display());
            ExitCode::FAILURE
        }
    }
}

/// `emit-baked`: print or write the binary-owned artifacts — the boot
/// files this binary renders from its own compile-time constants. The
/// repack path invokes this on the BAKED binary so /init and the RA
/// scripts always come from the binary that ships (thread b93d0499).
fn cmd_emit_baked(name: Option<String>, list: bool, into: Option<PathBuf>) -> ExitCode {
    use rotten_apple_bootstrapper::thin_dom0_rootfs::{
        write_binary_owned_artifacts, BINARY_OWNED_ARTIFACTS,
    };
    if list {
        for a in BINARY_OWNED_ARTIFACTS {
            println!("{}\t/{}\t{:o}", a.name, a.path, a.mode);
        }
        return ExitCode::SUCCESS;
    }
    if let Some(dir) = into {
        let log = |step: &str, msg: String| eprintln!("    [emit/{step}] {msg}");
        return match write_binary_owned_artifacts(&dir, &log) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("emit-baked: {e}");
                ExitCode::FAILURE
            }
        };
    }
    if let Some(n) = name {
        return match BINARY_OWNED_ARTIFACTS.iter().find(|a| a.name == n) {
            Some(a) => {
                print!("{}", a.render());
                ExitCode::SUCCESS
            }
            None => {
                eprintln!("emit-baked: no artifact named {n:?} (try --list)");
                ExitCode::from(2)
            }
        };
    }
    eprintln!("emit-baked: pass an artifact name, --list, or --into DIR");
    ExitCode::from(2)
}

/// `emit-user-desktop-manifest --root DIR`: regenerate the guest manifest
/// in an unpacked dom0 rootfs tree. Invoked BY build-dom0's repack on the
/// TARGET binary (never the running build-dom0 process) so config and
/// /init always come from the same build — see
/// `rotten_apple_bootstrapper::thin_dom0_manifest_refresh` for why that
/// distinction is load-bearing (thread 94e6c9b8).
fn cmd_emit_user_desktop_manifest(root: &Path) -> ExitCode {
    use rotten_apple_bootstrapper::thin_dom0_manifest_refresh::refresh_user_desktop_manifest;
    match refresh_user_desktop_manifest(root, &|msg| println!("{msg}")) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("emit-user-desktop-manifest: {e}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_manifest_validate(path: &PathBuf) -> ExitCode {
    let p = match Profile::load(path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("load error: {e}");
            return ExitCode::FAILURE;
        }
    };

    println!("loaded: {}  ({:?})", p.name(), p.kind());
    println!("  description:  {}", p.description());
    println!(
        "  memory:       active={} idle={} min={}",
        fmt_bytes(p.resources.memory_active_bytes),
        fmt_bytes(p.resources.memory_idle_bytes),
        fmt_bytes(p.resources.memory_minimum_bytes),
    );
    println!(
        "  vcpus:        active={} idle={} min={}",
        p.resources.vcpus_active, p.resources.vcpus_idle, p.resources.vcpus_minimum,
    );
    let storage_target = p.storage.root.source.as_deref()
        .or(p.storage.root.path.as_deref())
        .unwrap_or("?");
    println!("  storage.root: {} -> {}", p.storage.root.kind, storage_target);
    println!("  gpu:          {}{}", p.gpu.mode,
             p.gpu.device.as_deref().map(|d| format!(" ({d})")).unwrap_or_default());
    println!("  tpm:          {:?}", p.tpm.mode);
    println!("  attestation:  required={}", p.attestation_required());

    // Mesh-aware sections — empty/absent = no constraint, surface that
    // explicitly so users see them and can opt in. Only print when the
    // section says something interesting; an entirely-default manifest
    // shouldn't grow noise.
    let anchor_pinned = p.anchor.node.is_some();
    if anchor_pinned || p.anchor.migratable {
        let pin = p.anchor.node.as_deref().unwrap_or("(none)");
        let mig = if p.anchor.migratable { "yes" } else { "no" };
        println!("  anchor:       node={pin} migratable={mig}");
    }
    let caps = &p.capabilities_required;
    let any_cap = caps.need_iommu
        || caps.need_gpu_class.is_some()
        || caps.need_pcpu_min.is_some()
        || caps.need_memory_mb_min.is_some();
    if any_cap {
        let mut bits = Vec::new();
        if caps.need_iommu { bits.push("iommu".into()); }
        if let Some(g) = &caps.need_gpu_class { bits.push(format!("gpu={g}")); }
        if let Some(c) = caps.need_pcpu_min  { bits.push(format!("pcpu>={c}")); }
        if let Some(m) = caps.need_memory_mb_min { bits.push(format!("memMB>={m}")); }
        println!("  needs:        {}", bits.join(" "));
    }
    let lp = &p.lease_policy;
    if !lp.controllers_allowed.is_empty() || !lp.operations_allowed.is_empty() {
        let ctrl = if lp.controllers_allowed.is_empty()
            { "(any)".into() }
            else { lp.controllers_allowed.join(",") };
        let ops = if lp.operations_allowed.is_empty()
            { "(default-safe)".into() }
            else { lp.operations_allowed.join(",") };
        println!("  lease:        controllers={ctrl} ops={ops}");
    }
    println!();

    let mut had_issues = false;
    for caps in [BackendCapabilities::xen_reference(),
                 BackendCapabilities::hyperv_reference()] {
        let issues = p.validate_against(&caps);
        if issues.is_empty() {
            println!("  {:8} → OK", caps.backend_name);
        } else {
            had_issues = true;
            println!("  {:8} → {} issue(s)", caps.backend_name, issues.len());
            for line in issues { println!("      - {line}"); }
        }
    }

    if had_issues { ExitCode::from(2) } else { ExitCode::SUCCESS }
}

fn cmd_xen_list() -> ExitCode {
    let backend = match XenBackend::new() {
        Ok(b) => b,
        Err(e) => {
            eprintln!("XenBackend::new failed: {e}");
            eprintln!("(this is expected on non-Xen hosts; lift the machine first)");
            return ExitCode::from(2);
        }
    };
    println!("backend: {} ({})", backend.name(),
             rotten_apple_backend_xen::compat::LIBXL_BUILD_VERSION);
    let summaries = backend.list();
    if summaries.is_empty() {
        println!("(no domains)");
    } else {
        for s in summaries {
            println!("  {}  {:?}  {}", s.handle, s.state, s.name);
        }
    }
    ExitCode::SUCCESS
}

fn cmd_xen_try_create(path: &PathBuf) -> ExitCode {
    let profile = match Profile::load(path) {
        Ok(p) => p,
        Err(e) => { eprintln!("load error: {e}"); return ExitCode::FAILURE; }
    };
    println!("loaded manifest: {}", profile.name());

    let backend = match XenBackend::new() {
        Ok(b) => b,
        Err(e) => {
            eprintln!("XenBackend::new failed: {e}");
            eprintln!("(expected on non-Xen hosts — proves error mapping works)");
            return ExitCode::from(2);
        }
    };
    println!("opened libxl ctx (backend = {})", backend.name());

    match backend.create_guest(&profile) {
        Ok(h) => {
            println!("created: domid={h}");
            println!("(guest is in PAUSED state; call `xen start <handle>` to run it)");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("create_guest failed: {e}");
            ExitCode::from(2)
        }
    }
}

fn cmd_install(dry_run: bool) -> ExitCode {
    let me = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => { eprintln!("install: locate self: {e}"); return ExitCode::FAILURE; }
    };
    let source = preferred_install_source(&me);
    eprintln!("==> rotten-apple install: {}",
              if dry_run { "DRY RUN" } else { "EXECUTE" });
    eprintln!("    source: {}", source.display());
    if source != me {
        eprintln!("    note: current binary is installed at {}, but a repo build was found and preferred", me.display());
    }
    eprintln!();
    match rotten_apple_bootstrapper::install_system(&source, dry_run) {
        Ok(()) => {
            eprintln!();
            eprintln!("==> installed.");
            eprintln!("    Run: sudo rotten-apple cockpit");
            eprintln!("    Or open 'rotten-apple cockpit' from your app menu.");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("install: {e}");
            eprintln!();
            eprintln!("(must run as root — the binary lands in /usr/local/bin)");
            ExitCode::from(2)
        }
    }
}

/// When the user runs `sudo rotten-apple update` from inside a source
/// checkout, `current_exe()` points at the already-installed
/// `/usr/local/bin/rotten-apple`. That would just re-install the stale
/// installed binaries and never pick up the freshly built repo artifacts.
///
/// Prefer `target/release/rotten-apple` from the current workspace when:
///   1. we're running from the installed path, and
///   2. the workspace root is discoverable from CWD, and
///   3. the release binary exists there.
///
/// This keeps the common "sudo rotten-apple update" workflow usable from
/// inside the repo after a local `cargo build --release`.
fn preferred_install_source(current_exe: &Path) -> PathBuf {
    if current_exe == Path::new("/usr/local/bin/rotten-apple")
        && let Some(root) = find_workspace_root()
    {
        let candidate = root.join("target/release/rotten-apple");
        if candidate.exists() {
            return candidate;
        }
    }
    current_exe.to_path_buf()
}

fn fmt_bytes(b: u64) -> String {
    if b >= 1 << 30 { format!("{:.1}G", b as f64 / (1u64 << 30) as f64) }
    else if b >= 1 << 20 { format!("{}M", b / (1u64 << 20)) }
    else { format!("{b}B") }
}

// --- image catalog ---------------------------------------------------------

fn image_catalog_path() -> PathBuf {
    PathBuf::from(rotten_apple_images::DEFAULT_CATALOG_PATH)
}

fn image_cache_dir() -> PathBuf {
    // Same directory the catalog lives in — colocate index + backing
    // files so a single `chown -R` covers everything.
    image_catalog_path().parent().map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/rotten-apple/images"))
}

fn cmd_image_list() -> ExitCode {
    let path = image_catalog_path();
    let cat = rotten_apple_images::Catalog::load_or_empty(&path);
    println!("catalog: {}", path.display());
    if cat.images.is_empty() {
        println!("  (no images registered)");
        return ExitCode::SUCCESS;
    }
    for e in &cat.images {
        println!("  {:<20} {:<6} {:<8} {} ({})",
                 e.name, e.format, e.arch, fmt_bytes(e.size_bytes), e.pulled_at);
        println!("    backing: {}", e.backing.display());
    }
    ExitCode::SUCCESS
}

fn cmd_image_pull(name: &str, dry_run: bool) -> ExitCode {
    let dest = image_cache_dir();
    let cat_path = image_catalog_path();
    eprintln!("==> pull {name}  (cache: {})", dest.display());
    let entry = match rotten_apple_images::pull(name, &dest, dry_run) {
        Ok(e) => e,
        Err(e) => { eprintln!("pull: {e}"); return ExitCode::from(2); }
    };
    if dry_run {
        eprintln!("(dry-run; catalog not updated)");
        return ExitCode::SUCCESS;
    }
    let mut cat = rotten_apple_images::Catalog::load_or_empty(&cat_path);
    cat.upsert(entry.clone());
    if let Err(e) = cat.save(&cat_path) {
        eprintln!("pull: write catalog {}: {e}", cat_path.display());
        return ExitCode::from(2);
    }
    println!("registered: {} → {}", entry.name, entry.backing.display());
    ExitCode::SUCCESS
}

fn cmd_image_rm(name: &str) -> ExitCode {
    let cat_path = image_catalog_path();
    let mut cat = rotten_apple_images::Catalog::load_or_empty(&cat_path);
    let backing = cat.find(name).map(|e| e.backing.clone());
    if !cat.remove(name) {
        eprintln!("rm: no such image: {name}");
        return ExitCode::from(2);
    }
    if let Some(p) = backing
        && p.exists()
        && let Err(e) = std::fs::remove_file(&p)
    {
        eprintln!("rm: unlink {} failed: {e} (entry already removed from catalog)", p.display());
    }
    if let Err(e) = cat.save(&cat_path) {
        eprintln!("rm: write catalog {}: {e}", cat_path.display());
        return ExitCode::from(2);
    }
    println!("removed: {name}");
    ExitCode::SUCCESS
}

fn cmd_image_list_known() -> ExitCode {
    println!("known sources (checked against the publisher's checksums on pull):");
    for s in rotten_apple_images::known_sources() {
        let pin = if s.sums.signature.is_some() { "signed" } else { "https" };
        println!("  {:<16} {:<8} {:<6} [{pin}]", s.name, s.distro, s.arch);
        println!("    {}", s.url);
    }
    ExitCode::SUCCESS
}

// ---------------------------------------------------------------------------
// instance subcommand

fn cmd_instance_new(
    id: String,
    base: String,
    memory: Option<u64>,
    vcpus: Option<u32>,
    ephemeral: bool,
    dry_run: bool,
    no_start: bool,
) -> ExitCode {
    use rotten_apple_instances::{
        DEFAULT_REGISTRY_PATH, NewInstanceParams,
        create_instance, dispatch_domain_create,
    };

    let p = NewInstanceParams {
        id: id.clone(),
        base_image: base,
        memory_mb: memory.unwrap_or(rotten_apple_instances::DEFAULT_MEMORY_MB),
        vcpus:     vcpus .unwrap_or(rotten_apple_instances::DEFAULT_VCPUS),
        ephemeral,
        // A hand-run CLI create carries the OSIRIS_AGENT_ID if the shell has
        // one (the fleet sets it), else anonymous — owner attribution #7.
        owner: std::env::var("OSIRIS_AGENT_ID").ok().filter(|s| !s.is_empty()),
    };

    let entry = match create_instance(p, dry_run) {
        Ok(e) => e,
        Err(e) => { eprintln!("instance new: {e}"); return ExitCode::from(2) }
    };

    if dry_run {
        println!("(dry-run) would create:");
        println!("  id        {}", entry.id);
        println!("  base      {}", entry.base_image);
        println!("  overlay   {}", entry.overlay);
        println!("  memory    {} MB", entry.memory_mb);
        println!("  vcpus     {}", entry.vcpus);
        println!("  ephemeral {}", entry.ephemeral);
        println!("  registry  {DEFAULT_REGISTRY_PATH}");
        return ExitCode::SUCCESS;
    }

    println!("created instance {} (overlay {})", entry.id, entry.overlay);

    if no_start {
        println!("(--no-start: skipping domain.create)");
        return ExitCode::SUCCESS;
    }

    let manifest_path = std::path::Path::new(
        rotten_apple_instances::DEFAULT_MANIFESTS_DIR
    ).join(format!("{id}.toml"));
    let socket = std::path::Path::new(
        rotten_apple_orchestratord::DEFAULT_SOCKET_PATH);
    match dispatch_domain_create(socket, &manifest_path) {
        Ok(domid) => {
            println!("started: domid {domid}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("instance new: started overlay but daemon failed: {e}");
            eprintln!("  (instance is registered; run `rotten-apple instance start {id}`)");
            ExitCode::from(2)
        }
    }
}

fn cmd_instance_fork(parent: &str, child: &str, dry_run: bool) -> ExitCode {
    match rotten_apple_instances::fork_instance(parent, child, dry_run) {
        Ok(e) => {
            if dry_run {
                println!("(dry-run) would fork {} → {}", parent, e.id);
                println!("  backing  {}", e.base_image);
                println!("  overlay  {}", e.overlay);
            } else {
                println!("forked {} → {} (overlay {})", parent, e.id, e.overlay);
            }
            ExitCode::SUCCESS
        }
        Err(e) => { eprintln!("instance fork: {e}"); ExitCode::from(2) }
    }
}

fn cmd_instance_rm(id: &str, dry_run: bool) -> ExitCode {
    match rotten_apple_instances::destroy_instance(id, dry_run) {
        Ok(()) => {
            if dry_run {
                println!("(dry-run) would destroy {id}");
            } else {
                println!("destroyed {id}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => { eprintln!("instance rm: {e}"); ExitCode::from(2) }
    }
}

fn cmd_instance_list() -> ExitCode {
    use rotten_apple_instances::{DEFAULT_REGISTRY_PATH, InstanceRegistry};
    let reg = InstanceRegistry::load_or_empty(
        std::path::Path::new(DEFAULT_REGISTRY_PATH));
    if reg.instances.is_empty() {
        println!("(no instances registered)");
        return ExitCode::SUCCESS;
    }
    println!("{:<20} {:<20} {:<8} {:<6} {:<10} parent", "id", "base", "mem(M)", "vcpus", "eph");
    for e in &reg.instances {
        println!("{:<20} {:<20} {:<8} {:<6} {:<10} {}",
            e.id, e.base_image, e.memory_mb, e.vcpus,
            if e.ephemeral { "yes" } else { "no" },
            e.parent.as_deref().unwrap_or("-"));
    }
    ExitCode::SUCCESS
}

fn cmd_instance_start(id: &str) -> ExitCode {
    let manifest_path = std::path::Path::new(
        rotten_apple_instances::DEFAULT_MANIFESTS_DIR
    ).join(format!("{id}.toml"));
    if !manifest_path.exists() {
        eprintln!("instance start: manifest missing for {id} ({})",
            manifest_path.display());
        eprintln!("  (was the instance ever created? run `instance list` to check)");
        return ExitCode::from(2);
    }
    let socket = std::path::Path::new(
        rotten_apple_orchestratord::DEFAULT_SOCKET_PATH);
    // libxl_domain_create_new lands the domain in *paused* state. The
    // trait splits create from start so callers can fork or snapshot
    // before the first instruction runs. The user-facing `instance start`
    // wants the domain actually running, so issue both calls in sequence.
    let domid = match rotten_apple_instances::dispatch_domain_create(socket, &manifest_path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("instance start: domain.create: {e}");
            return ExitCode::from(2);
        }
    };
    if let Err(e) = rotten_apple_instances::dispatch_domain_start(socket, domid) {
        eprintln!("instance start: domain.start (domid {domid}): {e}");
        eprintln!("  (domain was created but is paused — `xl unpause {domid}` to recover, or `xl destroy {domid}` to clean up)");
        return ExitCode::from(2);
    }
    println!("started {id}: domid {domid}");
    ExitCode::SUCCESS
}
