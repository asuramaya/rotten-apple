# rotten-apple — Release & Stage Signing Runbook

The exact commands to provision the master identity and to sign/verify. Design
rationale lives in `docs/TRUST.md`; this file is operational. Mirrors the fleet
doctrine (SSH signatures + FIDO2, pinned pubkey, fail-closed, never in CI).

Prereqs on the signing host (verified present on the operator's workstation
2026-07-16): OpenSSH ≥ 8.2 (have 10.2), `libfido2` (have 1.16), a FIDO2 YubiKey
with a PIN set.

---

## 1. Provision the master identity (one-time, per key)

Four keys, each enrolled as a distinct FIDO2 credential (they cannot be cloned;
multi-enrollment is the backup model — see TRUST.md §5). For each key, plugged
in:

Prefer the wizard — it numbers identities, rebuilds the trust root from every
`.pub`, and round-trips each key through both verifiers:

```sh
rotten-apple enroll --tier hardware        # per key, n auto-assigned
```

By hand, the equivalent (n = 1..4, one per physical key):

```sh
ssh-keygen -t ed25519-sk -O resident -O verify-required \
  -O "application=ssh:asuramaya-master-<n>" \
  -f ~/.ssh/asuramaya-master/id_asuramaya_master_<n> \
  -C "ra-master-<n>"                       # touch when it blinks
```

- `-O resident` — the credential lives on the key; regenerate the local handle
  on any machine with `ssh-keygen -K`. The key is the secret, not the file.
- `-O verify-required` — every signature needs a physical touch.

**Key home doctrine (2026-07-17):** the identity — handles AND `.pub` files —
lives ONLY in `~/.ssh/asuramaya-master/`, outside every repo (it is the
fleet-shared master identity; per-repo namespaces do role separation). A repo
commits nothing but its own `allowed_signers`: each pin line embeds the full
public key, so no `.pub` copies are needed, and no working tree ever holds a
key file that `git clean -fdx` could destroy. The trust root is rebuilt from
the key home by `rotten-apple enroll` (never appended by hand), committed, and
baked into dom0's cpio at lift time — that is the pinned trust root.

Keep backup discipline: enroll all four, store per-service recovery codes
offline. Losing every key = losing signing authority permanently.

## 2. Sign a release (namespace: `rotten-apple-release`)

For the installer (#14), the lift binary, or an update artifact:

```sh
sha256sum dist/* > dist/SHA256SUMS
ssh-keygen -Y sign -f ~/.ssh/asuramaya-master/id_asuramaya_master_1 \
  -n rotten-apple-release dist/SHA256SUMS          # touch
gh release upload vX.Y.Z dist/SHA256SUMS dist/SHA256SUMS.sig dist/*
```

## 3. Verify a release (what the installer/updater runs)

```sh
ssh-keygen -Y verify -f release-signing/allowed_signers \
  -I rotten-apple -n rotten-apple-release \
  -s dist/SHA256SUMS.sig < dist/SHA256SUMS   # non-zero exit ⇒ ABORT
# then check each artifact against its line in SHA256SUMS
sha256sum -c dist/SHA256SUMS
```

Fail-closed: a missing or invalid signature aborts the install with no override.
While `allowed_signers` is empty (pre-provisioning), the verifier degrades to
SHA256-only with a printed warning so nothing breaks for current use — it goes
mandatory the moment a key is enrolled and a release ships a `.sig`.

## 4. Authorize a dom0 boot-asset stage (namespace: `rotten-apple-stage`)

The build-from-inside path (TRUST.md §7, task #20), as built. dom0 ships
dropbear — no ssh-keygen there; verification is the pure-Rust verifier against
the baked trust root (`/etc/rotten-apple/allowed_signers`), and the signature
travels as a courier sidecar. The key never enters a guest:

```sh
# EVERYDAY FLOW, dom0-core (2026-07-22): build-dom0 writes a receipt
# naming exactly what it built — its path, hash, and kind — so zero-arg
# seal reads that instead of asking you to retype the path it just
# printed. One command, one touch, for the ordinary dev loop:
rotten-apple build-dom0                  # writes the receipt when it's done
rotten-apple seal -n 4                   # PIN + touch; reads the receipt
#   prints "sealing initrd.cpio.gz  built HH:MM:SS  <hash>…" as
#   confirmation, then pushes + signs exactly what was just built.
#   Refuses (loudly, and says why) if the file changed since the build,
#   or if that exact candidate is already promoted on dom0 — re-sealing
#   an old build can't happen by accident.
#   Recovery: if a push landed on dom0 but signing didn't (the touch
#   failed, or was interrupted), `rotten-apple seal --pending` signs
#   whatever's already pending-and-unsigned there instead.

# EVERYDAY FLOW, other kinds (no build-dom0 receipt exists for these —
# an installer build, an update artifact, anything not dom0-core): name
# the assets explicitly. One command assembles the candidate, pushes it
# straight into dom0's pending area over ssh (ruling 943edd00 — no
# shared outbox block device, dom0 is the single writer of its own
# pending), signs the SHA256SUMS it just computed, and pushes the
# signature (ruling 875f4b8b collapsed the prior submit+seal two-step
# into this one rune):
rotten-apple seal dist/* --kind boot-assets --label mybuild
#   PIN + touch; prints the candidate id + the SHA256SUMS content.
#   dom0's background staging pass verifies the sig against the baked
#   trust root and promotes pending → live ESP automatically — no manual
#   scan or authorize step. Fail-closed: no valid sig, no promote; a
#   refused signature is announced on the cockpit's guidance band.

# COURIER FLOW — the master key lives on a DIFFERENT machine than the
# guest (the mudra desk / any-machine-with-a-key case):
# 1. guest pushes the candidate (with no key to sign with, this pushes
#    but leaves it unsigned on dom0 — exactly the state step 3 finishes):
rotten-apple seal dist/* --kind boot-assets --label mybuild
# 2. on the machine holding the master key, fetch that candidate's
#    SHA256SUMS and sign it:
ssh <opts> root@10.42.0.1 cat /esp/rotten-apple/pending/<id>/SHA256SUMS \
  > SHA256SUMS
rotten-apple seal --sums SHA256SUMS      # PIN + touch; prints the .sig path
# 3. push just the signature back:
ssh <opts> root@10.42.0.1 \
  'cat > /esp/rotten-apple/pending/<id>/SHA256SUMS.sig' < SHA256SUMS.sig
```

## 5. Enroll a mesh node (namespace: `rotten-apple-enroll`) — endgame

Reserved for fabric node enrollment: the operator signs a node's enrollment
token with `-n rotten-apple-enroll`, authorizing it into the mesh. Detailed
when the mesh expansion lands.

---

## Notes

- **Never** put a signing key in CI. Sign by hand with the hardware key. A key
  in CI makes a GitHub-account compromise a key compromise.
- Namespaces are enforced at verify time (`-n`) — a `rotten-apple-release`
  signature will not verify as a `rotten-apple-stage` authorization, and vice
  versa. This is what stops cross-role replay.
- No key file is ever in any repo. Only `release-signing/allowed_signers`
  (public pins) is committed. The `id_asuramaya_master_<n>` handles in the key
  home reference on-key resident credentials — non-secret in themselves (the
  key is the secret), regenerable from any enrolled hardware key with
  `ssh-keygen -K`, and kept out of working trees so no git operation can
  touch them.
