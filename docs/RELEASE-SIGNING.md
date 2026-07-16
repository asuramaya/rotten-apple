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

```sh
# n = 1..4, one per physical key
ssh-keygen -t ed25519-sk -O resident -O verify-required \
  -f release-signing/id_ra_master -C "ra-master-<n>"   # touch when it blinks
```

- `-O resident` — the credential lives on the key; regenerate the local handle
  on any machine with `ssh-keygen -K`. The key is the secret, not the file.
- `-O verify-required` — every signature needs a physical touch.

Collect each key's `.pub` into `release-signing/allowed_signers`, one line per
key (see that file's header for the exact format). Commit it. It gets baked into
dom0's cpio and shipped in the installer — that is the pinned trust root.

Keep backup discipline: enroll all four, store per-service recovery codes
offline. Losing every key = losing signing authority permanently.

## 2. Sign a release (namespace: `rotten-apple-release`)

For the installer (#14), the lift binary, or an update artifact:

```sh
sha256sum dist/* > dist/SHA256SUMS
ssh-keygen -Y sign -f release-signing/id_ra_master \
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

The build-from-inside path (TRUST.md §7, task #20). Signing happens **on dom0**,
reviewed on the cockpit panel — the key never enters a guest:

```sh
# dom0 side, after the guest pushes {cpio, SHA256SUMS} via RestageBootAssets:
#   1. dom0 stages to a pending area, recomputes + confirms the hash
#   2. dom0 shows the digest on the cockpit panel
#   3. operator touches the dom0-owned key; dom0 runs:
ssh-keygen -Y sign -f /etc/rotten-apple/release-signing/id_ra_master \
  -n rotten-apple-stage /var/lib/rotten-apple/pending/SHA256SUMS
ssh-keygen -Y verify -f /etc/rotten-apple/release-signing/allowed_signers \
  -I rotten-apple -n rotten-apple-stage \
  -s .../SHA256SUMS.sig < .../SHA256SUMS      # gate the promote pending→live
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
- The private key is never in the repo. Only `release-signing/allowed_signers`
  (public keys) is committed. `id_ra_master` is a handle to an on-key resident
  credential; treat it as non-secret but there is no reason to commit it.
