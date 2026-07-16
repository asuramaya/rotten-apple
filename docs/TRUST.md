# rotten-apple — Trust Architecture

Status: **design of record** (2026-07-16). This is the security groundwork for
the ThinDom0 host and the eventual Xen mesh. It captures decisions made with the
operator and the exact state of the code implementing them, so the next session
builds on the design instead of re-deriving it.

Framing: this is **defensive hardening of the operator's own machine** — a Xen
host where the operator's Ubuntu runs as a guest, growing toward a fleet of
owned nodes. Every mechanism below exists to keep authority flowing in one
direction and to make the operator, not any single machine, the thing that must
be compromised for the system to fall.

---

## 1. First principle — the operator is root, not dom0

dom0 is sovereign over its guests but **subordinate to the operator**. It holds
all *delegated operational* trust; the operator retains *root* trust, out of
band. This distinction is load-bearing:

- If dom0 were the root, a dom0 compromise would be unrecoverable — nothing
  higher could revoke it, re-enroll it, or vouch for what it boots.
- Because the operator is root (a hardware key + physical presence), the
  operator can sign releases, authorize what dom0 stages, and enroll/revoke
  mesh nodes. dom0 acts *for* the operator; it is never the final authority.

## 2. The one rule — authority flows down

**dom0 → guest, never guest → dom0.**

- dom0 introspecting, pausing, unsealing, and destroying a guest is inherent to
  being the hypervisor and is *correct* (e.g. task #7: dom0 holds the LUKS
  secret and feeds it to the guest).
- The reverse — a guest with a general control path *up* — is the thing we
  sever. A guest may **request**; dom0 **decides**. Requests are typed, scoped,
  authenticated, authorized, and audited. There is no guest-held key that yields
  a dom0 shell.

## 3. Principals and tiers

| Tier | Who | Trust | Identity |
|------|-----|-------|----------|
| Root | **Operator** | signs releases, authorizes stages, enrolls nodes | YubiKey FIDO2 (§5) |
| Delegate | **Node dom0** | sovereign over its guests, a mesh peer | Ed25519 node key, TPM2-sealed |
| Subject | **Guest / workload** | borrows hardware, requests services | none — addressed by hypervisor-assigned domid |

A **workload is a tenant, not a peer.** A guest (including the operator's daily
Ubuntu) has no fabric identity and cannot address the control plane as an equal.
It talks only to its local dom0 through the scoped request channel. A fully
compromised agent-guest can at worst abuse its local scoped verbs — it cannot
forge fabric events, address other nodes, or move laterally.

## 4. The three channels

The historical flaw was a single SSH root key baked into the guest, collapsing
"operator admins dom0" and "guest requests a service" into one skeleton key.
They are split into three distinct channels:

1. **Operator → dom0 (admin).** The operator's credential, held by the operator
   — physical presence at the cockpit (the top rung; presence *is* authority),
   or a hardware key on a device the operator carries. Never stored in a guest
   filesystem.
2. **Guest → dom0 (request).** A typed RPC over vsock — `orchestratord`, not a
   shell. Narrow verbs; dom0 authenticates the caller by domid and authorizes
   per policy. This is "guests borrow, dom0 owns" applied to control. See §6.
3. **dom0 ↔ dom0 (fabric).** The mesh peer channel — TPM-sealed Ed25519 node
   identity, an append-only signed event chain (`crates/fabric`). Guests never
   touch it.

## 5. The master key — operator identity

Ratified 2026-07-16. The operator's **YubiKey (FIDO2)** is rotten-apple's root
of trust — and already the operator's real-world master key (Google/Apple
passkeys + MFA).

- **Multi-enrollment, not cloning.** FIDO2 credentials are non-extractable and
  cannot be copied between devices. "One master identity" = **N distinct keys,
  every verifier trusts all N.** The operator holds **4 keys** (3× YubiKey 5C
  USB-C, 1× YubiKey 5 USB-A, all NFC, all FIDO2). All four public keys are
  pinned everywhere; any one signs; a lost key is revoked by removing its line —
  no re-keying the world. Allocation: daily-carry, desk, home-safe, off-site.
- **dom0 owns the port.** The USB controller the key plugs into stays bound to
  dom0; the key is **presented transiently** (touch, remove), never resident. A
  concrete constraint on task #5 (USB routing): the trust port is dom0-reserved,
  permanently excluded from follow-focus — no guest route reaches it. dom0
  signing is USB (dom0 has no NFC reader; NFC is for the operator's phone).
- **Three signing namespaces** so a signature for one role can't be replayed as
  another:
  - `rotten-apple-release` — distribution (installer #14, lift binary, updates)
  - `rotten-apple-stage` — dom0 boot-asset authorization (#20)
  - `rotten-apple-enroll` — mesh node enrollment (endgame)
- **Backup discipline is existential.** Once this identity roots the operator's
  Google/Apple/vault *and* the hypervisor, losing all keys = locked out of
  everything, with no authority above them. Per-service recovery codes stored
  offline are the floor; provision them before cutting personal accounts over.

Firmware note: the operator's carry key is fw 5.4.3 (pre-5.7) → caps at 25
resident passkeys / 32 OATH creds, permanently (YubiKey firmware is not
field-upgradeable). Keep the crown-jewel accounts as hardware passkeys and the
long tail as synced/software passkeys. `ssh-keygen -t ed25519-sk` works on
5.2.3+, so the signing path is unaffected.

## 6. Guest → dom0 control plane (`orchestratord`) — current state

Read this against `crates/orchestratord/`. The posture is **stronger than the
stale CRIT thread suggests**; the residual gap is precise.

**Done and tested:**
- **vsock off by default.** `DaemonConfig::default().vsock_port = None`
  (`lib.rs:62`, test `vsock_is_off_by_default`). A default-on vsock would bind
  `VSOCK_CID_ANY`, reachable by every guest — so it stays off until the
  enforcement seam (below) is live. The Unix socket (chmod 0660, group-gated) is
  the only surface today.
- **`manifest_path` confined.** `domain.create` used to read any absolute path
  as root and echo the TOML parse error (arbitrary file read + content
  disclosure). Now canonicalized and required to sit under `/etc/rotten-apple`,
  with the parse error never surfaced (`dispatch.rs:160-196`, two tests).
  Remote/mesh callers should use `profile_inline` and never touch the host FS.
- **The auth core.** `auth.rs` is the pure, fully-tested (13 tests)
  authorization core:
  - Fail-closed **allow-list**: `ping`, `host.*`, `domain.list/get`,
    `engine.status`, `events.tail` are read-only and open; **everything else is
    privileged by default** (a new mutating method is protected even if someone
    forgets to classify it).
  - Per-connection **challenge nonce** (issued in the hello reply,
    `lib.rs:304-314`), **strict-monotonic seq** replay guard, **identity bound
    to key** (a trusted node-id presented with the wrong key = `KeyMismatch`),
    **domain-separated** signatures (`rotten-apple:orchestratord:rpc:v1`) so an
    RPC signature can never be a fabric-event signature.
  - Authorizes against the fabric **`TrustStore`** (Ed25519 node keys) — the
    same identity layer the mesh rides on.

**The one residual gap (task #11) — three pieces that must land together:**
1. `run()` builds a `TrustStore` from mesh config + self-trust and threads it
   into `handle_connection`.
2. The client (cockpit / CLI / mcp-server) **signs** privileged requests — adds
   an optional `auth: AuthRequest` field to `Request` (`protocol.rs`, not there
   yet) and fills it using `auth::sign_request`.
3. The **enforcement seam** (`lib.rs:327-341`, currently `let _ =
   &auth_session;`) calls `auth_session.authorize(...)` before dispatch and
   returns `PERMISSION_DENIED` on `Err`.

The seam is held out deliberately: turning it on *before* clients sign would
deny cockpit's own privileged calls. They must ship together.

**The design that makes #11 safe to land (connection-trust split):**
Enforce by *how the connection arrived*, not a global flag:
- **Unix socket** (0660, local, group-gated): trusted by file permission —
  cockpit/CLI keep working unsigned.
- **vsock** (guest-reachable): untrusted — every privileged call MUST carry a
  valid signature from a trusted node. Guests hold no trusted node key, so
  guests get read-only methods and nothing more.

This resolves the chicken-and-egg: because cockpit uses the Unix socket and
never vsock, vsock enforcement can land — and vsock can then be safely enabled —
without cockpit signing anything. Guest→host escalation closes; the local path
is unchanged. (Node key will be TPM2-sealed rather than a 0600 file — a
`KeyPair` construction detail below the auth layer.)

## 7. Build-from-inside — the stage choreography (task #20)

Once guest networking is verified on metal, building moves *inside* the
user-desktop guest. The guest can compile a new dom0 image but must never write
the real ESP (dom0's home; the guest sees only a shadow `guest-esp.img`). So the
guest **requests a stage** and dom0, gated by an operator touch, **executes** it.
This is where the master key closes the hardest hole: *a guest that pushes a new
dom0 cpio is handing dom0 code to boot.*

1. Inside the guest: edit, `cargo build`, produce `thin-dom0.cpio.gz` +
   `SHA256SUMS`.
2. Guest calls `RestageBootAssets` over vsock → dom0 with the bytes + hashes.
   **Unsigned, unprivileged.**
3. dom0 stages to a **pending** area on the ESP (not live), recomputes the hash,
   confirms the match.
4. dom0 renders the digest on the **cockpit panel** (the trusted display):
   version, file list, sizes, diff from current, SHA. "Touch to authorize, Esc
   to reject."
5. The operator, physically present, reviews and touches the dom0-owned key.
   dom0 signs `SHA256SUMS` with namespace `rotten-apple-stage`, verifies against
   its pinned `allowed_signers`, promotes pending → live, and writes the signed
   authorization into the event chain.
6. Next boot runs the new dom0.

Guarantee: a compromised guest can push bytes and ring the bell, but dom0 stages
**nothing** without a fresh human touch over a digest reviewed on the trusted
panel. The one irreducible risk: touch proves presence, not intent-over-*these*
bytes — so the panel must show a human-meaningful summary and the operator must
actually read it. Rate-limit + require operator-initiated to kill prompt fatigue.

## 8. Release signing — adopting the fleet doctrine

The fleet already converged on a signing doctrine (Atlas lineage; shipping in
phanspeed/kast/coldspot; operator's fleet-wide policy). rotten-apple adopts the
*same* mechanism, not a parallel one. See `docs/RELEASE-SIGNING.md` for the
runbook.

- **SSH signatures + FIDO2 hardware key.** `ssh-keygen -Y sign/verify`, already
  on every Linux box, physical-touch, non-extractable. Explicitly **not**
  minisign, **not** GPG.
- **Pinned pubkey, fail-closed.** `release-signing/allowed_signers` in the repo
  and baked into the verifier; no signature ⇒ no install.
- **Never in CI.** The operator signs by hand, offline, key attached. Rationale:
  *signing exists so the GitHub origin is not the trust root* — a key in CI
  makes a GitHub compromise a key compromise.
- **Namespace-separated** (§5).

This is also what unblocks shipping RA installable media (#14) without the
"trust debt" the operator deliberately parked other packaging behind.

## 9. The credential spectrum (why FIDO2)

Three YubiKey models, weakest to strongest — the architecture builds on the
strongest, and uses the others only where their *local* properties fit:

| | Secret model | Leaves key? | Cloud? | Phishing-proof? | Use in RA |
|---|---|---|---|---|---|
| **Yubico OTP** | symmetric, shared with a server | encrypted payload transmitted | yes (YubiCloud) | no | none |
| **Challenge-response** (HMAC-SHA1) | symmetric, stays on key | never | no, offline | n/a (local) | LUKS #7/#9, KeePassXC — *same secret on all keys* |
| **FIDO2** | asymmetric, private key on-device | never | no | **yes (origin-bound)** | release/stage/enroll signing, passkeys |

For LUKS specifically, prefer **FIDO2 hmac-secret** via
`systemd-cryptenroll --fido2-device=` (per-key, PIN + touch) over OTP-slot
challenge-response (legacy, shared-secret). Challenge-response remains the
mechanism for KeePassXC if that becomes the consolidated vault.

## 10. Threat model — closed vs. open

**Closed / mitigated today:**
- Guest→host control plane via default-on vsock — vsock is off by default.
- Arbitrary root file read + content disclosure via `domain.create` — confined.
- Unauthenticated privileged calls once auth is wired — core built, allow-list
  fail-closed, replay + identity + domain separation all tested.
- Cross-domain signature confusion — domain-separation tags.

**Open / sequenced:**
- Enforcement seam not live (task #11) — safe to land via the §6 connection
  split; must ship with client signing.
- No operator-signed verification of staged boot assets yet (task #20 + §7) —
  the build-from-inside trust-transfer hole; closes with the master key.
- ESP is unsigned — a bare-metal or dom0-root write could plant a bootkit;
  tamper-evidence needs TPM-measured boot (tasks #9).
- Node key is a file, not yet TPM2-sealed.
- Guest LUKS is passphrase, not TPM/YubiKey unseal (task #7).

## 11. Implementation sequence

Each step is safe to stop at; later steps assume earlier ones.

1. **Enroll the master identity.** Provision the 4 keys, populate
   `release-signing/allowed_signers` (`docs/RELEASE-SIGNING.md`). *Needs the
   physical keys + a reboot — operator act.*
2. **Land #11 via the connection-trust split** (§6): TrustStore in `run()`,
   `Request.auth`, client signing, enforce on vsock only. Then vsock can be
   safely enabled. *Supervised — touches the live control plane.*
3. **Release-signing verifier** — inert until a key is enrolled (fail-closed
   once present), mirroring phanspeed. Consumer arrives with #14.
4. **`RestageBootAssets` + `rotten-apple-stage` verification** (§7, task #20) —
   the build-from-inside enabler.
5. **TPM2-seal the node key**; **TPM-measured boot** on the ESP (#9) for
   tamper-evidence.
6. **YubiKey/TPM LUKS unseal** (#7) — remove the passphrase prompt.

## 12. Task map

- **#11** — orchestratord auth enforcement (§6). Core done; wire the three
  pieces via the connection-trust split.
- **#20** — guest→dom0 stage channel (§7). The `rotten-apple-stage` verb.
- **#14** — installer media; consumer of `rotten-apple-release` signing (§8).
- **#5** — USB routing; must reserve the dom0 trust port (§5).
- **#7 / #9** — LUKS + measured boot; the ESP tamper-evidence + prompt-free
  unlock (§9, §10).
