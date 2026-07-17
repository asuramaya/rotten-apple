#!/usr/bin/env bash
# Assemble the working-tree sim overlay: the CURRENT /init, rotten-apple
# binary, and stage-gate trust root, laid out as a directory tree for the
# sim's --overlay-dir. The sim appends it as a concatenated cpio over the
# STAGED /boot cpio — later members win at unpack — so code changes are
# sim-testable while the staged artifact stays untouched for the pending
# metal boot-retry (one variable at a time).
#
# Usage:  scripts/sim/build-overlay.sh      (no sudo — plain cargo build)
# Output: target/sim-overlay/  → pass as
#         --overlay-dir "$REPO/target/sim-overlay"
set -euo pipefail

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="$REPO/target/sim-overlay"
cd "$REPO"

echo "building rotten-apple binary + init renderer (release)…"
cargo build --quiet --release -p rotten-apple-cli
cargo build --quiet --release -p rotten-apple-bootstrapper --example render_init

rm -rf "$OUT"
mkdir -p "$OUT/usr/local/bin" "$OUT/etc/rotten-apple"
target/release/examples/render_init > "$OUT/init"
chmod 0755 "$OUT/init"
cp target/release/rotten-apple "$OUT/usr/local/bin/rotten-apple"
cp release-signing/allowed_signers "$OUT/etc/rotten-apple/allowed_signers"

echo "overlay assembled at $OUT:"
find "$OUT" -type f -printf '  %-40P %10s bytes\n'
