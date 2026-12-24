#!/usr/bin/env bash
# Defaults to the unprivileged layers. Run only on trusted source.
set -euo pipefail
cd "$(dirname "$0")/.."
scripts/test-unit.sh
cargo build --locked --workspace --release
for subcommand in bench breakpoint up snapshot fork rewind recover destroy status chaos top watch shadow bisect hibernate wake park; do
  target/release/multiverse "$subcommand" --help >/dev/null
done
for binary in multiverse-guestd mv-kv mv-webapp; do scripts/build-demo-image.sh "$binary"; done
if [[ ${MV_DISPOSABLE_HOST:-} != 1 ]]; then
  echo "SKIPPED privileged network, Virtax, recovery and benchmark layers"
  exit 0
fi
scripts/test-networking.sh
scripts/test-recovery.sh
for workload in e2e-demo e2e-postgres-valkey; do
  scripts/with-test-guest.sh "scripts/$workload.sh"
done
scripts/with-test-guest.sh scripts/benchmark-matrix.py --repeats 5 --lease-ms "${MV_MATRIX_LEASE_MS:-2200}"
