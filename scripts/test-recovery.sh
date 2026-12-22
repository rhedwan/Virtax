#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ${MV_DISPOSABLE_HOST:-} != 1 ]]; then
    echo 'SKIPPED live recovery requires MV_DISPOSABLE_HOST=1' >&2
    exit 77
fi
cargo build --locked -p multiverse-cli --features multiverse-core/fault-injection
export MULTIVERSE_BIN="$PWD/target/debug/multiverse"
exec scripts/with-test-guest.sh scripts/test-recovery.py
