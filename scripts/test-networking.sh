#!/usr/bin/env bash
# Build and run only on a trusted checkout in a disposable Linux environment.
set -euo pipefail
cd "$(dirname "$0")/.."
test_runner=./crates/multiverse-guestd/tests/netns.sh
if [[ $# == 0 ]]; then
  if (( EUID != 0 )); then
    echo "SKIPPED: build with $0 --build, then run $0 /absolute/test/binary as root" >&2
    exit 77
  fi
  binary=$("$test_runner" --build)
  exec "$test_runner" "$binary"
fi
exec "$test_runner" "$@"
