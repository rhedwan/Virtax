#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo fmt --all -- --check
for script in scripts/*.sh crates/multiverse-guestd/tests/*.sh; do bash -n "$script"; done
if command -v shellcheck >/dev/null; then
  shellcheck -f gcc scripts/*.sh crates/multiverse-guestd/tests/*.sh
else
  echo 'SKIPPED ShellCheck unavailable'
fi
cargo check --locked --workspace --all-targets
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-targets
python3 -B -m unittest discover -s crates/multiverse-demo/tests
