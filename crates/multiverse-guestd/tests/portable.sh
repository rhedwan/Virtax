#!/usr/bin/env bash
# Pure Rust gates, map layout and socket-discovery tests for hosts without Linux or Cargo dependencies.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
abi=multiverse-ebpf/src/abi.rs
rustc --edition=2024 --crate-name multiverse_ebpf --crate-type rlib "$abi" --out-dir "$work"
rustc --edition=2024 --test "$abi" -o "$work/abi"
"$work/abi"
rustc --edition=2024 --test multiverse-guestd/src/lease.rs -o "$work/lease"
"$work/lease"
rustc --edition=2024 --test multiverse-guestd/src/proc_net.rs --extern "multiverse_ebpf=$work/libmultiverse_ebpf.rlib" -o "$work/sockets"
"$work/sockets"
