#!/usr/bin/env bash
# Linux only. Compile as your regular user, then explicitly invoke via sudo.
# ./crates/multiverse-guestd/tests/netns.sh --build
# sudo ./crates/multiverse-guestd/tests/netns.sh /absolute/path/to/test-binary
set -euo pipefail
skip() { printf 'SKIPPED: %s\n' "$*" >&2; exit 77; }
[[ $(uname -s) == Linux ]] || skip 'requires Linux network namespaces and TC eBPF'
if [[ ${1:-} == --build ]]; then
  cd "$(dirname "$0")/../../.."
  cargo test --locked -p multiverse-guestd --bin multiverse-guestd --no-run --message-format=json |
    python3 -c 'import sys,json
paths = [m["executable"] for m in map(json.loads,sys.stdin) if m.get("executable") and m.get("profile",{}).get("test")]
if len(paths) != 1: sys.exit("expected a unique guest test executable")
print(paths[0])'
  exit
fi
(( EUID == 0 )) || skip 'requires root in a disposable test environment'
for cmd in ip timeout; do command -v "$cmd" >/dev/null || skip "missing $cmd"; done
[[ $# == 1 && $1 == /* && -x $1 ]] || { echo "supply the test executable printed by $0 --build" >&2; exit 2; }
binary=$1
work=$(mktemp -d /tmp/mv-ns.XXXXXXXX)
client="mv-c-${work##*.}"
server="mv-s-${work##*.}"
owned=()
# Called indirectly by the EXIT trap, including after INT and TERM.
# shellcheck disable=SC2317,SC2329
cleanup() {
  local rc=$1
  trap - EXIT
  for ns in "${owned[@]}"; do
    if ! ip netns del "$ns"; then echo "failed to remove owned namespace $ns" >&2; rc=1; fi
  done
  rm -rf -- "$work"
  exit "$rc"
}
trap 'cleanup "$?"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
for ns in "$client" "$server"; do
  ip netns add "$ns"
  owned+=("$ns")
  ip -n "$ns" link set lo up
done
ip -n "$client" link add eth0 type veth peer name eth0 netns "$server"
ip -n "$client" addr add 10.64.1.10/24 dev eth0
ip -n "$server" addr add 10.64.1.11/24 dev eth0
ip -n "$server" link set eth0 up
ip -n "$client" link set eth0 up
# Pod traffic as flannel carries it: VXLAN over eth0 with outer UDP
# checksums, pinned to the Gen-1 addresses. With transmit checksum offload
# off, the receiver checks every outer checksum, as behind a virtio host.
command -v ethtool >/dev/null || skip 'missing ethtool'
for side in client:10:11:1 server:11:10:2; do
  IFS=: read -r name self peer overlay <<<"$side"
  ns=${!name}
  ip -n "$ns" link add vx0 type vxlan id 42 dstport 8472 udpcsum nolearning \
    local "10.64.1.$self" remote "10.64.1.$peer" dev eth0
  ip -n "$ns" addr add "10.42.0.$overlay/24" dev vx0
  ip -n "$ns" link set vx0 up
  ip netns exec "$ns" ethtool -K eth0 tx off >/dev/null
done
run_side() {
  timeout -k 3 65 ip netns exec "$1" env "MV_TEST_SIDE=$2" "MV_TEST_DIR=$work" \
    "$binary" --ignored --exact netns_tests::translated_tcp --nocapture
}
run_side "$server" server &
pid=$!
rc=0
run_side "$client" client || rc=1
wait "$pid" || rc=1
[[ -f "$work/client.done" && -f "$work/server.done" ]] || rc=1
exit "$rc"
