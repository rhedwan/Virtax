#!/usr/bin/env bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"
cargo build -p multiverse-demo --release --target x86_64-unknown-linux-musl

BIN="${REPO_ROOT}/target/x86_64-unknown-linux-musl/release/mv-kv"
TMPDIR=$(mktemp -d)
trap "rm -rf $TMPDIR" EXIT

mkdir -p "$TMPDIR/root/bin"
cp "$BIN" "$TMPDIR/root/bin/mv-kv"
strip "$TMPDIR/root/bin/mv-kv" 2>/dev/null || true
chmod 0755 "$TMPDIR/root/bin/mv-kv"
HASH=$(sha256sum "$TMPDIR/root/bin/mv-kv" | cut -c1-12)
TAG="ttl.sh/virtax-multiverse-kv-${HASH}:24h"
tar -C "$TMPDIR/root" -cf "$TMPDIR/layer.tar" bin/mv-kv

crane append -b docker.io/library/busybox:1.37 -f "$TMPDIR/layer.tar" -t "$TAG" --platform linux/amd64 >/dev/null
crane mutate "$TAG" --entrypoint /bin/mv-kv -t "$TAG" >/dev/null
echo "DEMO_IMAGE=$TAG"

mkdir -p "${REPO_ROOT}/examples"
cat > "${REPO_ROOT}/examples/kv-cluster.toml" << EOF
name = "kv-raft"

[defaults]
cpus = 1
memory_mib = 256
guest_service = "multiverse"

[[nodes]]
name = "node-1"
host_octet = 10
image = "${TAG}"
command = ["/bin/mv-kv", "server"]
known_as = ["node-1", "kv"]
[nodes.env]
MV_PEERS = "{{peers}}"
MV_AUTO_TX_MS = "500"

[[nodes]]
name = "node-2"
host_octet = 11
image = "${TAG}"
command = ["/bin/mv-kv", "server"]
known_as = ["node-2", "kv"]
[nodes.env]
MV_PEERS = "{{peers}}"
MV_AUTO_TX_MS = "500"

[[nodes]]
name = "node-3"
host_octet = 12
image = "${TAG}"
command = ["/bin/mv-kv", "server"]
known_as = ["node-3", "kv"]
[nodes.env]
MV_PEERS = "{{peers}}"
MV_AUTO_TX_MS = "500"
EOF
echo "Wrote ${REPO_ROOT}/examples/kv-cluster.toml"
