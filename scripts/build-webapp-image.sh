#!/usr/bin/env bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"
cargo build -p multiverse-demo --bin mv-webapp --release --target x86_64-unknown-linux-musl

BIN="${REPO_ROOT}/target/x86_64-unknown-linux-musl/release/mv-webapp"
TMPDIR=$(mktemp -d)
trap "rm -rf $TMPDIR" EXIT

mkdir -p "$TMPDIR/root/bin"
cp "$BIN" "$TMPDIR/root/bin/mv-webapp"
strip "$TMPDIR/root/bin/mv-webapp" 2>/dev/null || true
chmod 0755 "$TMPDIR/root/bin/mv-webapp"
HASH=$(sha256sum "$TMPDIR/root/bin/mv-webapp" | cut -c1-12)
TAG="ttl.sh/virtax-multiverse-webapp-${HASH}:24h"
tar -C "$TMPDIR/root" -cf "$TMPDIR/layer.tar" bin/mv-webapp

crane append -b docker.io/library/busybox:1.37 -f "$TMPDIR/layer.tar" -t "$TAG" --platform linux/amd64 >/dev/null
crane mutate "$TAG" --entrypoint /bin/mv-webapp -t "$TAG" >/dev/null
echo "WEBAPP_IMAGE=$TAG"

mkdir -p "${REPO_ROOT}/examples"
cat > "${REPO_ROOT}/examples/postgres-valkey-app.toml" << EOF
name = "shop-stack"

[defaults]
cpus = 1
memory_mib = 256
guest_service = "multiverse"

[[nodes]]
name = "db"
host_octet = 10
memory_mib = 384
image = "docker.io/library/postgres:16-alpine"
known_as = ["db", "postgres"]
[nodes.env]
POSTGRES_USER = "app"
POSTGRES_PASSWORD = "multiverse"
POSTGRES_DB = "shop"

[[nodes]]
name = "cache"
host_octet = 11
memory_mib = 256
image = "docker.io/valkey/valkey:8-alpine"
known_as = ["cache", "valkey", "redis"]

[[nodes]]
name = "webapp"
host_octet = 12
memory_mib = 256
image = "${TAG}"
command = ["/bin/mv-webapp"]
known_as = ["webapp", "app"]
[nodes.env]
PG_HOST = "{{subnet_prefix}}.10"
VALKEY_ADDR = "{{subnet_prefix}}.11:6379"
EOF
echo "Wrote ${REPO_ROOT}/examples/postgres-valkey-app.toml"
