#!/usr/bin/env bash
# Dev helper: build multiverse-guestd, push an OCI image, update cluster.toml, and deploy to Virtax.
# Usage:
#   VIRTAX_CLUSTER_DIR=/root/virtax-cluster [IMAGE_TAG=...] ./scripts/deploy-guestd.sh
set -euo pipefail
[ -f /etc/profile.d/virtax.sh ] && source /etc/profile.d/virtax.sh
export PATH="$HOME/.cargo/bin:$PATH"

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CLUSTER_DIR="${VIRTAX_CLUSTER_DIR:-/root/virtax-cluster}"
CLUSTER_TOML="${CLUSTER_DIR}/cluster.toml"

cd "$REPO_ROOT"
cargo build -p multiverse-guestd --release --target x86_64-unknown-linux-musl

BIN="${REPO_ROOT}/target/x86_64-unknown-linux-musl/release/multiverse-guestd"
TMPDIR=$(mktemp -d)
trap "rm -rf $TMPDIR" EXIT

mkdir -p "$TMPDIR/root/bin"
cp "$BIN" "$TMPDIR/root/bin/multiverse-guestd"
strip "$TMPDIR/root/bin/multiverse-guestd" 2>/dev/null || true
chmod 0755 "$TMPDIR/root/bin/multiverse-guestd"
HASH=$(sha256sum "$TMPDIR/root/bin/multiverse-guestd" | cut -c1-12)
TAG="${IMAGE_TAG:-ttl.sh/virtax-multiverse-guestd-${HASH}:24h}"
tar -C "$TMPDIR/root" -cf "$TMPDIR/layer.tar" bin/multiverse-guestd

crane append -f "$TMPDIR/layer.tar" -t "$TAG" --platform linux/amd64 >/dev/null
crane mutate "$TAG" --entrypoint /bin/multiverse-guestd -t "$TAG" >/dev/null
echo "DEPLOYING_IMAGE=$TAG"

if [ ! -f "$CLUSTER_TOML" ]; then
  echo "ERROR: ${CLUSTER_TOML} not found. Set VIRTAX_CLUSTER_DIR to your Virtax cluster directory." >&2
  exit 1
fi

if grep -q 'name = "multiverse"' "$CLUSTER_TOML"; then
  sed -i "s|image = \"[^\"]*multiverse-guestd[^\"]*\"|image = \"${TAG}\"|g" "$CLUSTER_TOML"
else
  cat >> "$CLUSTER_TOML" << EOF

[[cluster.guest_services]]
name = "multiverse"
image = "${TAG}"
command = ["/bin/multiverse-guestd"]
hooks = ["before-capture", "after-start-from-point", "after-wake"]
EOF
fi

cd "$CLUSTER_DIR"
./virtax-install up cluster.toml
vx guest-service list
