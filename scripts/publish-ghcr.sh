#!/usr/bin/env bash
# Publish permanent OCI images (multiverse-guestd, multiverse-kv, multiverse-webapp) to GHCR
# and update Virtax cluster.toml + example manifests to reference the permanent images.
#
# Usage:
#   GHCR_OWNER=rhedwan GHCR_TOKEN=$(gh auth token) ./scripts/publish-ghcr.sh [v0.2.0]
set -euo pipefail
export PATH="$HOME/.cargo/bin:/usr/local/bin:$PATH"

OWNER="${GHCR_OWNER:-rhedwan}"
TAG="${1:-v0.2.0}"
TOKEN="${GHCR_TOKEN:-}"

if [ -z "$TOKEN" ]; then
  if command -v gh >/dev/null 2>&1; then
    TOKEN="$(gh auth token 2>/dev/null || true)"
  fi
fi

if [ -z "$TOKEN" ]; then
  echo "ERROR: Set GHCR_TOKEN (GitHub PAT or 'gh auth refresh -s write:packages && gh auth token')" >&2
  exit 1
fi

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CLUSTER_DIR="${VIRTAX_CLUSTER_DIR:-/root/virtax-cluster}"

echo "=== 1. LOGGING IN TO ghcr.io AS ${OWNER} ==="
printf '%s' "$TOKEN" | crane auth login ghcr.io -u "$OWNER" --password-stdin

cd "$REPO_ROOT"

echo "=== 2. BUILDING ALL STATIC MUSL BINARIES ==="
cargo build -p multiverse-guestd -p multiverse-demo --release --target x86_64-unknown-linux-musl

push_scratch_bin() {
  local bin_path="$1"
  local dest_name="$2"
  local repo="ghcr.io/${OWNER}/$3"
  local tmpdir
  tmpdir=$(mktemp -d)
  mkdir -p "$tmpdir/root/bin"
  cp "$bin_path" "$tmpdir/root/bin/$dest_name"
  strip "$tmpdir/root/bin/$dest_name" 2>/dev/null || true
  chmod 0755 "$tmpdir/root/bin/$dest_name"
  tar -C "$tmpdir/root" -cf "$tmpdir/layer.tar" "bin/$dest_name"
  crane append -f "$tmpdir/layer.tar" -t "${repo}:${TAG}" --platform linux/amd64 >/dev/null
  crane mutate "${repo}:${TAG}" --entrypoint "/bin/${dest_name}" -t "${repo}:${TAG}" >/dev/null
  crane tag "${repo}:${TAG}" latest >/dev/null
  rm -rf "$tmpdir"
  echo "  pushed ${repo}:${TAG} (and :latest)"
}

push_busybox_bin() {
  local bin_path="$1"
  local dest_name="$2"
  local repo="ghcr.io/${OWNER}/$3"
  local tmpdir
  tmpdir=$(mktemp -d)
  mkdir -p "$tmpdir/root/bin"
  cp "$bin_path" "$tmpdir/root/bin/$dest_name"
  strip "$tmpdir/root/bin/$dest_name" 2>/dev/null || true
  chmod 0755 "$tmpdir/root/bin/$dest_name"
  tar -C "$tmpdir/root" -cf "$tmpdir/layer.tar" "bin/$dest_name"
  crane append -b docker.io/library/busybox:1.37 -f "$tmpdir/layer.tar" -t "${repo}:${TAG}" --platform linux/amd64 >/dev/null
  crane mutate "${repo}:${TAG}" --entrypoint "/bin/${dest_name}" -t "${repo}:${TAG}" >/dev/null
  crane tag "${repo}:${TAG}" latest >/dev/null
  rm -rf "$tmpdir"
  echo "  pushed ${repo}:${TAG} (and :latest)"
}

echo "=== 3. PUSHING PERMANENT IMAGES TO ghcr.io/${OWNER} ==="
push_scratch_bin  "target/x86_64-unknown-linux-musl/release/multiverse-guestd" "multiverse-guestd" "multiverse-guestd"
push_busybox_bin  "target/x86_64-unknown-linux-musl/release/mv-kv"             "mv-kv"             "multiverse-kv"
push_busybox_bin  "target/x86_64-unknown-linux-musl/release/mv-webapp"         "mv-webapp"         "multiverse-webapp"

GUESTD_IMG="ghcr.io/${OWNER}/multiverse-guestd:${TAG}"
KV_IMG="ghcr.io/${OWNER}/multiverse-kv:${TAG}"
WEBAPP_IMG="ghcr.io/${OWNER}/multiverse-webapp:${TAG}"

echo "=== 4. UPDATING EXAMPLE MANIFESTS ==="
sed -i "s|image = \"local:mv-kv\"|image = \"${KV_IMG}\"|g; s|image = \"ttl.sh/virtax-multiverse-kv-[^\"]*\"|image = \"${KV_IMG}\"|g; s|image = \"ghcr.io/[^/]*/multiverse-kv:[^\"]*\"|image = \"${KV_IMG}\"|g" \
  "${REPO_ROOT}/examples/kv-cluster.toml"
sed -i "s|image = \"local:mv-webapp\"|image = \"${WEBAPP_IMG}\"|g; s|image = \"ttl.sh/virtax-multiverse-webapp-[^\"]*\"|image = \"${WEBAPP_IMG}\"|g; s|image = \"ghcr.io/[^/]*/multiverse-webapp:[^\"]*\"|image = \"${WEBAPP_IMG}\"|g" \
  "${REPO_ROOT}/examples/postgres-valkey-app.toml"

echo "=== 5. UPDATING ${CLUSTER_DIR}/cluster.toml & DEPLOYING ==="
if [ -f "${CLUSTER_DIR}/cluster.toml" ]; then
  sed -i "s|image = \"ttl.sh/virtax-multiverse-guestd-[^\"]*\"|image = \"${GUESTD_IMG}\"|g; s|image = \"ghcr.io/[^/]*/multiverse-guestd:[^\"]*\"|image = \"${GUESTD_IMG}\"|g" \
    "${CLUSTER_DIR}/cluster.toml"
  cd "${CLUSTER_DIR}"
  ./virtax-install up cluster.toml
fi

echo ""
echo "DONE! Make sure the 3 packages on GitHub (github.com/${OWNER}?tab=packages) are set to Public so Virtax judges can pull without credentials:"
echo "  - ${GUESTD_IMG}"
echo "  - ${KV_IMG}"
echo "  - ${WEBAPP_IMG}"
