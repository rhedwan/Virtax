#!/usr/bin/env bash
# Build the Multiverse K3s node image: rancher/k3s with one added layer that
# holds the mv-k3s-node wrapper and the demo manifests. No Docker daemon is
# needed. Run it where crane is logged in to the target registry. Prints the
# pushed reference with its digest.
#
# Usage: scripts/build-k3s-image.sh [TARGET]
#   TARGET defaults to ghcr.io/rhedwan/multiverse-k3s:v0.4.0
set -euo pipefail
cd "$(dirname "$0")/.."
k3s_version=v1.37.4-k3s1
# The linux/amd64 image of docker.io/rancher/k3s:v1.37.4-k3s1.
base=docker.io/rancher/k3s@sha256:fdee30361cdd856a419307bf058cc6e78b9e1b0ba5ff885daee203e79e787ada
target=${1:-ghcr.io/rhedwan/multiverse-k3s:v0.4.0}

sh -n images/k3s/mv-k3s-node
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/root/bin" "$tmp/root/etc/mv-k3s/manifests"
install -m 0755 images/k3s/mv-k3s-node "$tmp/root/bin/mv-k3s-node"
install -m 0644 images/k3s/manifests/*.yaml "$tmp/root/etc/mv-k3s/manifests/"
tar -C "$tmp/root" --owner=0 --group=0 --numeric-owner -cf "$tmp/layer.tar" \
    bin/mv-k3s-node etc/mv-k3s

crane append -b "$base" -f "$tmp/layer.tar" -t "$target" >/dev/null
crane mutate "$target" --entrypoint /bin/mv-k3s-node \
    --label org.opencontainers.image.source=https://github.com/rhedwan/multiverse \
    --label "io.k3s.version=$k3s_version" -t "$target" >/dev/null
echo "$target@$(crane digest "$target")"
