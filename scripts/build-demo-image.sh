#!/usr/bin/env bash
# Produce a local OCI image layout. No registry, manifest mutation or deployment.
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
cd "$(dirname "$0")/.."
binary=${1:-mv-kv}
case "$binary" in
    mv-kv|mv-webapp|mv-mesh|mv-netbench) package=multiverse-demo ;;
    multiverse-guestd) package=multiverse-guestd ;;
    *) printf 'Unsupported binary %s\n' "$binary" >&2; exit 2 ;;
esac
target=x86_64-unknown-linux-musl
cargo build --locked -p "$package" --bin "$binary" --release --target "$target"
out="${CARGO_TARGET_DIR:-target}/oci/$binary"
python3 - "${CARGO_TARGET_DIR:-target}/$target/release/$binary" "$out" <<'PY'
import hashlib
import io
import json
import sys
import tarfile
from pathlib import Path

binary, root = map(Path, sys.argv[1:])
blobs = root / "blobs/sha256"
blobs.mkdir(parents=True, exist_ok=True)


def encode(value):
    return json.dumps(value, separators=(",", ":")).encode()


def blob(kind, data):
    digest = hashlib.sha256(data).hexdigest()
    (blobs / digest).write_bytes(data)
    return {"mediaType": "application/vnd.oci.image." + kind,
            "digest": "sha256:" + digest, "size": len(data)}


# Fixed uid, gid and mtime. The static executable is the entire filesystem.
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w") as output, binary.open("rb") as source:
    info = tarfile.TarInfo(f"bin/{binary.name}")
    info.mode = 0o755
    info.size = binary.stat().st_size
    output.addfile(info, source)
layer = blob("layer.v1.tar", buf.getvalue())
config = blob("config.v1+json", encode({
    "architecture": "amd64", "os": "linux", "config": {"Entrypoint": ["/" + info.name]},
    "rootfs": {"type": "layers", "diff_ids": [layer["digest"]]},
}))
manifest = blob("manifest.v1+json", encode({
    "schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
    "config": config, "layers": [layer],
}))
manifest["annotations"] = {"org.opencontainers.image.ref.name": binary.name}
(root / "oci-layout").write_bytes(encode({"imageLayoutVersion": "1.0.0"}))
(root / "index.json").write_bytes(encode({"schemaVersion": 2, "manifests": [manifest]}))
print(f"OCI layout {root} {manifest['digest']}")
PY
