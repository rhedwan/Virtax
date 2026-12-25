#!/usr/bin/env bash
# Single-user test workers only. Overlay a local guest service temporarily for
# new disposable machines without pushing an image or modifying its cache.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ${MV_DISPOSABLE_HOST:-} != 1 || $EUID != 0 || $# == 0 ]]; then
    echo 'SKIPPED: requires a dedicated idle Virtax test worker, root, MV_DISPOSABLE_HOST=1 and a test command' >&2
    exit 77
fi
exec 9>/run/lock/multiverse-test-guest.lock
flock -n 9
vx machine list --json | python3 -c 'import sys,json
if json.load(sys.stdin)["machines"]: sys.exit("refusing guest overlay on a busy worker")'
export MULTIVERSE_LOCAL_BIN_DIR="$PWD/target/x86_64-unknown-linux-musl/release"
export MULTIVERSE_BIN="${MULTIVERSE_BIN:-$PWD/target/release/multiverse}"
export MV_KV_IMAGE=local:mv-kv MV_WEBAPP_IMAGE=local:mv-webapp
guest=$MULTIVERSE_LOCAL_BIN_DIR/multiverse-guestd
service=/var/lib/virtax/services/guest/multiverse
digest=$(cat "$service/latest")
# After a worker restart, Virtax names the kept copy <digest>.safe.
[[ $digest =~ ^[0-9a-f]{64}(\.safe)?$ ]]
dest=$service/$digest/services/multiverse/bin/multiverse-guestd
[[ -x $guest && -f $dest && ! -L $dest && -x $MULTIVERSE_BIN ]]
if mountpoint -q "$dest"; then echo "existing mount at $dest" >&2; exit 1; fi
before=$(sha256sum "$dest")
identity=$(stat -Lc '%d:%i' "$guest")
cleanup() {
    trap - EXIT
    if mountpoint -q "$dest"; then
        if [[ $(stat -Lc '%d:%i' "$dest") != "$identity" ]]; then
            echo "guest mount changed, refusing to unmount" >&2
            exit 1
        fi
        umount "$dest"
    fi
    [[ $before == "$(sha256sum "$dest")" ]]
    echo "Original guest service checksum verified" >&2
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mount -o bind,ro "$guest" "$dest"
[[ $(stat -Lc '%d:%i' "$dest") == "$identity" ]]
"$@"
