#!/usr/bin/env bash
# Use on a dedicated Virtax test host. Scenario C runs a real, active 3-node
# cluster through three recursive generations, up to twelve live VMs.
# Example with a temporary test guest on an idle disposable worker:
# MV_DISPOSABLE_HOST=1 scripts/with-test-guest.sh scripts/test-live-tcp-fork.sh
set -euo pipefail
if [[ -f /etc/profile.d/virtax.sh ]]; then
    # shellcheck source=/dev/null
    source /etc/profile.d/virtax.sh
fi
if [[ -z ${MV_KV_IMAGE:-} ]] || ! command -v "${MULTIVERSE_BIN:-multiverse}" >/dev/null; then
    echo "SKIPPED requires a multiverse CLI and MV_KV_IMAGE built from this revision" >&2
    exit 77
fi
if [[ "$MV_KV_IMAGE" == local:mv-kv ]] &&
   [[ -z ${MULTIVERSE_LOCAL_BIN_DIR:-} || ! -x ${MULTIVERSE_LOCAL_BIN_DIR:-}/mv-kv ]]; then
    echo "SKIPPED local staging requires MULTIVERSE_LOCAL_BIN_DIR with the static mv-kv" >&2
    exit 77
fi
# The benchmark owns a fresh state file and operation-labelled resources.
# Keep its printed recovery path if interrupted. Never destroy the default state.
results=()
if [[ -n ${MULTIVERSE_RESULTS_DIR:-} ]]; then
    results=(--results "$MULTIVERSE_RESULTS_DIR")
fi
exec python3 "$(dirname "$0")/benchmark-matrix.py" --scenarios C --repeats 1 "${results[@]}"
