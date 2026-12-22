#!/usr/bin/env bash
set -euo pipefail
if [[ -f /etc/profile.d/virtax.sh ]]; then
    # shellcheck source=/dev/null
    source /etc/profile.d/virtax.sh
fi
exec python3 "$(dirname "$0")/verify_workloads.py" webapp
