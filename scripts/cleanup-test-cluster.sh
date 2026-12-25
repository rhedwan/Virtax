#!/usr/bin/env bash
# Sourced by the shell E2E suites. Let Bash preserve the failing command's
# exit status on early exit. On the normal path clean up before printing PASS.
cleanup_test_cluster() {
  local cli=$1 dir=$2
  local state_file="$dir/state.json"
  trap - EXIT
  echo "=== CLEANUP ==="
  if [[ -f "$state_file" ]]; then
    if ! "$cli" --state "$state_file" destroy --all || [[ -e "$state_file" ]]; then
      echo "FAIL: cluster cleanup incomplete, check recovery state at $state_file" >&2
      return 1
    fi
  fi
  rm -rf -- "$dir"
}
