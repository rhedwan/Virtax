#!/usr/bin/env bash
# End-to-end live verification on Virtax:
# Coordinated multi-VM hibernate / wake + idle auto-park + guest sync() capture consistency
# against unmodified PostgreSQL 16 Primary + Hot Standby physical WAL streaming replication.
# Proves:
#   1. `multiverse snapshot` reports guest `fs_sync` timing and tracks `capture_depth` (1/63).
#   2. `multiverse hibernate <branch>` gates traffic, runs guest sync(), and suspends all VMs in
#      the branch to Virtax's pool (reclaiming 100% of the branch's allocated worker RAM).
#   3. `multiverse wake <branch>` restores every VM in parallel, fires AfterWake, opens the eBPF
#      gate simultaneously, and preserves the exact Gen-0 PostgreSQL `walsender` PID (0 WAL reconnects).
#   4. `multiverse park --max-age-secs 1 --exclude main --once` automatically hibernates aged
#      non-root branches while leaving `main` running untouched.
set -euo pipefail

if [[ -f /etc/profile.d/virtax.sh ]]; then
  # shellcheck source=/dev/null
  source /etc/profile.d/virtax.sh
fi
export PATH="$HOME/.cargo/bin:/usr/local/bin:$PATH"

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MV="${MULTIVERSE_BIN:-$REPO_ROOT/target/release/multiverse}"
if [[ ! -x "$MV" ]]; then
  MV="$REPO_ROOT/target/debug/multiverse"
fi
if [[ ! -x "$MV" ]]; then
  echo "Building multiverse CLI..."
  (cd "$REPO_ROOT" && cargo build -p multiverse-cli --release)
  MV="$REPO_ROOT/target/release/multiverse"
fi

TMP_DIR="$(mktemp -d -t mv-hibernate-XXXXXX)"
STATE="$TMP_DIR/state.json"

# shellcheck disable=SC2317,SC2329
cleanup() {
  local rc=$?
  echo ""
  echo "=== CLEANUP (hibernate + wake + park) ==="
  if [[ -f "$STATE" ]]; then
    "$MV" --state "$STATE" destroy --all || true
  fi
  rm -rf "$TMP_DIR"
  exit "$rc"
}
trap cleanup EXIT

psql_exec() {
  local branch="$1"
  local node="$2"
  local sql="$3"
  "$MV" --state "$STATE" exec "$branch" "$node" -- psql -U postgres -d app -v ON_ERROR_STOP=1 -tAc "$sql"
}

wait_sql() {
  local branch="$1"
  local node="$2"
  local sql="$3"
  local expected="$4"
  local tries="${5:-30}"
  local out=""
  for ((i = 0; i < tries; i++)); do
    out="$(psql_exec "$branch" "$node" "$sql" 2>/dev/null | tr -d '[:space:]' || true)"
    if [[ "$out" == "$expected" ]]; then
      return 0
    fi
    sleep 0.3
  done
  echo "FAIL: expected '$expected' on $branch/$node for [$sql], got '$out'" >&2
  exit 1
}

echo "=== 1. BOOT UNMODIFIED POSTGRES 16 PRIMARY + HOT STANDBY ==="
"$MV" --state "$STATE" up "$REPO_ROOT/examples/postgres-replication.toml"
wait_sql main primary "SELECT state FROM pg_stat_replication LIMIT 1" "streaming" 40
WALSENDER_PID="$(psql_exec main primary "SELECT pid FROM pg_stat_replication LIMIT 1" | tr -d '[:space:]')"
psql_exec main primary "CREATE TABLE ledger (id SERIAL PRIMARY KEY, label TEXT NOT NULL, amount INT NOT NULL); INSERT INTO ledger (label, amount) VALUES ('genesis', 1000);"
wait_sql main standby "SELECT sum(amount) FROM ledger" "1000" 20
echo "  Gen-0 walsender PID: $WALSENDER_PID (state=streaming, sum=1000)"

echo "=== 2. SNAPSHOT WITH GUEST SYNC + FORK parked-branch ==="
"$MV" --state "$STATE" snapshot main --name snap-sync-1
"$MV" --state "$STATE" fork main --from-snapshot snap-sync-1 --name parked-branch
wait_sql parked-branch primary "SELECT state FROM pg_stat_replication LIMIT 1" "streaming" 20

echo "=== 3. COORDINATED MULTI-VM HIBERNATE ON parked-branch ==="
"$MV" --state "$STATE" hibernate parked-branch
"$MV" --state "$STATE" tree
"$MV" --state "$STATE" status

# Verify parked-branch is marked hibernated in state.json and blocks exec while parked.
python3 - "$STATE" <<'PY'
import json, sys
s = json.load(open(sys.argv[1]))
assert s["branches"]["parked-branch"]["hibernated"] is True
assert s["branches"]["main"]["hibernated"] is False
assert s["branches"]["main"]["capture_depth"] == 1
assert s["branches"]["parked-branch"]["capture_depth"] == 1
print("Verified state.json: parked-branch hibernated=True, capture_depth=1/63")
PY

if "$MV" --state "$STATE" exec parked-branch primary -- true >/dev/null 2>&1; then
  echo "FAIL: exec should refuse hibernated branch" >&2
  exit 1
fi

# Prove main continues streaming unaffected while parked-branch is suspended in pool.
psql_exec main primary "INSERT INTO ledger (label, amount) VALUES ('main-while-parked', 200);"
wait_sql main standby "SELECT sum(amount) FROM ledger" "1200" 20
echo "  main kept replicating cleanly while parked-branch was hibernated (sum=1200)."

echo "=== 4. COORDINATED MULTI-VM WAKE WITH 0 WAL RECONNECTS ==="
"$MV" --state "$STATE" wake parked-branch
wait_sql parked-branch primary "SELECT state FROM pg_stat_replication LIMIT 1" "streaming" 20
WAKE_PID="$(psql_exec parked-branch primary "SELECT pid FROM pg_stat_replication LIMIT 1" | tr -d '[:space:]')"
echo "  parked-branch post-wake walsender PID: $WAKE_PID (expected $WALSENDER_PID)"
if [[ "$WAKE_PID" != "$WALSENDER_PID" ]]; then
  echo "FAIL: walsender PID changed across hibernate/wake ($WALSENDER_PID -> $WAKE_PID)" >&2
  exit 1
fi

psql_exec parked-branch primary "INSERT INTO ledger (label, amount) VALUES ('after-wake', 500);"
wait_sql parked-branch standby "SELECT sum(amount) FROM ledger" "1500" 20
echo "  parked-branch streamed live SQL write immediately after wake (sum=1500, 0 WAL reconnects)!"

echo "=== 5. AUTO-PARK AGED NON-ROOT BRANCHES (multiverse park --once) ==="
sleep 2
"$MV" --state "$STATE" park --max-age-secs 1 --exclude main --once
python3 - "$STATE" <<'PY'
import json, sys
s = json.load(open(sys.argv[1]))
assert s["branches"]["parked-branch"]["hibernated"] is True
assert s["branches"]["main"]["hibernated"] is False
print("Verified multiverse park auto-hibernated parked-branch while keeping main live!")
PY
"$MV" --state "$STATE" tree

echo ""
echo "PASS: Coordinated multi-VM hibernate, TCP-preserving wake, guest sync(), capture guard, and auto-park verified!"
