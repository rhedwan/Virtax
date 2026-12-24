#!/usr/bin/env bash
# End-to-end live verification on Virtax:
# Unmodified PostgreSQL 16 Primary + Hot Standby physical WAL streaming replication.
# Proves:
#   1. Live WAL streaming TCP socket (same walsender PID, state='streaming') survives whole-cluster fork.
#   2. Independent writes on main and forked branches replicate ONLY within their own branch.
#   3. Asymmetric port-5432 partition + standby promotion creates true split-brain on one branch
#      while main continues replicating untouched.
#   4. Destructive DDL on another branch is undone in seconds via `multiverse rewind`, restoring
#      the original walsender streaming session.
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

TMP_DIR="$(mktemp -d -t mv-pg-repl-XXXXXX)"
STATE="$TMP_DIR/state.json"

# shellcheck disable=SC2317,SC2329
cleanup() {
  local rc=$?
  echo ""
  echo "=== CLEANUP (pg-replication) ==="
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

echo "=== 2. VERIFY LIVE PHYSICAL WAL STREAMING ==="
wait_sql main primary "SELECT state FROM pg_stat_replication LIMIT 1" "streaming" 40
wait_sql main standby "SELECT pg_is_in_recovery()" "t" 20
MAIN_WALSENDER_PID="$(psql_exec main primary "SELECT pid FROM pg_stat_replication LIMIT 1" | tr -d '[:space:]')"
echo "  Gen-0 walsender PID on main/primary: $MAIN_WALSENDER_PID (state=streaming)"

psql_exec main primary "CREATE TABLE ledger (id SERIAL PRIMARY KEY, label TEXT NOT NULL, amount INT NOT NULL); INSERT INTO ledger (label, amount) VALUES ('genesis', 1000);"
wait_sql main standby "SELECT count(*) FROM ledger" "1" 20
echo "  Genesis row replicated to main/standby."

echo "=== 3. COORDINATED CHECKPOINT + PARALLEL FORK (split-brain, migration-test) ==="
"$MV" --state "$STATE" snapshot main --name snap-clean
"$MV" --state "$STATE" fork main --from-snapshot snap-clean --name split-brain
"$MV" --state "$STATE" fork main --from-snapshot snap-clean --name migration-test

echo "=== 4. PROVE 0 WAL RECONNECTS (IDENTICAL WALSENDER PID) ACROSS ALL 3 BRANCHES ==="
for b in main split-brain migration-test; do
  wait_sql "$b" primary "SELECT state FROM pg_stat_replication LIMIT 1" "streaming" 20
  pid="$(psql_exec "$b" primary "SELECT pid FROM pg_stat_replication LIMIT 1" | tr -d '[:space:]')"
  echo "  branch=$b walsender_pid=$pid (expected $MAIN_WALSENDER_PID)"
  if [[ "$pid" != "$MAIN_WALSENDER_PID" ]]; then
    echo "FAIL: walsender PID changed on branch $b ($MAIN_WALSENDER_PID -> $pid)" >&2
    exit 1
  fi
done

echo "=== 5. PROVE ISOLATED LIVE WAL STREAMING IN PARALLEL BRANCHES ==="
psql_exec main primary "INSERT INTO ledger (label, amount) VALUES ('main-tx', 100);"
psql_exec migration-test primary "INSERT INTO ledger (label, amount) VALUES ('mig-tx', 250);"
wait_sql main standby "SELECT sum(amount) FROM ledger" "1100" 20
wait_sql migration-test standby "SELECT sum(amount) FROM ledger" "1250" 20
wait_sql split-brain standby "SELECT sum(amount) FROM ledger" "1000" 20
echo "  main/standby sum=1100 | migration-test/standby sum=1250 | split-brain/standby sum=1000"

echo "=== 6. SURGICAL PORT-5432 ASYMMETRIC PARTITION + SPLIT-BRAIN PROMOTION ==="
"$MV" --state "$STATE" chaos partition split-brain primary standby --asymmetric --port 5432
psql_exec split-brain standby "SELECT pg_promote(true, 15);" >/dev/null
wait_sql split-brain standby "SELECT pg_is_in_recovery()" "f" 20
psql_exec split-brain primary "INSERT INTO ledger (label, amount) VALUES ('primary-split', 77);"
psql_exec split-brain standby "INSERT INTO ledger (label, amount) VALUES ('rogue-standby', 999);"
SB_PRI_SUM="$(psql_exec split-brain primary "SELECT sum(amount) FROM ledger" | tr -d '[:space:]')"
SB_STB_SUM="$(psql_exec split-brain standby "SELECT sum(amount) FROM ledger" | tr -d '[:space:]')"
echo "  split-brain diverged: primary sum=$SB_PRI_SUM vs promoted standby sum=$SB_STB_SUM"
if [[ "$SB_PRI_SUM" != "1077" || "$SB_STB_SUM" != "1999" ]]; then
  echo "FAIL: expected split-brain sums 1077 and 1999" >&2
  exit 1
fi

echo "=== 7. DESTRUCTIVE MIGRATION + TIME-TRAVEL REWIND ON migration-test ==="
psql_exec migration-test primary "DROP TABLE ledger;"
wait_sql migration-test standby "SELECT coalesce(to_regclass('public.ledger')::text, 'gone')" "gone" 20
echo "  DROP TABLE replicated to migration-test/standby (table gone)."

"$MV" --state "$STATE" rewind migration-test snap-clean
wait_sql migration-test primary "SELECT state FROM pg_stat_replication LIMIT 1" "streaming" 20
REW_PID="$(psql_exec migration-test primary "SELECT pid FROM pg_stat_replication LIMIT 1" | tr -d '[:space:]')"
wait_sql migration-test standby "SELECT sum(amount) FROM ledger" "1000" 20
if [[ "$REW_PID" != "$MAIN_WALSENDER_PID" ]]; then
  echo "FAIL: walsender PID changed after rewind ($MAIN_WALSENDER_PID -> $REW_PID)" >&2
  exit 1
fi
echo "  Rewind restored ledger (sum=1000) and preserved walsender PID $REW_PID!"

echo "=== 8. VERIFY main REMAINED 100% HEALTHY THROUGHOUT ==="
psql_exec main primary "INSERT INTO ledger (label, amount) VALUES ('main-final', 50);"
wait_sql main standby "SELECT sum(amount) FROM ledger" "1150" 20
"$MV" --state "$STATE" tree

echo ""
echo "PASS: Unmodified PostgreSQL 16 streaming replication live fork, split-brain, and rewind verified!"
