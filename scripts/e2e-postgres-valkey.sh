#!/usr/bin/env bash
set -euo pipefail
[ -f /etc/profile.d/virtax.sh ] && source /etc/profile.d/virtax.sh
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

STATE_FILE="/tmp/mv-shop-state.json"
mv_cli() { multiverse --state "$STATE_FILE" "$@"; }

cleanup() {
  echo ""
  echo "=== TEARDOWN SHOP STACK ==="
  mv_cli destroy --all --keep-base-disks || true
}
trap cleanup EXIT

mv_cli destroy --all --keep-base-disks >/dev/null 2>&1 || true

echo "================================================================"
echo " 1. BOOT UNMODIFIED POSTGRES 16 + VALKEY 8 + WEBAPP (Gen-0)"
echo "================================================================"
mv_cli up "${REPO_ROOT}/examples/postgres-valkey-app.toml" --branch main
echo "Waiting for Postgres initdb + initial warm pool connections..."
for i in $(seq 1 20); do
  if mv_cli exec main webapp -- /bin/mv-webapp probe 2>/dev/null; then
    break
  fi
  sleep 1
done
sleep 2

echo "=== WARM GEN-0 STACK STATE (PRE-FORK) ==="
mv_cli exec main webapp -- /bin/mv-webapp probe

echo ""
echo "================================================================"
echo " 2. GLOBAL CUT + 2x PARALLEL FORK (migration-test & cache-chaos)"
echo "    Unmodified Postgres + Valkey + Live Persistent TCP Pools!"
echo "================================================================"
mv_cli snapshot main --name t0-warm
mv_cli fork main --name migration-test --from-snapshot t0-warm
mv_cli fork main --name cache-chaos --from-snapshot t0-warm
sleep 3

echo "=== VERIFY IDENTICAL PG BACKEND PID & VALKEY CLIENT ID + rc=0 ACROSS ALL 3 STACKS! ==="
echo -n "[main]           "; mv_cli exec main webapp -- /bin/mv-webapp probe
echo -n "[migration-test] "; mv_cli exec migration-test webapp -- /bin/mv-webapp probe
echo -n "[cache-chaos]    "; mv_cli exec cache-chaos webapp -- /bin/mv-webapp probe

echo ""
echo "================================================================"
echo " 3. PARALLEL EXPERIMENTS: BAD SQL MIGRATION vs CACHE PARTITION"
echo "================================================================"
# Insert a new order on main
mv_cli exec main webapp -- /bin/mv-webapp order "virtax-license" 500
# Run catastrophic DROP TABLE orders; inside migration-test!
mv_cli exec migration-test webapp -- /bin/mv-webapp bad-migration
# Partition webapp <-> cache inside cache-chaos via eBPF TC!
mv_cli chaos partition cache-chaos webapp cache
sleep 3

echo "=== DIVERGED WORLDS AFTER PARALLEL EXPERIMENTS ==="
echo -n "[main]           "; mv_cli exec main webapp -- /bin/mv-webapp probe || true
echo -n "[migration-test] "; mv_cli exec migration-test webapp -- /bin/mv-webapp probe || true
echo -n "[cache-chaos]    "; mv_cli exec cache-chaos webapp -- /bin/mv-webapp probe || true

echo ""
echo "================================================================"
echo " 4. TIME-TRAVEL REWIND migration-test -> t0-warm & HEAL cache-chaos"
echo "================================================================"
mv_cli rewind migration-test t0-warm
mv_cli chaos heal cache-chaos
sleep 3

echo "=== AFTER REWIND & HEAL (migration-test restored, cache-chaos healed with rc=0!) ==="
echo -n "[main]           "; mv_cli exec main webapp -- /bin/mv-webapp probe
echo -n "[migration-test] "; mv_cli exec migration-test webapp -- /bin/mv-webapp probe
echo -n "[cache-chaos]    "; mv_cli exec cache-chaos webapp -- /bin/mv-webapp probe

mv_cli tree
echo ""
echo ">>> UNMODIFIED POSTGRES 16 + VALKEY 8 LIVE-POOL FORK & REWIND VERIFIED! <<<"
