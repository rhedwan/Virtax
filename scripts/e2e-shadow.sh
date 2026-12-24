#!/usr/bin/env bash
# End-to-end live verification on Virtax:
# 1. `multiverse shadow` replay mode (--fork-shadow, --setup-cmd, JSON structural diff,
#    --auto-snapshot-on-diff, --state-probe) over Virtax native MachineHandle::tunnel.
# 2. `multiverse shadow` live HTTP/1.1 proxy mode (--listen) returning primary responses while
#    mirroring traffic to a live shadow branch with warm Gen-0 Postgres + Valkey connections.
# 3. `multiverse bisect timeline` binary-searching a 3-snapshot chain to pinpoint the exact
#    first bad checkpoint after a silent migration regression.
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

TMP_DIR="$(mktemp -d -t mv-shadow-XXXXXX)"
STATE="$TMP_DIR/state.json"

# shellcheck disable=SC2317,SC2329
cleanup() {
  local rc=$?
  echo ""
  echo "=== CLEANUP (shadow + timeline bisect) ==="
  if [[ -f "$STATE" ]]; then
    "$MV" --state "$STATE" destroy --all || true
  fi
  rm -rf "$TMP_DIR"
  exit "$rc"
}
trap cleanup EXIT

echo "=== 1. BOOT POSTGRES 16 + VALKEY 8 + MV-WEBAPP ==="
"$MV" --state "$STATE" up "$REPO_ROOT/examples/postgres-valkey-app.toml"
"$MV" --state "$STATE" snapshot main --name s0-clean

echo "=== 2. SHADOW REPLAY: AUTO-FORK + BUGGY MIGRATION + JSON STRUCTURAL DIFF + AUTO-SNAPSHOT ==="
cat > "$TMP_DIR/requests.json" <<'EOF'
[
  { "method": "GET", "path": "/orders" },
  { "method": "POST", "path": "/order?item=switch&amount=50" },
  { "method": "GET", "path": "/orders" }
]
EOF

"$MV" --state "$STATE" shadow \
  --primary main \
  --fork-shadow migration-shadow \
  --setup-cmd "db:psql -U app -d shop -c \"UPDATE public.orders SET amount = amount * 10 WHERE item = 'gpu-node';\"" \
  --node webapp \
  --port 8080 \
  --requests "$TMP_DIR/requests.json" \
  --state-probe "db:psql -U app -d shop -tAc 'SELECT sum(amount) FROM public.orders'" \
  --auto-snapshot-on-diff \
  --out "$TMP_DIR/shadow-replay.json"

python3 - "$TMP_DIR/shadow-replay.json" <<'PY'
import json, sys
rep = json.load(open(sys.argv[1]))
assert rep["total_requests"] == 3, rep
assert rep["diverged_requests"] == 2, f"expected 2 GET /orders diffs and 1 matching POST, got {rep['diverged_requests']}"
assert rep["matched_requests"] == 1, rep
assert rep["state_probe_diverged"] is True
assert len(rep["auto_snapshots"]) == 1, rep["auto_snapshots"]
# First request (GET /orders) must show $.sum diff 300 vs 1200!
diffs0 = {d["path"]: (d["primary"], d["shadow"]) for d in rep["records"][0]["diffs"][0]["field_diffs"]}
assert diffs0["$.sum"] == ("300", "1200"), diffs0
print("Verified replay shadow diff:", diffs0, "| auto_snapshot:", rep["auto_snapshots"][0])
PY

echo "=== 3. SHADOW LIVE HTTP PROXY MODE (--listen) ==="
PORT=18099
"$MV" --state "$STATE" shadow \
  --primary main \
  --targets migration-shadow \
  --node webapp \
  --port 8080 \
  --listen "127.0.0.1:${PORT}" \
  --max-requests 2 \
  --out "$TMP_DIR/shadow-proxy.json" &
PROXY_PID=$!

for ((i = 0; i < 40; i++)); do
  if curl -sS --max-time 2 "http://127.0.0.1:${PORT}/orders" > "$TMP_DIR/proxy-get.json" 2>/dev/null; then
    break
  fi
  sleep 0.2
done
curl -sS --max-time 5 -X POST "http://127.0.0.1:${PORT}/order?item=rack&amount=25" > "$TMP_DIR/proxy-post.json"
wait "$PROXY_PID"

python3 - "$TMP_DIR/proxy-get.json" "$TMP_DIR/proxy-post.json" "$TMP_DIR/shadow-proxy.json" <<'PY'
import json, sys
get_body = json.load(open(sys.argv[1]))
post_body = json.load(open(sys.argv[2]))
proxy_rep = json.load(open(sys.argv[3]))
assert get_body["sum"] == 350, f"expected primary sum 350, got {get_body}"
assert post_body["ok"] is True and post_body["item"] == "rack", post_body
assert proxy_rep["total_requests"] == 2 and proxy_rep["diverged_requests"] == 1
print("Verified live shadow proxy returned primary response while catching shadow divergence!")
PY

echo "=== 4. VERIFY ZERO TCP RECONNECTS ON BOTH main AND migration-shadow ==="
for b in main migration-shadow; do
  probe="$("$MV" --state "$STATE" exec "$b" webapp -- /bin/mv-webapp probe --json)"
  python3 - "$b" "$probe" <<'PY'
import json, sys
b, raw = sys.argv[1], sys.argv[2]
p = json.loads(raw)
assert p["ready"] is True and p["tcp_reconnects"] == 0, f"{b}: {p}"
print(f"  {b}/webapp: ready=True tcp_reconnects=0 pg_rows={p['pg_rows']} pg_sum={p['pg_sum']}")
PY
done

echo "=== 5. AUTOMATED TIMELINE BISECTION (multiverse bisect timeline) ==="
"$MV" --state "$STATE" destroy --branch migration-shadow
# Build a 3-checkpoint chain on main: s0-clean (sum=300) -> s1-healthy (sum=375) -> s2-corrupted (sum=1375)
"$MV" --state "$STATE" snapshot main --name s1-healthy
"$MV" --state "$STATE" exec main db -- psql -U app -d shop -c "UPDATE public.orders SET amount = amount + 1000 WHERE item = 'gpu-node';"
"$MV" --state "$STATE" snapshot main --name s2-corrupted

"$MV" --state "$STATE" bisect timeline \
  --snapshots s0-clean,s1-healthy,s2-corrupted \
  --invariant "db:psql -U app -d shop -tAc 'SELECT sum(amount) < 500 FROM public.orders' | grep -qx t" \
  --out "$TMP_DIR/timeline-bisect.json"

python3 - "$TMP_DIR/timeline-bisect.json" <<'PY'
import json, sys
rep = json.load(open(sys.argv[1]))
assert rep["last_good_snapshot"] == "s1-healthy", rep
assert rep["first_bad_snapshot"] == "s2-corrupted", rep
print("Verified timeline bisect:", rep["last_good_snapshot"], "->", rep["first_bad_snapshot"])
PY

echo ""
echo "PASS: Live multiverse shadow (replay + HTTP proxy + auto-snapshot) and timeline bisect verified!"
