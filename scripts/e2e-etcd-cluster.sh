#!/usr/bin/env bash
# End-to-end live verification on Virtax:
# Unmodified 3-node etcd Raft cluster (quay.io/coreos/etcd:v3.5.17) + surgical port-2380
# grey-failure injection + automated `multiverse bisect faults` (ddmin) 2-fault isolation + rewind.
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

TMP_DIR="$(mktemp -d -t mv-etcd-XXXXXX)"
STATE="$TMP_DIR/state.json"

# shellcheck source=/dev/null
source "$REPO_ROOT/scripts/cleanup-test-cluster.sh"
trap 'cleanup_test_cluster "$MV" "$TMP_DIR"' EXIT

etcdctl_exec() {
  local branch="$1"
  local node="$2"
  shift 2
  "$MV" --state "$STATE" exec "$branch" "$node" -- \
    /usr/local/bin/etcdctl --endpoints=http://127.0.0.1:2379 --dial-timeout=2s --command-timeout=2s "$@"
}

echo "=== 1. BOOT UNMODIFIED 3-NODE ETCD RAFT CLUSTER (quay.io/coreos/etcd:v3.5.17) ==="
"$MV" --state "$STATE" up "$REPO_ROOT/examples/etcd-cluster.toml"

echo "=== 2. WRITE GEN-0 BASELINE KEY & VERIFY 3-NODE RAFT QUORUM ==="
etcdctl_exec main etcd-1 put /multiverse/genesis gen0-ok
for n in etcd-1 etcd-2 etcd-3; do
  val="$(etcdctl_exec main "$n" get /multiverse/genesis --print-value-only | tr -d '[:space:]')"
  if [[ "$val" != "gen0-ok" ]]; then
    echo "FAIL: main/$n expected gen0-ok, got '$val'" >&2
    exit 1
  fi
done
echo "  All 3 etcd nodes serving linearizable quorum reads (genesis=gen0-ok)."

echo "=== 3. COORDINATED CHECKPOINT + LIVE FORK INTO clean-fork & grey-fault ==="
"$MV" --state "$STATE" snapshot main --name snap-quorum
"$MV" --state "$STATE" fork main --from-snapshot snap-quorum --name clean-fork
"$MV" --state "$STATE" fork main --from-snapshot snap-quorum --name grey-fault

# A healthy Raft quorum alone does not show that both hooks saw the
# connections from the start. Reject an unchecked or partially observed cut.
python3 - "$STATE" <<'PY'
import json, sys
with open(sys.argv[1]) as file:
    state = json.load(file)
cut = state["snapshots"]["snap-quorum"]["cut"]
if not (cut and cut["sealed"] and cut["consistent"] and not cut["violations"]
        and not cut["unverifiable"] and cut["matched_syn"] == cut["connections"] > 0
        and set(cut["digests"]) == {"etcd-1", "etcd-2", "etcd-3"}):
    sys.exit("FAIL: missing or incomplete etcd startup and cut proof")
for name in ("clean-fork", "grey-fault"):
    branch = state["branches"][name]
    if branch["parent_snapshot"] != "snap-quorum" or branch["restored_cut"] is not True:
        sys.exit(f"FAIL: {name} did not restore the verified checkpoint")
print(f"Verified opening SYNs on both ends of {cut['connections']} connections and both restores")
PY

echo "=== 4. VERIFY INDEPENDENT QUORUM WRITES ON GEN-0 PEER URLS ACROSS BRANCHES ==="
etcdctl_exec main etcd-1 put /multiverse/branch main-val
etcdctl_exec clean-fork etcd-2 put /multiverse/branch fork-val

MAIN_VAL="$(etcdctl_exec main etcd-3 get /multiverse/branch --print-value-only | tr -d '[:space:]')"
FORK_VAL="$(etcdctl_exec clean-fork etcd-1 get /multiverse/branch --print-value-only | tr -d '[:space:]')"
echo "  main/etcd-3=/multiverse/branch -> $MAIN_VAL | clean-fork/etcd-1=/multiverse/branch -> $FORK_VAL"
if [[ "$MAIN_VAL" != "main-val" || "$FORK_VAL" != "fork-val" ]]; then
  echo "FAIL: branch isolation mismatch" >&2
  exit 1
fi

echo "=== 5. SURGICAL PORT-2380 PARTITION & TCP RST ON grey-fault ==="
# Cut ONLY Raft peer port 2380 between etcd-1 and its two peers while leaving client port 2379 open!
"$MV" --state "$STATE" chaos partition grey-fault etcd-1 etcd-2 --port 2380
"$MV" --state "$STATE" chaos partition grey-fault etcd-1 etcd-3 --port 2380
"$MV" --state "$STATE" chaos reset grey-fault etcd-1 --peer etcd-2 --port 2380
sleep 2

if etcdctl_exec grey-fault etcd-1 put /multiverse/should-fail nope >/dev/null 2>&1; then
  echo "FAIL: isolated etcd-1 should not commit linearizable write without quorum" >&2
  exit 1
fi
echo "  grey-fault/etcd-1 write blocked by port-2380 Raft partition (client port 2379 stayed reachable)."
# Majority side (etcd-2 + etcd-3) MUST elect a leader within ~3-6s and still commit writes!
maj_ok=0
for ((i = 0; i < 10; i++)); do
  if etcdctl_exec grey-fault etcd-2 put /multiverse/majority-alive yes >/dev/null 2>&1; then
    maj_ok=1
    break
  fi
  sleep 0.5
done
if [[ "$maj_ok" != "1" ]]; then
  echo "FAIL: majority side (etcd-2 + etcd-3) did not commit write after isolating etcd-1" >&2
  exit 1
fi
echo "  grey-fault majority (etcd-2 + etcd-3) still commits writes!"

echo "=== 6. REWIND grey-fault BACK TO snap-quorum ==="
"$MV" --state "$STATE" rewind grey-fault snap-quorum
etcdctl_exec grey-fault etcd-1 put /multiverse/after-rewind restored
REW_VAL="$(etcdctl_exec grey-fault etcd-3 get /multiverse/after-rewind --print-value-only | tr -d '[:space:]')"
if [[ "$REW_VAL" != "restored" ]]; then
  echo "FAIL: grey-fault rewind did not restore 3-node quorum" >&2
  exit 1
fi
echo "  grey-fault rewound and restored full 3-node Raft linearizable writes!"

# Destroy clean-fork & grey-fault before bisect so worker has ample RAM for ddmin probe forks.
"$MV" --state "$STATE" destroy --branch clean-fork
"$MV" --state "$STATE" destroy --branch grey-fault

echo "=== 7. AUTOMATED DELTA-DEBUGGING: multiverse bisect faults (2-FAULT QUORUM INTERACTION) ==="
read -r LEADER_NODE PEER_A PEER_B < <(python3 - <<PY
import json, subprocess, sys
nodes = ["etcd-1", "etcd-2", "etcd-3"]
for n in nodes:
    raw = subprocess.check_output([
        "$MV", "--state", "$STATE", "exec", "main", n, "--",
        "/usr/local/bin/etcdctl", "--endpoints=http://127.0.0.1:2379",
        "--dial-timeout=2s", "--command-timeout=2s", "endpoint", "status", "-w", "json"
    ], text=True)
    st = json.loads(raw)[0]["Status"]
    if st.get("header", {}).get("member_id") == st.get("leader"):
        others = [x for x in nodes if x != n]
        print(n, others[0], others[1])
        sys.exit(0)
sys.exit(1)
PY
)
echo "  Live Raft leader on main: $LEADER_NODE (peers: $PEER_A, $PEER_B)"

cat > "$TMP_DIR/faults.json" <<EOF
[
  {
    "id": "f1-unused-port-9001",
    "kind": "partition",
    "node": "$LEADER_NODE",
    "peer": "$PEER_A",
    "port": 9001
  },
  {
    "id": "f2-raft-2380-peer-a",
    "kind": "partition",
    "node": "$LEADER_NODE",
    "peer": "$PEER_A",
    "port": 2380
  },
  {
    "id": "f3-raft-2380-peer-b",
    "kind": "partition",
    "node": "$LEADER_NODE",
    "peer": "$PEER_B",
    "port": 2380
  },
  {
    "id": "f4-unused-port-9002",
    "kind": "partition",
    "node": "$PEER_A",
    "peer": "$PEER_B",
    "port": 9002
  }
]
EOF

"$MV" --state "$STATE" bisect faults \
  --from-snapshot snap-quorum \
  --faults "$TMP_DIR/faults.json" \
  --invariant "${LEADER_NODE}:/usr/local/bin/etcdctl --endpoints=http://127.0.0.1:2379 --dial-timeout=2s --command-timeout=2s put /bisect/probe ok" \
  --settle-ms 3500 \
  --timeout-ms 6000 \
  --out "$TMP_DIR/bisect-report.json"

python3 - "$TMP_DIR/bisect-report.json" <<'PY'
import json, sys
report = json.load(open(sys.argv[1]))
ids = sorted(f["id"] for f in report["minimal_faults"])
expected = ["f2-raft-2380-peer-a", "f3-raft-2380-peer-b"]
if ids != expected:
    sys.exit(f"expected {expected}, got {ids}")
print("Verified minimal 2-fault quorum culprit set:", ids)
PY

echo ""
cleanup_test_cluster "$MV" "$TMP_DIR"
echo "PASS: Unmodified 3-node etcd Raft fork, port-2380 chaos, rewind, and ddmin 2-fault isolation verified!"
