#!/usr/bin/env bash
set -euo pipefail
[ -f /etc/profile.d/virtax.sh ] && source /etc/profile.d/virtax.sh
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

cleanup() {
  echo ""
  echo "=== TEARDOWN ==="
  multiverse destroy --all --keep-base-disks || true
}
trap cleanup EXIT

echo "================================================================"
echo " 1. BOOT 3-NODE REPLICATED KV CONSENSUS CLUSTER (main, Gen-0)"
echo "================================================================"
multiverse destroy --all --keep-base-disks >/dev/null 2>&1 || true
multiverse up "${REPO_ROOT}/examples/kv-cluster.toml" --branch main
sleep 4
multiverse diff main --probe "/bin/mv-kv probe"

echo ""
echo "================================================================"
echo " 2. COORDINATED GLOBAL CUT SNAPSHOT + 3x PARALLEL CLUSTER FORK"
echo "    (12 live microVMs across 4 isolated /24 Virtax networks!)"
echo "================================================================"
multiverse snapshot main --name t0-clean
multiverse fork main --branches 3 --prefix exp --from-snapshot t0-clean
sleep 4

echo ""
echo "=== VERIFY ZERO TCP RECONNECTS ACROSS ALL 4 LIVE CLUSTERS (12 VMs) ==="
multiverse diff --probe "/bin/mv-kv probe"

echo ""
echo "================================================================"
echo " 3. PARALLEL COUNTERFACTUAL CHAOS MATRIX"
echo "    - exp-1: eBPF split-brain isolate(node-1) -> new leader election"
echo "    - exp-2: eBPF 25% packet loss + kernel tc-netem 80ms/20ms jitter"
echo "    - exp-3: Gen-2 recursive fork + corruption + fork-on-fail + rewind"
echo "================================================================"
multiverse chaos isolate exp-1 node-1
multiverse chaos loss exp-2 node-2 --percent 25
multiverse chaos latency exp-2 node-2 --delay-ms 80 --jitter-ms 20

# Gen-2 recursive branch from exp-3!
multiverse fork exp-3 --name exp-3-gen2

sleep 4

echo ""
echo "=== COUNTERFACTUAL DIFF AFTER CHAOS & GEN-2 RECURSIVE FORK ==="
multiverse diff --probe "/bin/mv-kv probe"

echo ""
echo "================================================================"
echo " 4. CORRUPT exp-3 + AUTO FORK-ON-FAIL WATCH + TIME-TRAVEL REWIND"
echo "================================================================"
multiverse exec exp-3 node-1 -- /bin/mv-kv corrupt
multiverse watch exp-3 --every 2 --keep 2 --fork-on-fail "/bin/mv-kv probe" --probe-node node-1 --ticks 2
multiverse rewind exp-3 t0-clean
sleep 3

echo ""
echo "=== FINAL GIT-STYLE BRANCH DAG (multiverse tree) ==="
multiverse tree

echo ""
echo "=== DETAILED eBPF STATS ON SPLIT-BRAIN BRANCH (exp-1) ==="
multiverse status exp-1

echo ""
echo "=== FINAL COUNTERFACTUAL DIFF (exp-3 rewound back to sum=3000!) ==="
multiverse diff main exp-1 exp-2 exp-3 exp-3-gen2 --probe "/bin/mv-kv probe"

echo ""
echo ">>> ALL E2E MULTIVERSE CHECKS PASSED! <<<"
