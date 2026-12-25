#!/usr/bin/env bash
# What does Multiverse's eBPF address translation cost on the wire?
#
# Measures TCP request/response latency (64-byte ping-pong) and one-way bulk
# throughput between two Virtax machines in four configurations, one at a
# time on an otherwise idle worker:
#   native      machines without the Multiverse guest service
#   overlay     the same machines over a minimal user-space TUN/UDP overlay,
#               the way overlay-based forking tools carry member traffic
#   gen0        a Multiverse branch: eBPF hooks attached, nothing rewritten
#   translated  a fork of gen0, measured on the connections opened at gen0,
#               so eBPF rewrites both addresses of every packet both ways
#
# Usage: MV_DISPOSABLE_HOST=1 ./scripts/with-test-guest.sh ./scripts/bench-net.sh OUT_DIR
set -euo pipefail
if [[ ${MV_DISPOSABLE_HOST:-} != 1 || $# != 1 ]]; then
  echo "SKIPPED requires MV_DISPOSABLE_HOST=1 and an output directory" >&2
  exit 77
fi
if [[ -f /etc/profile.d/virtax.sh ]]; then
  # shellcheck source=/dev/null
  source /etc/profile.d/virtax.sh
fi
root=$(cd "$(dirname "$0")/.." && pwd)
mv=${MULTIVERSE_BIN:-$root/target/release/multiverse}
bin=${MULTIVERSE_LOCAL_BIN_DIR:-$root/target/x86_64-unknown-linux-musl/release}/mv-netbench
out=$1
secs=${NB_SECS:-45}
mkdir -p "$out"
[[ -x $bin ]]
tag=nb-$$
tmp=$(mktemp -d -t mv-net-XXXXXX)
state=$tmp/state.json
export MULTIVERSE_SUBNET_START=${MULTIVERSE_SUBNET_START:-7000}
cleanup() {
  local rc=$?
  set +e
  "$mv" --state "$state" destroy --all >/dev/null 2>&1
  for m in $(vx machine list --json | jq -r --arg t "$tag" '.machines[] | select(.labels.bench==$t) | .id'); do
    vx machine stop "$m" >/dev/null 2>&1
    vx machine wait "$m" stopped >/dev/null 2>&1
    vx machine remove "$m" --disks all >/dev/null 2>&1
  done
  for n in $(vx network list --json | jq -r --arg t "$tag" '.networks[] | select(.labels.bench==$t) | .id'); do
    vx network remove "$n" >/dev/null 2>&1
  done
  for d in $(vx disk list --json | jq -r --arg t "$tag" '.disks[] | select(.labels.bench==$t) | .id'); do
    vx disk remove "$d" >/dev/null 2>&1
  done
  rm -rf -- "$tmp"
  exit "$rc"
}
trap cleanup EXIT
now_ms() { echo $(($(date +%s%N) / 1000000)); }

echo "=== native and overlay: two machines without the Multiverse guest service ==="
base=$(vx disk from-image docker.io/library/busybox:1.37 --label bench=$tag --json | jq -r .id)
vx disk wait "$base" >/dev/null
net=$(vx network create --range 10.120.7.0/24 --label bench=$tag --json | jq -r .id)
stage='until [ -x /bin/mv-netbench ]; do sleep 0.05; done'
tun() {
  # $1 peer, $2 own overlay address
  echo "/bin/mv-netbench tunnel --peer $1 >/tmp/tunnel.log 2>&1 & sleep 1; ip addr add $2/24 dev tun0 && ip link set tun0 mtu 1400 up"
}
server_cmd="$stage; $(tun 10.120.7.21 192.168.77.20); /bin/mv-netbench server & wait"
client_cmd="$stage; $(tun 10.120.7.20 192.168.77.21); sleep 2
/bin/mv-netbench daemon --target 10.120.7.20:5201 --out /tmp/native.jsonl & p=\$!; sleep $secs; kill \$p
/bin/mv-netbench daemon --target 192.168.77.20:5201 --out /tmp/overlay.jsonl & p=\$!; sleep $secs; kill \$p
touch /tmp/done; sleep 100000"
machine() {
  local disk
  disk=$(vx disk copy "$base" --label bench=$tag --json | jq -r .id)
  vx disk wait "$disk" >/dev/null
  vx machine create "$disk" --memory 256M --net "eth0=$net:$1" --label bench=$tag --json --wait \
    --command /bin/sh --command -c --command "$2" | jq -r .id
}
srv=$(machine 10.120.7.20 "$server_cmd")
cli=$(machine 10.120.7.21 "$client_cmd")
for m in "$srv" "$cli"; do
  vx machine fs write "$m" /bin/mv-netbench --input "$bin" --mode 755 >/dev/null
done
deadline=$(($(date +%s) + 2 * secs + 60))
until vx machine exec "$cli" --no-terminal -- test -e /tmp/done 2>/dev/null; do
  (($(date +%s) < deadline)) || { echo "client did not finish" >&2; exit 1; }
  sleep 5
done
vx machine exec "$cli" --no-terminal -- cat /tmp/native.jsonl >"$out/native.jsonl"
vx machine exec "$cli" --no-terminal -- cat /tmp/overlay.jsonl >"$out/overlay.jsonl" 2>/dev/null || : >"$out/overlay.jsonl"
vx machine exec "$cli" --no-terminal -- cat /tmp/tunnel.log >"$out/tunnel.log" 2>/dev/null || true
for m in "$srv" "$cli"; do
  vx machine stop "$m" >/dev/null
  vx machine wait "$m" stopped >/dev/null
  vx machine remove "$m" --disks all >/dev/null
done

echo "=== gen0: a Multiverse branch with the eBPF hooks attached ==="
"$mv" --state "$state" up "$root/examples/netbench.toml"
sleep "$secs"
"$mv" --state "$state" exec main nb-client -- cat /tmp/netbench.jsonl >"$out/gen0.jsonl"

echo "=== translated: a fork, on the connections opened at gen0 ==="
"$mv" --state "$state" fork main --name nb-fork >"$out/fork.log"
# Only the fork runs while it is measured.
"$mv" --state "$state" hibernate main >>"$out/fork.log"
forked=$(now_ms)
sleep "$secs"
"$mv" --state "$state" exec nb-fork nb-client -- cat /tmp/netbench.jsonl >"$out/fork-all.jsonl"
"$mv" --state "$state" status nb-fork >"$out/fork-status.txt" 2>&1 || true

python3 - "$out" "$forked" <<'PY'
import json, statistics, sys
from pathlib import Path
out, forked = Path(sys.argv[1]), int(sys.argv[2])
def lines(name, after=0):
    p = out / name
    rows = [json.loads(l) for l in p.read_text().splitlines() if l.strip()] if p.exists() else []
    return [r for r in rows if r["t_ms"] > after]
sets = {
    "native": lines("native.jsonl"),
    "overlay": lines("overlay.jsonl"),
    "gen0": lines("gen0.jsonl"),
    "translated": lines("fork-all.jsonl", after=forked + 2000),
}
(out / "translated.jsonl").write_text("".join(json.dumps(r) + "\n" for r in sets["translated"]))
gen0_conns = {r["conn"] for r in sets["gen0"]}
summary = {}
for name, rows in sets.items():
    rr = [r for r in rows if r["phase"] == "rr" and not r["error"] and r["n"]][1:]
    bulk = [r for r in rows if r["phase"] == "bulk" and not r["error"]][1:]
    med = lambda xs: round(statistics.median(xs), 1) if xs else None
    summary[name] = {
        "cycles": len(rr),
        "rr_p50_us": med([r["p50_us"] for r in rr]),
        "rr_p99_us": med([r["p99_us"] for r in rr]),
        "rr_per_s": med([r["n"] / 3 for r in rr]),
        "bulk_mbps": med([r["mbps"] for r in bulk]),
        "errors": sorted({r["error"] for r in rows if r.get("error")}),
        "connections": sorted({r["conn"] for r in rows}),
    }
summary["translated"]["same_connections_as_gen0"] = set(summary["translated"]["connections"]) <= gen0_conns
base = summary["native"]
for name, s in summary.items():
    if base["rr_p50_us"] and s["rr_p50_us"]:
        s["rr_p50_vs_native"] = round(s["rr_p50_us"] / base["rr_p50_us"], 3)
    if base["bulk_mbps"] and s["bulk_mbps"]:
        s["bulk_vs_native"] = round(s["bulk_mbps"] / base["bulk_mbps"], 3)
(out / "summary.json").write_text(json.dumps(summary, indent=2))
for name, s in summary.items():
    print(f"{name:>10}: cycles={s['cycles']} rr p50={s['rr_p50_us']} us p99={s['rr_p99_us']} us "
          f"bulk={s['bulk_mbps']} Mbit/s  vs native: rr={s.get('rr_p50_vs_native')} bulk={s.get('bulk_vs_native')} {s['errors'] or ''}")
assert summary["translated"]["same_connections_as_gen0"], "fork measured new connections"
PY
