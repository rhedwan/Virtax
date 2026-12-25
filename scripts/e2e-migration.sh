#!/usr/bin/env bash
# Rehearse a schema migration on a live fork while the same traffic is
# mirrored to production and to the fork.
#
# The migration is the most common PostgreSQL migration incident: adding an
# index to a large, busy table. A plain CREATE INDEX holds a SHARE lock for
# the whole build and blocks every write; CREATE INDEX CONCURRENTLY does not.
# The script forks the running cluster twice, runs one variant in each fork
# while 160 recorded requests are mirrored, and reports what the callers of
# each fork would have seen next to what production served.
#
# Usage: MV_DISPOSABLE_HOST=1 ./scripts/with-test-guest.sh ./scripts/e2e-migration.sh OUT_DIR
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
out=$1
mkdir -p "$out"
rows=${MV_PAYMENT_ROWS:-3000000}
tmp=$(mktemp -d -t mv-migration-XXXXXX)
state=$tmp/state.json
export MULTIVERSE_SUBNET_START=${MULTIVERSE_SUBNET_START:-6000}
# shellcheck source=/dev/null
source "$root/scripts/cleanup-test-cluster.sh"
trap 'cleanup_test_cluster "$mv" "$tmp"' EXIT

sed "s|image = \"ghcr.io/rhedwan/multiverse-webapp:v0.4.0\"|image = \"${MV_WEBAPP_IMAGE:-local:mv-webapp}\"|" \
  "$root/examples/postgres-valkey-app.toml" >"$tmp/stack.toml"
"$mv" --state "$state" up "$tmp/stack.toml"

echo "=== Seeding public.payments with $rows rows on main ==="
start=$(date +%s)
"$mv" --state "$state" exec main db -- psql -v ON_ERROR_STOP=1 -U app -d shop -c "
  CREATE TABLE public.payments (account int NOT NULL, amount int NOT NULL);
  INSERT INTO public.payments
    SELECT (g::bigint * 7919 % 50000)::int, g % 997 FROM generate_series(1, $rows) g;
  ANALYZE public.payments;"
echo "seeded in $(($(date +%s) - start)) s"

python3 - "$tmp/requests.json" <<'PY'
import json, random, sys
random.seed(7)
reqs = []
for i in range(160):
    account = random.randrange(1, 50000)
    if i % 2 == 0:
        reqs.append({"method": "POST", "path": f"/payment?account={account}&amount={i + 1}"})
    else:
        reqs.append({"method": "GET", "path": f"/payment?account={account}"})
json.dump(reqs, open(sys.argv[1], "w"))
PY

probe="db:psql -U app -d shop -tAc \"SELECT coalesce(string_agg(indexname, ','), 'none') FROM pg_indexes WHERE tablename = 'payments'\""
for variant in plain concurrent; do
  if [[ $variant == plain ]]; then
    sql="CREATE INDEX payments_account_idx ON public.payments (account)"
  else
    sql="CREATE INDEX CONCURRENTLY payments_account_idx ON public.payments (account)"
  fi
  echo "=== Shadow: $sql ==="
  "$mv" --state "$state" shadow \
    --primary main \
    --fork-shadow "index-$variant" \
    --node webapp --port 8080 \
    --requests "$tmp/requests.json" \
    --during-cmd "db:psql -v ON_ERROR_STOP=1 -U app -d shop -c \"$sql\"" \
    --during-after 10 \
    --timeout-ms 8000 \
    --state-probe "$probe" \
    --out "$out/shadow-$variant.json" >"$out/shadow-$variant.log" 2>&1 || {
      tail -20 "$out/shadow-$variant.log" >&2
      exit 1
    }
  "$mv" --state "$state" destroy --branch "index-$variant" >/dev/null
done

python3 - "$out" <<'PY'
import json, statistics, sys
from pathlib import Path
out = Path(sys.argv[1])
summary = {}
for variant in ("plain", "concurrent"):
    rep = json.loads((out / f"shadow-{variant}.json").read_text())
    d = rep["during"]
    lo, hi = d["started_ms"], d["finished_ms"]
    rows = []
    for at, r in zip(rep["sent_ms"], rep["records"]):
        s = r["shadows"][0]
        rows.append({
            "at_ms": at, "method": r["method"],
            "primary_status": r["primary"]["status"], "primary_ms": round(r["primary"]["latency_ms"], 1),
            "shadow_status": s["status"], "shadow_ms": round(s["latency_ms"], 1),
            # The request was in flight on the shadow while the migration ran.
            "during": at < hi and at + s["latency_ms"] > lo,
        })
    def ms(rs, key):
        return round(statistics.median([r[key] for r in rs]), 1) if rs else None
    writes = [r for r in rows if r["method"] == "POST"]
    during_w = [r for r in writes if r["during"]]
    reads_before = [r for r in rows if r["method"] == "GET" and r["at_ms"] + r["shadow_ms"] < lo]
    reads_after = [r for r in rows if r["method"] == "GET" and r["at_ms"] > hi]
    probes = {p["branch"]: p["stdout"] for p in rep["state_probes"]}
    summary[variant] = {
        "migration": d["command"],
        "migration_exit": d["exit_code"],
        "migration_ms": hi - lo,
        "writes_during_migration": len(during_w),
        "shadow_writes_failed_during": sum(1 for r in during_w if r["shadow_status"] != 200),
        "shadow_write_max_ms_during": max((r["shadow_ms"] for r in during_w), default=None),
        "primary_write_max_ms_during": max((r["primary_ms"] for r in during_w), default=None),
        "shadow_writes_over_1s_during": sum(1 for r in during_w if r["shadow_ms"] > 1000),
        "shadow_failures_total": sum(1 for r in rows if r["shadow_status"] != 200),
        "primary_failures_total": sum(1 for r in rows if r["primary_status"] != 200),
        "lookup_median_ms_before": {"primary": ms(reads_before, "primary_ms"), "shadow": ms(reads_before, "shadow_ms")},
        "lookup_median_ms_after": {"primary": ms(reads_after, "primary_ms"), "shadow": ms(reads_after, "shadow_ms")},
        "indexes": probes,
        "requests": rows,
    }
(out / "summary.json").write_text(json.dumps(summary, indent=2))
for v, s in summary.items():
    print(f"{v:>10}: migration {s['migration_ms']} ms (exit {s['migration_exit']}), "
          f"{s['writes_during_migration']} shadow writes in flight during it ({s['shadow_writes_failed_during']} failed, {s['shadow_writes_over_1s_during']} over 1 s), "
          f"slowest shadow write {s['shadow_write_max_ms_during']} ms vs production {s['primary_write_max_ms_during']} ms, "
          f"lookups after: shadow {s['lookup_median_ms_after']['shadow']} ms vs production {s['lookup_median_ms_after']['primary']} ms, "
          f"indexes {s['indexes']}")
plain, conc = summary["plain"], summary["concurrent"]
assert plain["migration_exit"] == 0 and conc["migration_exit"] == 0, "a migration failed"
assert plain["primary_failures_total"] == 0 and conc["primary_failures_total"] == 0, "production failed"
PY

cleanup_test_cluster "$mv" "$tmp"
