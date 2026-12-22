#!/usr/bin/env python3
"""Run live KV scenarios in series. One fresh cluster and report per attempt."""

import argparse
import json
import math
import os
import secrets
import statistics
import subprocess
import sys
import tempfile
import tomllib
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LEASE_MS = 2200
# cuts, additional parallel branches, deepest generation
CASES = {"A": (1, 0, 1), "B": (1, 3, 1), "C": (1, 0, 3),
         "D": (1, 0, 5), "E": (3, 0, 1)}


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON field")
    return obj


def counter(probe, key):
    value = probe[key]
    if type(value) is not int or value < 0:
        raise ValueError(f"invalid {key}")
    return value


def write_manifest(path, lease_ms):
    """Set one KV election lease on all nodes without editing the example."""
    if type(lease_ms) is not int or not 1000 <= lease_ms <= 30000:
        raise ValueError("KV lease must be between 1000 and 30000 ms")
    template = (ROOT / "examples/kv-cluster.toml").read_text()
    rendered = template.replace("[nodes.env]\n", f'[nodes.env]\nMV_LEASE_MS = "{lease_ms}"\n')
    nodes = tomllib.loads(rendered)["nodes"]
    if len(nodes) != 3 or any(n["env"].get("MV_LEASE_MS") != str(lease_ms) for n in nodes):
        raise ValueError("could not configure all KV leases")
    path.write_text(rendered)


def validate(report, scenario, lease_ms):
    """Require the exact requested plan and complete node and delta coverage."""
    cuts, fanout, depth = CASES[scenario]
    plan = {"boot": ["main"]}
    for i in range(1, cuts + 1):
        plan[f"cut-{i}"] = ["main"]
    plan["fan-1"] = ["fan-1"]
    if fanout:
        plan["parallel"] = [f"par-{i}" for i in range(1, fanout + 1)]
    live = ["main", "fan-1"]
    for i in range(2, depth + 1):
        child = f"depth-g{i}"
        plan[f"cut-{child}"] = [live[-1]]
        plan[child] = [child]
        live.append(child)
    plan["final"] = live
    if (report["schema_version"] != 2 or report["verdict"] != "PASS"
            or report["cleanup"] != "PASS" or report["failure_reasons"]
            or report["parameters"] != dict(cuts=cuts, fanout=fanout, depth=depth)
            or [s["label"] for s in report["steps"]] != list(plan)):
        raise ValueError("unexpected report structure or plan")
    nodes = {"node-1", "node-2", "node-3"}
    if sorted(n["name"] for n in report["topology"]) != sorted(nodes):
        raise ValueError("unexpected topology")
    if any(counter(n, "lease_ms") != lease_ms for n in report["topology"]):
        raise ValueError("unexpected KV lease in topology")
    timings = {}
    deltas = []
    for step in report["steps"]:
        label = step["label"]
        if step["verdict"] != "PASS" or step["expected_branches"] != plan[label]:
            raise ValueError("unverified step")
        for field in ("baseline", "first", "observed", "reconnect_deltas"):
            if set(step[field]) != set(plan[label]) or any(
                    set(branch) != nodes for branch in step[field].values()):
                raise ValueError("incomplete branch or node coverage")
        for branch in plan[label]:
            for node in nodes:
                old = step["baseline"][branch][node]["probe"]
                first = step["first"][branch][node]["probe"]
                new = step["observed"][branch][node]["probe"]
                delta = step["reconnect_deltas"][branch][node]
                if any(counter(p, "lease_ms") != lease_ms for p in (old, first, new)):
                    raise ValueError("unexpected KV lease in probe")
                if (type(delta) is not int or delta != 0 or
                        counter(new, "tcp_reconnects") != counter(old, "tcp_reconnects") or
                        counter(new, "tcp_connects") != counter(old, "tcp_connects") or
                        counter(new, "tcp_attempts") != counter(old, "tcp_attempts") or
                        new["instance"] != old["instance"] or
                        new["ready"] is not True or
                        set(new["links"]) != nodes - {node} or
                        counter(new, "commit_index") <= counter(first, "commit_index")):
                    raise ValueError("invalid workload evidence")
                for peer, link in new["links"].items():
                    initial = first["links"][peer]
                    source = old["links"][peer]
                    if (counter(link, "progress") - counter(initial, "progress") < 2
                            or link["healthy"] is not True
                            or link["id"] != source["id"] or link["socket"] != source["socket"]):
                        raise ValueError("invalid link evidence")
                deltas.append(delta)
        for name, value in step["timings_ms"].items():
            if type(value) is not int or value < 0:
                raise ValueError("invalid timing")
            timings[f"{label}/{name}"] = value
        if any(f"{label}/{key}" not in timings for key in
               ("engine", "application_ready", "application_progress")):
            raise ValueError("missing required timing")
    return timings, sum(deltas)


def stats(samples):
    ordered = sorted(samples)
    data = dict(n=len(ordered), min=ordered[0], median=statistics.median(ordered),
                mean=round(statistics.mean(ordered), 3), max=ordered[-1])
    # Avoid presenting the maximum of a tiny sample as a meaningful tail.
    if len(ordered) >= 20:
        data["p95"] = ordered[math.ceil(len(ordered) * 0.95) - 1]
    return data


def summarize(rows, scenarios, repeats):
    groups = {}
    for name in scenarios:
        subset = [r for r in rows if r["scenario"] == name]
        valid = [r for r in subset if r["verdict"] == "PASS"]
        fail = len(subset) - len(valid)
        groups[name] = dict(
            scheduled=repeats, attempts=len(subset), valid=len(valid),
            unsuccessful=fail, skipped=repeats - len(subset),
            success_rate=len(valid) / len(subset) if subset else None,
            reconnect_deltas=[r["reconnect_delta"] for r in valid],
            timings_ms={key: stats([r["timings_ms"][key] for r in valid])
                        for key in valid[0]["timings_ms"]} if valid else {})
    return groups


def write_results(folder, rows, scenarios, repeats, lease_ms):
    groups = summarize(rows, scenarios, repeats)
    verdict = ("FAIL" if any(r["verdict"] == "FAIL" for r in rows) else
               "PASS" if all(group["valid"] == repeats for group in groups.values())
               else "INCOMPLETE")
    data = dict(verdict=verdict, lease_ms=lease_ms, scenarios=groups, runs=rows)
    lines = ["# KV benchmark matrix", "", f"**{verdict}**", "",
             f"KV leadership lease is {lease_ms} ms on all nodes.", "",
             "| Scenario | Attempts | Valid | Unsuccessful | Skipped |",
             "|---|---:|---:|---:|---:|"]
    for name, group in groups.items():
        lines.append(f"| {name} | {group['attempts']} | {group['valid']} | "
                     f"{group['unsuccessful']} | {group['skipped']} |")
    lines += ["", "Only complete runs with fresh replicated commits and zero additional "
              "reconnects contribute timing samples. All attempted runs count toward the success rate.",
              "", "| Scenario | Step | n | Min ms | Median ms | Mean ms | p95 ms | Max ms |",
              "|---|---|---:|---:|---:|---:|---:|---:|"]
    for name, group in groups.items():
        for key, s in group["timings_ms"].items():
            if key.endswith(("/engine", "/application_progress", "/snapshot_barrier_window")):
                lines.append(f"| {name} | {key} | {s['n']} | {s['min']} | {s['median']} | "
                             f"{s['mean']} | {s.get('p95', 'n/a')} | {s['max']} |")
    for row in rows:
        evidence = row["report"]
        source = f"[{evidence}]({evidence})" if evidence else "no report"
        lines.append(f"\n- {row['scenario']} attempt {row['attempt']} **{row['verdict']}** "
                     f"({source}, exit {row['exit']})")
    for name, payload in (("matrix.json", json.dumps(data, indent=2)),
                          ("matrix.md", "\n".join(lines))):
        temp = folder / f"{name}.tmp"
        temp.write_text(payload + "\n")
        temp.replace(folder / name)
    return verdict


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenarios", default="ABCDE", help="subset of ABCDE")
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--lease-ms", type=int, default=DEFAULT_LEASE_MS,
                        help="KV leadership lease in ms (1000 to 30000, default %(default)s)")
    parser.add_argument("--results", type=Path, default=ROOT / "benchmarks/results")
    opts = parser.parse_args()
    cases = opts.scenarios
    if (opts.repeats <= 0 or not cases or len(set(cases)) != len(cases)
            or not set(cases) <= CASES.keys()):
        parser.error("expected positive repeats and a unique subset of ABCDE")
    if not os.environ.get("MV_KV_IMAGE"):
        parser.error("set MV_KV_IMAGE to the benchmark workload image")
    if not 1000 <= opts.lease_ms <= 30000:
        parser.error("--lease-ms must be between 1000 and 30000")
    with tempfile.TemporaryDirectory(prefix="multiverse-kv-") as folder:
        manifest = Path(folder) / "kv-cluster.toml"
        write_manifest(manifest, opts.lease_ms)
        return run_matrix(opts, manifest)


def run_matrix(opts, manifest):
    cases = opts.scenarios
    cli = os.environ.get("MULTIVERSE_BIN", "multiverse")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    folder = (opts.results / f"kv-{stamp}-{secrets.token_hex(4)}").resolve()
    folder.mkdir(mode=0o700, parents=True)
    print(f"Benchmark matrix in {folder}", flush=True)
    rows = []
    for attempt in range(1, opts.repeats + 1):
        for scenario in cases:
            path = folder / f"{scenario}-{attempt:02}" / "report.json"
            cuts, fanout, depth = CASES[scenario]
            cmd = [cli, "bench", "--manifest", manifest,
                   "--cuts", str(cuts), "--fanout", str(fanout), "--depth", str(depth),
                   "--out", path]
            row = dict(scenario=scenario, attempt=attempt, verdict="INCOMPLETE",
                       exit=None, cleanup="INCOMPLETE", report=None)
            rows.append(row)
            write_results(folder, rows, cases, opts.repeats, opts.lease_ms)
            try:
                row["exit"] = subprocess.run(cmd, check=False).returncode
                report = json.loads(path.read_text(), object_pairs_hook=unique)
                row["report"] = str(path.relative_to(folder))
                row["cleanup"] = report["cleanup"]
                if report["verdict"] == "FAIL":
                    row["verdict"] = "FAIL"
                elif report["verdict"] == "PASS" and row["exit"] == 0:
                    timings, delta = validate(report, scenario, opts.lease_ms)
                    summary = path.with_name("summary.md").read_text()
                    if "**PASS**" not in summary or report["run_id"] not in summary:
                        raise ValueError("Markdown summary disagrees")
                    row.update(verdict="PASS", timings_ms=timings, reconnect_delta=delta)
            except (OSError, KeyError, TypeError, ValueError, IndexError) as err:
                row["error"] = type(err).__name__
                print(f"{scenario} attempt {attempt} report incomplete", file=sys.stderr)
            verdict = write_results(folder, rows, cases, opts.repeats, opts.lease_ms)
            if row["cleanup"] != "PASS":
                print("Stopping because cleanup could not be verified", file=sys.stderr)
                return 1
    return int(verdict != "PASS")


if __name__ == "__main__":
    sys.exit(run())
