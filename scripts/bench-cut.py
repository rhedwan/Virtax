#!/usr/bin/env python3
"""Are cluster Points one consistent instant? Measure it on a live mesh.

Boots examples/mesh-cluster.toml (every node streams hash-chained records to
every other over one TCP connection per pair), then repeats, per capture mode:

  1. snapshot the running cluster,
  2. read the cut proof (connection-by-connection ledger check),
  3. read the parent's longest silence on any stream during the capture,
  4. fork the snapshot and check that every stream in the fork carried on:
     same connection, unbroken hash chain, records still arriving.

Modes: paused (the default: pause, capture, wait for the pool, resume), running
(never paused: gates stay closed while Virtax freezes each machine), apart (one
machine at a time, a negative control that must be flagged inconsistent and
whose forks break).

Run on a disposable Virtax worker as root through scripts/with-test-guest.sh.
"""

import argparse
import concurrent.futures
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def cli(state, *args, check=True, timeout=600, trace=False):
    binary = os.environ.get("MULTIVERSE_BIN", "target/release/multiverse")
    env = dict(os.environ, MULTIVERSE_TRACE="1") if trace else None
    res = subprocess.run(
        [binary, "--state", state, *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
    )
    if check and res.returncode != 0:
        raise RuntimeError(f"multiverse {' '.join(args)}: {res.stderr.strip()[-2000:]}")
    return res


def probe(state, branch, node, mode="--strict"):
    res = cli(state, "exec", branch, node, "--", "/bin/mv-mesh", "probe", mode, check=False, timeout=60)
    try:
        return json.loads(res.stdout.strip().splitlines()[-1])
    except (IndexError, json.JSONDecodeError):
        return {"healthy": False, "error": (res.stderr or res.stdout).strip()[-400:]}


def probe_all(state, branch, mode="--strict"):
    names = nodes(state, branch)
    with concurrent.futures.ThreadPoolExecutor(len(names)) as pool:
        return dict(zip(names, pool.map(lambda n: probe(state, branch, n, mode), names)))


def worker_machines():
    res = subprocess.run(["vx", "machine", "list", "--json"], capture_output=True, text=True, timeout=60)
    return len(json.loads(res.stdout)["machines"]) if res.returncode == 0 else None


def destroy(state, branch, expected):
    """Remove a fork and prove it is gone: the mesh must not grow round by round."""
    notes = []
    for attempt in range(3):
        res = cli(state, "destroy", "--branch", branch, check=False, timeout=300)
        if res.returncode:
            notes.append(res.stderr.strip()[-300:])
            cli(state, "recover", check=False, timeout=300)
        st = load(state)
        if branch not in st["branches"] and not st["pending"] and worker_machines() == expected:
            return notes
        time.sleep(5)
    raise RuntimeError(f"fork {branch} not removed: {notes}")


def load(state):
    return json.loads(Path(state).read_text())


def nodes(state, branch):
    return sorted(load(state)["branches"][branch]["nodes"])


def wait_healthy(state, branch, deadline_s):
    end = time.time() + deadline_s
    last = {}
    while time.time() < end:
        last = {n: probe(state, branch, n) for n in nodes(state, branch)}
        if all(v.get("healthy") for v in last.values()):
            return True, last
        time.sleep(1)
    return False, last


def streams(status):
    """(carried, total) inbound streams of one node's status."""
    inbound = status.get("inbound", [])
    ok = sum(1 for s in inbound if s.get("error") is None and s.get("since_last_ms", 10**9) < 3000)
    return ok, len(inbound) + len(status.get("missing", []))


def one_round(state, mode, i, settle_s):
    snap = f"{mode}-{i}"
    fork = f"f-{mode}-{i}"
    probe_all(state, "main", "--reset")
    started = time.time()
    res = cli(state, "--capture", mode, "snapshot", "main", "--name", snap, trace=True)
    snapshot_ms = round((time.time() - started) * 1000)
    trace = [line[len("[trace] "):] for line in res.stderr.splitlines() if line.startswith("[trace] ")]
    s = load(state)["snapshots"][snap]
    proof = s.get("cut") or {}
    parent = probe_all(state, "main")
    row = {
        "mode": mode,
        "round": i,
        "snapshot_ms": snapshot_ms,
        "gate_window_ms": s["phase_ms"].get("barrier_window"),
        "phase_ms": s["phase_ms"],
        "consistent": proof.get("consistent"),
        "connections": proof.get("connections"),
        "in_flight_bytes": proof.get("in_flight_bytes"),
        "violations": len(proof.get("violations", [])),
        "first_violation": (proof.get("violations") or [None])[0],
        "sealed": proof.get("sealed"),
        "parent_longest_silence_ms": max((v.get("max_gap_ms", 0) for v in parent.values()), default=None),
        "parent_healthy": all(v.get("healthy") for v in parent.values()),
        "trace": trace,
    }
    started = time.time()
    extra = ["--allow-inconsistent-cut"] if mode == "apart" else []
    res = cli(state, *extra, "fork", "main", "--name", fork, "--from-snapshot", snap, check=False)
    row["fork_ms"] = round((time.time() - started) * 1000)
    row["fork_error"] = res.stderr.strip()[-600:] if res.returncode else None
    if res.returncode == 0:
        row["restored_cut"] = load(state)["branches"][fork].get("restored_cut")
        time.sleep(settle_s)
        statuses = probe_all(state, fork)
        carried = [streams(v) for v in statuses.values()]
        row["fork_streams_carried"] = sum(c for c, _ in carried)
        row["fork_streams_total"] = sum(t for _, t in carried)
        row["fork_errors"] = sorted(
            {s["error"] for v in statuses.values() for s in v.get("inbound", []) if s.get("error")}
        )[:5]
    if fork in load(state)["branches"] or load(state)["pending"]:
        row["destroy_notes"] = destroy(state, fork, len(nodes(state, "main")))
    # Every Point holds memory layers in the pool. Virtax stops granting room
    # to existing disks below half of the pool free, so keep only main.
    cli(state, "destroy", "--snapshot", snap, check=False, timeout=300)
    row["machines_on_worker"] = worker_machines()
    return row


def summarize(rows):
    out = {}
    for mode in sorted({r["mode"] for r in rows}):
        rs = [r for r in rows if r["mode"] == mode]
        gate = [r["gate_window_ms"] for r in rs if r["gate_window_ms"] is not None]
        quiet = [r["parent_longest_silence_ms"] for r in rs if r["parent_longest_silence_ms"] is not None]
        forked = [r for r in rs if r.get("fork_streams_total")]
        out[mode] = {
            "rounds": len(rs),
            "cut_consistent": sum(1 for r in rs if r["consistent"]),
            "forks_all_streams_carried_on": sum(
                1 for r in forked if r["fork_streams_carried"] == r["fork_streams_total"]
            ),
            "forks_checked": len(forked),
            "streams_carried": f'{sum(r["fork_streams_carried"] for r in forked)}/{sum(r["fork_streams_total"] for r in forked)}',
            "gate_window_ms_median": statistics.median(gate) if gate else None,
            "gate_window_ms_max": max(gate) if gate else None,
            "parent_silence_ms_median": statistics.median(quiet) if quiet else None,
            "parent_silence_ms_max": max(quiet) if quiet else None,
            "parent_stayed_healthy": sum(1 for r in rs if r["parent_healthy"]),
            "median_in_flight_bytes": statistics.median([r["in_flight_bytes"] or 0 for r in rs]),
        }
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default="examples/mesh-cluster.toml")
    ap.add_argument("--paused", type=int, default=20)
    ap.add_argument("--running", type=int, default=10)
    ap.add_argument("--apart", type=int, default=10)
    ap.add_argument("--settle", type=float, default=5.0, help="seconds a fork runs before it is checked")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    if os.environ.get("MV_DISPOSABLE_HOST") != "1":
        print("SKIPPED requires MV_DISPOSABLE_HOST=1 on a disposable Virtax worker", file=sys.stderr)
        return 77
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    state = str(Path(tempfile.mkdtemp(prefix="mv-cut-")) / "state.json")
    env_start = os.environ.setdefault("MULTIVERSE_SUBNET_START", "4000")
    rows = []
    try:
        cli(state, "up", args.manifest, "--branch", "main", timeout=900)
        ok, status = wait_healthy(state, "main", 90)
        if not ok:
            raise RuntimeError(f"mesh never became healthy: {json.dumps(status)[:2000]}")
        # Interleave the modes so slow drift on the host hits each alike.
        counts = {"paused": args.paused, "running": args.running, "apart": args.apart}
        plan = [
            (mode, i)
            for i in range(1, max(counts.values()) + 1)
            for mode in ("paused", "running", "apart")
            if i <= counts[mode]
        ]
        for mode, i in plan:
            try:
                row = one_round(state, mode, i, args.settle)
            except Exception as e:  # keep the run going, record the failure
                row = {"mode": mode, "round": i, "error": str(e)[-1500:], "consistent": None,
                       "gate_window_ms": None, "parent_longest_silence_ms": None,
                       "parent_healthy": False, "in_flight_bytes": None}
                # An aborted capture releases its gates and leaves a journal
                # entry; finish it so the next round starts clean.
                rec = cli(state, "recover", check=False, timeout=600)
                row["recovered"] = rec.returncode == 0
                if not rec.returncode:
                    st = load(state)
                    for name in list(st["snapshots"]):
                        cli(state, "destroy", "--snapshot", name, check=False, timeout=300)
                    for name in [b for b in st["branches"] if b != "main"]:
                        destroy(state, name, len(nodes(state, "main")))
            rows.append(row)
            print(json.dumps(row), flush=True)
            out.write_text(json.dumps({"rows": rows, "summary": summarize(rows)}, indent=2))
    finally:
        cli(state, "destroy", "--all", check=False, timeout=900)
    result = {"manifest": args.manifest, "subnet_start": env_start, "rows": rows, "summary": summarize(rows)}
    out.write_text(json.dumps(result, indent=2))
    print(json.dumps(result["summary"], indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
