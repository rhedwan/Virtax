#!/usr/bin/env python3
"""Render the results of scripts/bench-cut.py as a Markdown table."""

import json
import statistics
import sys


def main(path):
    rows = json.load(open(path))["rows"]
    order = ("paused", "running", "apart")
    out = [
        "| Capture | Rounds | Cut check | Forks where all 30 streams carried on | Gate closed, median (max) | Longest stream silence on the parent, median (max) |",
        "| --- | ---: | --- | ---: | ---: | ---: |",
    ]
    for mode in order:
        rs = [r for r in rows if r["mode"] == mode]
        if not rs:
            continue
        ok = [r for r in rs if not r.get("error")]
        gate = [r["gate_window_ms"] for r in ok if r.get("gate_window_ms") is not None]
        quiet = [r["parent_longest_silence_ms"] for r in ok if r.get("parent_longest_silence_ms") is not None]
        forked = [r for r in ok if r.get("fork_streams_total")]
        carried = sum(1 for r in forked if r["fork_streams_carried"] == r["fork_streams_total"])
        consistent = sum(1 for r in ok if r.get("consistent"))
        if mode == "apart":
            viol = [r["violations"] for r in ok]
            check = f"{len(ok) - consistent} of {len(ok)} inconsistent ({min(viol)} to {max(viol)} violations each)"
        else:
            check = f"{consistent} of {len(ok)} consistent"
        failed = len(rs) - len(ok)
        rounds = f"{len(rs)}" + (f" ({failed} aborted)" if failed else "")
        out.append(
            f"| `{mode}` | {rounds} | {check} | {carried} of {len(forked)} |"
            f" {statistics.median(gate):,.0f} ms ({max(gate):,} ms) |"
            f" {statistics.median(quiet):,.0f} ms ({max(quiet):,} ms) |"
        )
    print("\n".join(out))
    errors = [
        f"- `{r['mode']}` round {r['round']}: {r['error'].strip().splitlines()[-1].strip()}"
        + ("" if r.get("recovered", True) else " (not recovered)")
        for r in rows
        if r.get("error")
    ]
    if errors:
        print("\nCaptures that were aborted, with no snapshot published:\n" + "\n".join(errors))


if __name__ == "__main__":
    main(sys.argv[1])
