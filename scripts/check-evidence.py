#!/usr/bin/env python3
"""Recheck saved KV benchmark evidence without accessing a Virtax worker."""
import argparse
from pathlib import Path
import json
import runpy

matrix = runpy.run_path(str(Path(__file__).with_name("benchmark-matrix.py")))


def load(path):
    return json.loads(path.read_text(), object_pairs_hook=matrix["unique"])


def require(test, path, reason):
    if not test:
        raise ValueError(f"{path}: {reason}")


def check_report(path):
    data = load(path)
    verdict = data["verdict"]
    summary = path.with_name("summary.md").read_text()
    require(verdict in ("PASS", "INCOMPLETE", "FAIL", "SKIPPED"), path, "unknown verdict")
    require(data["run_id"] in summary, path, "wrong run")
    require(summary.splitlines()[2].strip() == f"**{verdict}**", path, "wrong verdict")
    require(f'Cleanup **{data["cleanup"]}**' in summary, path, "wrong cleanup")
    require(load(path.with_name("environment.json")) == data["environment"], path, "environment drift")
    rows = [row for row in summary.splitlines() if row.startswith("| ")][2:]
    require(len(rows) == len(data["steps"]), path, "missing row")
    if verdict == "PASS":
        require(data["cleanup"] == "PASS" and not data["failure_reasons"]
                and data["steps"] and all(s["verdict"] == "PASS" for s in data["steps"]),
                path, "unverified run")
    for step, line in zip(data["steps"], rows):
        verified = step["verdict"] == "PASS"
        expected = step["expected_branches"]
        count = str(len(step["observed"])) if verified else "unverified"
        if verified:
            for label in ("baseline", "first", "observed", "reconnect_deltas"):
                require(sorted(step[label]) == sorted(expected), path, f"missing {label}")
            for branch in expected:
                names = sorted(n["name"] for n in data["topology"])
                for label in ("baseline", "first", "observed", "reconnect_deltas"):
                    require(sorted(step[label][branch]) == names, path, f"missing {label} node")
                for node in names:
                    old = step["baseline"][branch][node]["probe"]
                    new = step["observed"][branch][node]["probe"]
                    delta = step["reconnect_deltas"][branch][node]
                    require(new["tcp_reconnects"] - old["tcp_reconnects"] == delta == 0,
                            path, "invalid reconnect delta")
        ms = step["timings_ms"]
        fields = [step["label"], step["verdict"], f"{count}/{len(expected)}",
                  *(str(ms.get(k, "n/a")) for k in ("engine", "application_ready", "application_progress")),
                  "0" if verified else "unverified"]
        require(line == "| " + " | ".join(fields) + " |", path, "Markdown row disagrees")
    return data


def check_matrix(folder):
    data = load(folder/"matrix.json")
    summary = (folder/"matrix.md").read_text()
    require(summary.splitlines()[2].strip() == f'**{data["verdict"]}**', folder, "matrix verdict")
    rows = data["runs"]
    groups = data["scenarios"]
    repeats = next(iter(groups.values()))["scheduled"]
    require(len({(r["scenario"], r["attempt"]) for r in rows}) == len(rows), folder, "duplicate attempt")
    for row in rows:
        if row["report"] is None:
            require(row["verdict"] == "INCOMPLETE", folder, "unreported success")
            continue
        path = folder / row["report"]
        require(path.resolve().is_relative_to(folder.resolve()), path, "path outside results")
        report = check_report(path)
        require(report["cleanup"] == row["cleanup"], path, "teardown disagreement")
        require(report["verdict"] == row["verdict"] or row["verdict"] == "INCOMPLETE",
                path, "attempt disagreement")
        if row["verdict"] == "PASS":
            require(row["exit"] == 0, path, "child process failed")
            # Historical runs predate recording the leadership lease. Never
            # invent missing settings or claim they passed current validation.
            if "lease_ms" in data:
                timings, delta = matrix["validate"](report, row["scenario"], data["lease_ms"])
                require(timings == row["timings_ms"] and delta == row["reconnect_delta"],
                        path, "mismatched timings or reconnects")
    require(groups == matrix["summarize"](rows, groups.keys(), repeats), folder, "aggregate drift")
    expected = ("FAIL" if any(r["verdict"] == "FAIL" for r in rows) else
                "PASS" if all(g["valid"] == repeats for g in groups.values()) else "INCOMPLETE")
    require(data["verdict"] == expected, folder, "invalid matrix verdict")
    scope = "current validation" if "lease_ms" in data else "historical report consistency only"
    print(f"{folder.name}: {len(rows)} records checked, {scope}, measured verdict {expected}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folders", nargs="+", type=Path)
    for folder in parser.parse_args().folders:
        check_matrix(folder)
