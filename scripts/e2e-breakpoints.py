#!/usr/bin/env python3
"""Capture four live Virtax breakpoints and check each checkpoint in an isolated fork."""

import argparse
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

from verify_workloads import (
    ROOT,
    check,
    decode,
    interrupted,
    manifest,
    poll,
    resolve_cli,
)


class Cluster:
    def __init__(self, cli, workload, result):
        self.cli = cli
        self.run = "mv" + secrets.token_hex(6)
        self.result = result
        result.update(run=self.run, verdict="FAIL", cleanup="INCOMPLETE", events={})
        self.env = os.environ.copy()
        self.env.setdefault("MULTIVERSE_SUBNET_START", str(256 + secrets.randbelow(15000)))
        if workload == "shop":
            self.config = manifest("webapp", self.run, os.environ["MV_WEBAPP_IMAGE"])
        else:
            example = "etcd-cluster" if workload == "election" else "postgres-replication"
            template = (ROOT / "examples" / f"{example}.toml").read_text()
            if workload == "replication":
                # Avoid waiting for a spread checkpoint before the standby can boot.
                template = template.replace("pg_basebackup -h", "pg_basebackup --checkpoint=fast -h")
            self.config = re.sub(r'^name = "[^"]+"', f'name = "{self.run}"', template, count=1)
        config = tomllib.loads(self.config)
        check(config["name"] == self.run, "missing disposable topology marker")
        self.nodes = {n["name"] for n in config["nodes"]}
        self.snapshots = set()
        self.branches = {"main"}
        self.private = Path(tempfile.mkdtemp(prefix=self.run + "-"))
        self.state = self.private / "state.json"

    def call(self, *args, fail=False):
        proc = subprocess.run([self.cli, "--state", self.state, *args], env=self.env,
                              capture_output=True, text=True, check=False,
                              timeout=20 if args[0] == "exec" else 360)
        if not (proc.returncode > 0 if fail else proc.returncode == 0):
            print(proc.stderr, file=sys.stderr)
            raise RuntimeError(f"unexpected {args[0]} exit code {proc.returncode}")
        return proc.stdout.strip()

    def guest(self, branch, node, *args):
        return self.call("exec", branch, node, "--", *args)

    def owned(self):
        check(not self.state.is_symlink(), "refuse symlinked state")
        state = decode(self.state.read_text())
        check(state["name"] == state["topology"]["name"] == self.run, "wrong state owner")
        check(set(state["branches"]) <= self.branches, "unrelated branches")
        check(set(state["snapshots"]) <= self.snapshots, "unrelated snapshots")
        check(all(p["branch"] in self.branches or
                  (p["branch"] == "base" and "RetireBase" in p["work"])
                  for p in state["pending"].values()), "unrelated pending operations")
        return state

    def execute(self, scenario):
        print(f"Running {scenario.__name__}, recovery state {self.state}", flush=True)
        try:
            path = self.private / "cluster.toml"
            path.write_text(self.config)
            self.call("up", path, "--branch", "main")
            self.owned()
            scenario(self)
        finally:
            if self.state.exists():
                if self.owned()["pending"]:
                    self.call("recover")
                if self.state.exists():
                    self.owned()
                    self.call("destroy", "--all")
                check(not self.state.exists(), "state remains after destroy")
                self.result["cleanup"] = "PASS"
            else:
                self.result["cleanup"] = "no state"
            shutil.rmtree(self.private)
        check(self.result["cleanup"] == "PASS", "lost run state")
        self.result["verdict"] = "PASS"

    def capture(self, name, node, *args, held=True, timeout=False):
        self.snapshots.add(name)
        path = self.private / f"{name}.json"
        self.call("breakpoint", "main", "--name", name, "--node", node,
                  "--timeout-ms", "1500" if timeout else "30000", "--out", path,
                  *(["--held"] if held else []), *args, fail=timeout)
        receipt = decode(path.read_text())
        self.result["events"][name] = {"receipt": receipt}
        state = self.owned()
        check(not state["pending"], "unfinished breakpoint operation")
        check(receipt["samples"] > 0 and receipt["node"] == node and receipt["branch"] == "main",
              "incorrect breakpoint target")
        if timeout:
            check(receipt["verdict"] == "FAIL" and receipt["reason"] == "timeout" and
                  receipt.get("matched") is None and name not in state["snapshots"],
                  "unmet event did not time out cleanly")
            return
        check(receipt["verdict"] == "PASS" and receipt["snapshot"] == name and
              receipt["held"] is held and receipt["verified"] is held, "invalid capture result")
        cut = state["snapshots"][name]
        points = {n: p["point_id"] for n, p in cut["points"].items()}
        check(cut["source_branch"] == "main" and cut["epoch"] == receipt["epoch"] and
              cut["epoch"] and points == receipt["points"] and set(points) == self.nodes and
              all(points.values()) and len(set(points.values())) == len(self.nodes),
              "receipt does not identify a complete cluster checkpoint")
        print(f"Captured {name} at {receipt['matched']} after {receipt['samples']} samples", flush=True)
        return receipt

    def fork(self, name):
        child = "replay-" + name
        self.branches.add(child)
        self.call("fork", "main", "--from-snapshot", name, "--name", child)
        branches = self.owned()["branches"]
        check(branches[child]["parent_snapshot"] == name and
              branches[child]["network_id"] != branches["main"]["network_id"],
              "incorrect fork origin or shared network")
        return child


def shop(c):
    def stream(branch, *args):
        return c.guest(branch, "cache", "valkey-cli", "--raw", *args)

    pending = ("valkey-cli", "--json", "XPENDING", "orders", "buyers")

    def pending_ids(branch):
        return decode(c.guest(branch, "cache", *pending))[:3]

    check(stream("main", "XGROUP", "CREATE", "orders", "buyers", "0", "MKSTREAM") == "OK",
          "stream group creation failed")
    condition = ("--field", "0", "--equals", "1")
    c.capture("empty-stream", "cache", *condition, "--", *pending, held=False, timeout=True)
    check(stream("main", "XADD", "orders", "1-0", "event", "checkout") == "1-0", "XADD failed")
    delivery = stream("main", "XREADGROUP", "GROUP", "buyers", "buyer", "COUNT", "1",
                      "STREAMS", "orders", ">")
    check(delivery.splitlines() == ["orders", "1-0", "event", "checkout"], "wrong stream delivery")
    name = "before-ack"
    receipt = c.capture(name, "cache", *condition, "--identity", "1", "--", *pending)
    check(receipt["matched"] == 1 and receipt["identity"] == "1-0", "wrong pending delivery")
    child = c.fork(name)
    expected = [1, "1-0", "1-0"]
    check(pending_ids(child) == expected, "fork lost the pending message")
    check(stream(child, "XACK", "orders", "buyers", "1-0") == "1", "child acknowledgement failed")
    check(pending_ids(child)[0] == 0 and pending_ids("main") == expected, "acknowledgement leaked")
    c.result["events"][name].update(delivery_id="1-0", child_pending_after_ack=0, parent_pending=1)
    c.call("destroy", "--branch", child)

    def probe(branch):
        return decode(c.guest(branch, "webapp", "/bin/mv-webapp", "probe", "--json"))

    # /order accepts only POST. A single GET triggers an HTTP 500 response over the tunnel.
    before = probe("main")
    check(before["ready"] is True and before["tcp_reconnects"] == 0,
          "webapp unhealthy before HTTP 500 breakpoint")
    name = "first-500"
    receipt = c.capture(name, "webapp", "--http-status", "500", "--path", "/order", "--port",
                        "8080", held=False)
    check(receipt["matched"] == 500 and receipt["samples"] == 1, "missed the first HTTP 500")
    child = c.fork(name)
    for branch in ("main", child):
        after = probe(branch)
        check(after["instance"] == before["instance"] and after["ready"] is True
              and after["tcp_reconnects"] == 0,
              f"session continuity broken in {branch} after HTTP 500 breakpoint")
    c.result["events"][name].update(status=500, parent_reconnects=0, child_reconnects=0)


def replication(c):
    psql = ("psql", "-U", "postgres", "-d", "app", "-v", "ON_ERROR_STOP=1", "-qtAc")

    def standby(sql, branch="main"):
        return c.guest(branch, "standby", *psql, sql)

    poll("streaming standby", lambda: c.guest("main", "primary", *psql,
         "SELECT state FROM pg_stat_replication LIMIT 1"), lambda state: state == "streaming")
    c.guest("main", "primary", *psql, "CREATE TABLE events AS SELECT 1 AS id, 'seed' AS data")
    poll("seed table", lambda: standby("SELECT to_regclass('public.events') IS NOT NULL"),
         lambda exists: exists == "t")
    count = "SELECT count(*) FROM events"
    check(standby(count) == "1", "missing seed row")
    standby("SELECT pg_wal_replay_pause()")
    c.guest("main", "primary", *psql,
            "INSERT INTO events SELECT i, repeat('x',256) FROM generate_series(2,513) i")
    lag = ("SELECT json_build_object('bytes', coalesce(pg_wal_lsn_diff("
           "pg_last_wal_receive_lsn(),pg_last_wal_replay_lsn()),0))")
    name = "replication-lag"
    receipt = c.capture(name, "standby", "--field", "bytes", "--gt", "1024", "--", *psql, lag)
    check(receipt["matched"] > 1024, "did not capture a WAL backlog")
    child = c.fork(name)
    child_bytes = decode(standby(lag, child))["bytes"]
    check(child_bytes > 1024 and standby(count, child) == "1", "fork lost standby backlog")
    for branch in (child, "main"):
        check(standby(count) == "1", "parent replay resumed early")
        standby("SELECT pg_wal_replay_resume()", branch)
        poll("replay catch-up", lambda b=branch: standby(count, b), lambda rows: rows == "513")
    c.result["events"][name].update(child_lag_bytes=child_bytes, paused_rows=1, resumed_rows=513)


def election(c):
    ctl = ("/usr/local/bin/etcdctl", "--endpoints=http://127.0.0.1:2379",
           "--dial-timeout=2s", "--command-timeout=10s")
    status = (*ctl, "endpoint", "status", "-w", "json")

    def current():
        return {n: decode(c.guest("main", n, *status))[0]["Status"] for n in sorted(c.nodes)}

    initial = poll("stable leader", current, lambda view: all(v["leader"] for v in view.values())
                   and len({(v["leader"], v["raftTerm"]) for v in view.values()}) == 1)
    ids = {v["header"]["member_id"]: n for n, v in initial.items()}
    check(len(ids) == 3, "expected three etcd members")
    leader = ids[next(iter(initial.values()))["leader"]]
    term = initial[leader]["raftTerm"]
    target_id, target = next((i, n) for i, n in ids.items() if n != leader)
    c.guest("main", leader, *ctl, "move-leader", f"{target_id:x}")
    name = "leader-elected"
    receipt = c.capture(name, target, "--field", "0.Status.raftTerm", "--gt", str(term),
                        "--identity", "0.Status.leader", "--", *status)
    check(receipt["matched"] > term and receipt["identity"] == target_id,
          "did not capture the new leader")
    child = c.fork(name)
    check(decode(c.guest(child, target, *status))[0]["Status"]["raftTerm"] >= receipt["matched"],
          "Raft term regressed on restore")
    for branch in ("main", child):
        c.guest(branch, target, *ctl, "put", "/breakpoint", branch)
    for branch in ("main", child):
        check(c.guest(branch, leader, *ctl, "get", "/breakpoint", "--print-value-only") == branch,
              "quorum writes not isolated")
    c.result["events"][name].update(previous_term=term, previous_leader=leader, new_leader=target,
                                    isolated_quorum_writes=True)


def main():
    scenarios = {"shop": shop, "replication": replication, "election": election}
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="new JSON evidence file")
    parser.add_argument("--only", choices=scenarios)
    args = parser.parse_args()
    cli = resolve_cli()
    if not cli or os.environ.get("MV_DISPOSABLE_HOST") != "1" or (
            args.only in (None, "shop") and not os.environ.get("MV_WEBAPP_IMAGE")):
        print("SKIPPED requires MV_DISPOSABLE_HOST=1, multiverse and a current MV_WEBAPP_IMAGE for shop",
              file=sys.stderr)
        return 77
    signal.signal(signal.SIGTERM, interrupted)
    report = {"schema_version": 1, "verdict": "FAIL", "cases": {}}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("x") as out:
        try:
            for workload in ([args.only] if args.only else scenarios):
                result = report["cases"][workload] = {}
                Cluster(cli, workload, result).execute(scenarios[workload])
            report["verdict"] = "PASS"
        finally:
            print(json.dumps(report, indent=2), file=out)
    print(f"PASS live breakpoints, replay and cleanup. Evidence {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
