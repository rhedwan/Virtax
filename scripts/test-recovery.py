#!/usr/bin/env python3
"""Live fault matrix. Only run through with-test-guest.sh on an idle worker."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
NODES = ("node-1", "node-2", "node-3")


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def inventory():
    result = {}
    for kind in ("machine", "point", "network", "disk"):
        raw = subprocess.check_output(["vx", kind, "list", "--json"], timeout=20)
        result[kind] = {row["id"]: row.get("phase") for row in json.loads(raw)[kind+"s"]}
    return result


def counts(inv):
    return {k: len(v) for k, v in inv.items()}


def poll(get, seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if answer := get():
            return answer
        time.sleep(0.1)
    raise RuntimeError("condition timed out")


class Suite:
    def __init__(self):
        self.name = "fault-" + secrets.token_hex(6)
        self.binary = os.environ["MULTIVERSE_BIN"]
        self.base = inventory()
        require(not self.base["machine"], "test worker busy")
        self.folder = ROOT / "benchmarks/results" / self.name
        self.folder.mkdir(parents=True, exist_ok=False)
        self.private = Path(tempfile.mkdtemp(prefix=self.name))
        self.state = self.private / "state.json"
        self.manifest = self.private / "kv.toml"
        original = (ROOT / "examples/kv-cluster.toml").read_text()
        staged, count = re.subn(
            r'^image = "[^"]+"(?=\nreadiness_command = )',
            'image = "local:mv-kv"',
            original,
            flags=re.M,
        )
        require(count == 3, "requires 3-node KV demo topology")
        self.manifest.write_text('name = "' + self.name + '"\n' + staged.partition("\n")[2])
        self.env = {**os.environ, "MULTIVERSE_SUBNET_START": str(256 + secrets.randbelow(14000))}
        self.env.pop("MV_TEST_FAULT", None)
        self.events = []
        self.report = dict(run_id=self.name, started=datetime.now(timezone.utc).isoformat(),
                           before=counts(self.base), checks=self.events,
                           verdict="INCOMPLETE", cleanup="INCOMPLETE")

    def metadata(self):
        data = json.loads(self.state.read_text())
        require(data["name"] == self.name and data["topology"]["name"] == self.name, "foreign state")
        return data

    def record(self, label, **details):
        self.report.pop("current_case", None)
        self.events.append(dict(check=label, **details))
        print(label, flush=True)

    def command(self, *args):
        return [self.binary, "--state", str(self.state), *args]

    def call(self, *args, fault="", busy=False):
        proc = subprocess.run(self.command(*args), capture_output=True, text=True, timeout=300,
                              env={**self.env, "MV_TEST_FAULT": fault})
        if busy:
            require(proc.returncode != 0 and "busy or invalid branch scope" in proc.stderr,
                    "conflicting operation was not refused")
        elif fault:
            require(proc.returncode != 0 and all("fault " + f.split("/", 1)[1] in proc.stderr
                                                 for f in fault.split(",")), "fault did not fire: " + fault)
            if "needs recovery:" in proc.stderr and "outcome uncertain" not in proc.stderr:
                print(proc.stderr[:500], file=sys.stderr)
            if "stall/" in fault:
                require("deadline" in proc.stderr, "wrong timeout diagnostic")
        elif proc.returncode:
            print(proc.stderr, file=sys.stderr)
            raise RuntimeError(f"{args[0]} exited {proc.returncode}")
        return proc.stdout

    def probes(self, branch):
        def get(node):
            p = json.loads(self.call("exec", branch, node, "--", "/bin/mv-kv", "probe", "--json"))
            require(p["node"] == node and p["ready"] and p["active_peers"] == 2
                    and p["accounts_sum"] == 3000 and p["quorum"] and set(p["links"]) == set(NODES) - {node}
                    and all(link["healthy"] for link in p["links"].values()), "unhealthy peer " + node)
            return p
        return {n: get(n) for n in NODES}

    def healthy(self, branch, baseline):
        status = self.call("status", branch)
        require(status.count("gated=false") == 3 and status.count("translation=0 parse=0") == 3,
                f"missing healthy guests on {branch}")
        first = self.probes(branch)
        for node, p in first.items():
            old = baseline[node]
            def evidence(sample):
                fields = ("commit_index", "term", "state_hash", "tcp_attempts", "tcp_connects", "tcp_reconnects")
                return {**{k: sample[k] for k in fields},
                        "progress": {peer: link["progress"] for peer, link in sample["links"].items()}}
            require(p["commit_index"] >= old["commit_index"] and p["term"] >= old["term"]
                    and (p["commit_index"] != old["commit_index"] or p["state_hash"] == old["state_hash"])
                    and all(link["progress"] >= old["links"][peer]["progress"]
                            for peer, link in p["links"].items()),
                    f"state regressed for {node}, before {evidence(old)}, recovered {evidence(p)}")
        def progressing():
            probes = self.probes(branch)
            for node, p in probes.items():
                prev = baseline[node]
                require(all(p[k] == prev[k] == first[node][k] for k in ("instance", "tcp_connects", "tcp_attempts",
                                                       "tcp_reconnects")), "changed session for " + node)
                if p["commit_index"] <= first[node]["commit_index"]:
                    return None
                for peer, link in p["links"].items():
                    old = prev["links"][peer]
                    require(all(link[k] == old[k] == first[node]["links"][peer][k]
                                for k in ("socket", "id", "peer_instance")), "replaced socket")
                    if link["progress"] < first[node]["links"][peer]["progress"] + 2:
                        return None
            return probes
        return poll(progressing)

    def restored(self, start, inv, branch, probes):
        self.call("recover")
        self.call("recover")
        end = self.metadata()
        require(not end["pending"] and start["branches"] == end["branches"] and
                start["snapshots"] == end["snapshots"], "operation published partial state")
        require(inventory() == inv, "resource or machine phase drift after recovery")
        return self.healthy(branch, probes)

    def failure(self, fault, *args):
        meta, before, baseline = self.metadata(), inventory(), self.probes("main")
        self.report["current_case"] = fault
        self.call(*args, fault=fault)
        if "cleanup/" in fault:
            require(self.metadata()["pending"], "cleanup failure lost its journal")
        post = self.restored(meta, before, "main", baseline)
        self.record(fault, action=args[0], inventory_unchanged=True, recoveries=2,
                    peer_roundtrips=True, min_commit_delta=min(
                        post[n]["commit_index"]-baseline[n]["commit_index"] for n in NODES))

    def interrupt(self, sig, fault, args, conflicts):
        meta, before, baseline = self.metadata(), inventory(), self.probes("main")
        log = self.private / "dispatch"
        with log.open("w") as stream:
            proc = subprocess.Popen(self.command(*args), env={**self.env, "MV_TEST_FAULT": fault},
                                    stdout=subprocess.DEVNULL, stderr=stream)
            try:
                poll(lambda: ("fault " + fault.split("/", 1)[1]) in log.read_text())
                require(self.metadata()["pending"], "no durable intent at interruption")
                if args[0] == "snapshot":
                    require(list(inventory()["machine"].values()).count("paused") == 3,
                            "did not interrupt three paused VMs")
                for cmd in conflicts:
                    self.call(*cmd, busy=True)
                proc.send_signal(sig)
                require(proc.wait(15) == -sig, "process was not interrupted as expected")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(10)
        self.restored(meta, before, "main", baseline)
        self.record(f"{sig.name} during {args[0]}", conflicts=[cmd[0] for cmd in conflicts],
                    inventory_unchanged=True, recoveries=2, peer_roundtrips=True)

    def scenarios(self):
        self.call("up", self.manifest)
        initial = self.probes("main")
        self.call("snapshot", "main", "--name", "preserved")
        created = time.monotonic()
        snap = ("snapshot", "main", "--name", "invalid")
        fork = ("fork", "main", "--from-snapshot", "preserved", "--name", "candidate")
        destroy = ("destroy", "--branch", "main")
        for fault in [
            "error/capture/node-2/after", "stall/pause/node-1/before",
            "error/preflight/node-3/after", "error/quiesce/node-1/before", "error/quiesce/node-2/after",
            "error/verify/node-3/after", "error/pause/node-1/before,error/pause/node-3/before",
            "error/ready/node-3/before",
            "error/resume/node-1/before", "error/release/node-2/before",
            "error/health/node-3/before", "error/commit/main/before",
            "stall/capture/node-3/after",
            "error/ready/node-2/after,error/cleanup/main/before",
        ]:
            self.failure(fault, *snap)
        self.interrupt(signal.SIGKILL, "stall/capture/node-2/before", snap, [snap, fork])
        self.interrupt(signal.SIGTERM, "stall/machine/node-1/after", fork, [fork, destroy])
        self.interrupt(signal.SIGINT, "stall/readiness/main/after",
                       ("rewind", "main", "preserved"), [destroy])
        for fault in ["network/candidate", "disk/node-1", "machine/node-2", "restore/node-3",
                      "ebpf/candidate", "readiness/candidate", "publish/candidate"]:
            self.failure("error/"+fault+"/after", *fork)
        self.failure("error/readiness/main/after", "rewind", "main", "preserved")
        # Exercise partial success. The healthy sibling must stay published.
        self.call("fork", "main", "--from-snapshot", "preserved", "--branches", "2",
                  "--prefix", "pair", fault="error/readiness/pair-1/after")
        self.call("recover")
        require(set(self.metadata()["branches"]) == {"main", "pair-2"}, "lost successful sibling")
        self.healthy("pair-2", initial)
        self.record("parallel partial success")
        with ThreadPoolExecutor(max_workers=2) as workers:
            def parallel(commands):
                futures = [workers.submit(self.call, *cmd) for cmd in commands]
                for future in futures:
                    future.result()
            saved = {b: self.probes(b) for b in ("main", "pair-2")}
            parallel([("snapshot", b, "--name", b+"-check") for b in ("main", "pair-2")])
            parallel([("fork", b, "--name", b+"-child", "--from-snapshot", b+"-check")
                      for b in ("main", "pair-2")])
            branches = self.metadata()["branches"]
            require(len(branches) == 4 and len({b["subnet_cidr"] for b in branches.values()}) == 4,
                    "lost branch or duplicate subnet")
            for branch, baseline in saved.items():
                self.healthy(branch+"-child", baseline)
            parallel([("destroy", "--branch", b+"-child") for b in ("main", "pair-2")])
            self.record("independent concurrent snapshots, forks, allocation and destruction")
        self.call("destroy", "--branch", "pair-2")
        poll(lambda: time.monotonic()-created > 61, seconds=65)
        for i in range(5):
            before = inventory()
            baseline = self.probes("main")
            key = f"loop-{i}"
            self.call("snapshot", "main", "--name", key)
            self.call("fork", "main", "--name", "loop", "--from-snapshot", key)
            self.healthy("loop", baseline)
            age = round(time.monotonic()-created, 1)
            self.call("rewind", "loop", "preserved")
            self.healthy("loop", initial)
            self.call("destroy", "--branch", "loop")
            after = inventory()
            require(all(before[k] == after[k] for k in ("machine", "network")) and
                    len(after["point"]) == len(before["point"]) + 3,
                    "cycle left unexpected resources")
            self.record(f"cycle {i+1}", restored_age_seconds=age, inventory=counts(after),
                        mem_available_kib=next(int(line.split()[1]) for line in
                            Path("/proc/meminfo").read_text().splitlines() if line.startswith("MemAvailable:")))
        self.healthy("main", initial)

    def run(self):
        print(self.name, "recovery path", self.state, flush=True)
        try:
            self.scenarios()
            self.report["workload"] = "PASS"
        except Exception as exc:
            self.report["error"] = str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__
            if self.state.exists():
                for name, n in self.metadata()["branches"].get("main", {}).get("nodes", {}).items():
                    lines = subprocess.run(["vx", "machine", "logs", n["machine_id"], "--tail", "50"],
                                           timeout=10, capture_output=True, text=True)
                    for line in (lines.stdout + lines.stderr).splitlines():
                        if "[mv-kv] lost " in line:
                            print(name, line[line.index("[mv-kv] lost "):][:140], file=sys.stderr)
            raise
        finally:
            try:
                if self.state.exists():
                    self.metadata()
                    self.call("recover")
                    self.call("destroy", "--all")
                after = inventory()
                self.report["after"] = counts(after)
                require(self.base == after, "post-run resource delta")
                shutil.rmtree(self.private)
                self.report["cleanup"] = "PASS"
            finally:
                self.report["verdict"] = ("PASS" if self.report.get("workload") ==
                                          self.report["cleanup"] == "PASS" else "FAIL")
                (self.folder/"report.json").write_text(json.dumps(self.report, indent=2)+"\n")
                (self.folder/"summary.md").write_text("# Recovery " + self.report["verdict"]
                    + "\n\n" + "".join("- "+e["check"]+"\n" for e in self.events))
                print("Evidence", self.folder, self.report["verdict"], flush=True)


if __name__ == "__main__":
    if os.environ.get("MV_DISPOSABLE_HOST") != "1" or not os.environ.get("MULTIVERSE_BIN"):
        sys.exit(77)
    # A detached shell can propagate SIG_IGN for SIGINT to its children.
    # Caught handlers reset on exec, whereas ignored signals remain ignored.
    # Run the CLI with the same signal dispositions as a foreground command.
    signal.signal(signal.SIGINT, signal.default_int_handler)
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGINT, signal.SIGTERM})
    Suite().run()
