"""Live Virtax assertions. Each invocation owns a fresh state directory and topology."""

import argparse
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import tomllib
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KV = ("node-1", "node-2", "node-3")
SHOP = ("db", "cache", "webapp")
SEED = "gpu-node:100,nvme-pool:100,ebpf-tap:100"
ACCOUNTS = {"alice": 1000, "bob": 1000, "charlie": 1000}


class Failure(RuntimeError):
    pass


def check(condition, message):
    if not condition:
        raise Failure(message)


def unique(pairs):
    result = {}
    for key, value in pairs:
        check(key not in result, f"duplicate JSON field {key}")
        result[key] = value
    return result


def decode(blob):
    return json.loads(blob, object_pairs_hook=unique)


def poll(description, sample, valid, seconds=20):
    end = time.monotonic() + seconds
    while True:
        observation = sample()
        if valid(observation):
            return observation
        check(time.monotonic() < end, f"timeout waiting for {description}")
        time.sleep(0.2)


def counter(value, label):
    check(type(value) is int and 0 <= value < 2**64, f"invalid {label}")


def validate_socket(sock):
    for field in ("local_addr", "peer_addr"):
        addr, port = sock[field].rsplit(":", 1)
        ipaddress.IPv4Address(addr)
        check(0 < int(port) <= 65535, "invalid port")
    if sock["inode"] is not None:
        counter(sock["inode"], "socket inode")
        check(sock["inode"] > 0, "invalid socket inode")


def validate_probe(v, code, node):
    counter(v["schema_version"], "probe schema")
    check(v["node"] == node and v["schema_version"] == 1, f"{node} probe identity")
    check(type(v["ready"]) is bool and code == (0 if v["ready"] else 1),
          f"{node} readiness and exit status disagree")
    check(re.fullmatch("[0-9a-f]{32}", v["instance"]), "missing instance")
    expected = set(KV) - {node} if node in KV else {"db", "cache"}
    check(v["expected_peers"] == len(expected), f"{node} incorrect peer count")
    for key in ("tcp_attempts", "tcp_connects", "tcp_reconnects", "successful_ops",
                "failed_ops", "active_peers"):
        counter(v[key], key)
    check(v["tcp_attempts"] >= v["tcp_connects"] >= v["tcp_reconnects"],
          "connection counters disagree")
    check(set(v["links"]) <= expected, "unexpected links")
    for link in v["links"].values():
        check(isinstance(link["id"], str) and link["id"], "link identity missing")
        check(type(link["healthy"]) is bool, "bad link health")
        counter(link["progress"], "progress")
        check(not link["healthy"] or link["progress"] > 0, "unconfirmed link")
        validate_socket(link["socket"])
        if node in KV and link["healthy"]:
            check(re.fullmatch("[0-9a-f]{32}", link["peer_instance"]), "missing echo identity")
    check(v["active_peers"] == sum(link["healthy"] for link in v["links"].values()),
          "incorrect active peer count")
    if v["ready"]:
        check(v["active_peers"] == len(expected)
              and v["tcp_connects"] - v["tcp_reconnects"] == len(expected)
              and len({link["id"] for link in v["links"].values()}) == len(expected),
              "missing or duplicate active link")
    if node in KV:
        check(v["accounts_sum"] == 3000 and v["accounts"] == ACCOUNTS,
              f"{node} ledger invariant broken")
        counter(v["commit_index"], "commit index")
        counter(v["term"], "term")
        counter(v["proposal_failures"], "proposal failures")
        check(v["term"] > 0 and type(v["quorum"]) is bool and
              v["role"] in ("Leader", "Follower", "Candidate"), "invalid election state")
        check(v["kv_keys"] == len(v["kv"]), "inconsistent KV key count")
        check(re.fullmatch("[0-9a-f]{16}", v["state_hash"]), "invalid state hash")
        check(not v["ready"] or v["quorum"] is True, "ready without quorum")
    else:
        for key, prefix in (("db", "pg"), ("cache", "valkey")):
            for name in ("attempts", "connects", "reconnects", "failures"):
                counter(v[f"{prefix}_{name}"], name)
            check(type(v[prefix + "_ok"]) is bool, "invalid backend status")
            check(v[prefix + "_attempts"] >= v[prefix + "_connects"]
                  >= v[prefix + "_reconnects"], f"{prefix} counters disagree")
            if v[prefix + "_ok"]:
                link = v["links"][key]
                check(link["healthy"] and link["id"] == v[prefix + "_session"],
                      f"wrong {prefix} session")
                check(v[prefix + "_connects"] - v[prefix + "_reconnects"] == 1,
                      f"invalid {prefix} connection counts")
                check(link["progress"] == v["pg_queries" if key == "db" else "valkey_ops"],
                      f"{prefix} progress mismatch")
        for suffix in ("attempts", "connects", "reconnects"):
            check(v["tcp_" + suffix] == v["pg_" + suffix] + v["valkey_" + suffix],
                  f"TCP {suffix} mismatch")
        for name in ("pg_queries", "valkey_ops"):
            counter(v[name], name)
        check(v["ready"] == (v["pg_ok"] and v["valkey_ok"]), "incorrect web health")
        check(v["successful_ops"] == v["pg_queries"] + v["valkey_ops"]
              and v["failed_ops"] == v["pg_failures"] + v["valkey_failures"],
              "application operation counters disagree")
        if v["ready"]:
            for key in ("pg_backend_pid", "valkey_client_id", "valkey_hits", "pg_rows", "pg_sum"):
                counter(v[key], key)
            check(v["pg_backend_pid"] > 0 and v["valkey_client_id"] > 0,
                  "missing server connection IDs")
    return v


def continuity(old, new):
    """Inherited counters need not be zero. A new attempt, even a failed one, fails."""
    check(set(old) == set(new), "incomplete node coverage")
    for node, before in old.items():
        after = new[node]
        keys = ["instance", "boot_branch", "tcp_attempts", "tcp_connects", "tcp_reconnects"]
        if node == "webapp":
            keys += ["pg_backend_pid", "pg_session", "valkey_client_id", "valkey_session",
                     "pg_attempts", "pg_connects", "pg_reconnects",
                     "valkey_attempts", "valkey_connects", "valkey_reconnects"]
        for key in keys:
            check(before[key] == after[key], f"{node} changed {key}")
        check(after["failed_ops"] >= before["failed_ops"] and
              after["successful_ops"] >= before["successful_ops"], f"{node} counter reset")
        check(set(before["links"]) == set(after["links"]), f"{node} link set changed")
        for name, link in before["links"].items():
            current = after["links"][name]
            check(link["id"] == current["id"], f"{node} replaced connection to {name}")
            check(link["socket"] == current["socket"] and
                  link["peer_instance"] == current["peer_instance"],
                  f"{node} socket or peer changed for {name}")
            check(current["progress"] >= link["progress"], f"{node} reset progress to {name}")


def progressing(old, new):
    continuity(old, new)
    for node, before in old.items():
        after = new[node]
        if not after["ready"] or after["successful_ops"] <= before["successful_ops"]:
            return False
        # A single response may already have been pending at the checkpoint.
        # Each of these links allows only one outstanding challenge or query.
        if any(after["links"][key]["progress"] < link["progress"] + 2
               for key, link in before["links"].items()):
            return False
        if node == "webapp" and not all(after[k] > before[k]
                                        for k in ("pg_queries", "valkey_ops", "valkey_hits")):
            return False
    return True


def converged(nodes, data):
    leaders = [v["node"] for v in nodes.values() if v["role"] == "Leader"]
    return (len(leaders) == 1 and len({v["term"] for v in nodes.values()}) == 1
            and len({v["state_hash"] for v in nodes.values()}) == 1
            and all(v["leader"] == leaders[0] and v["quorum"] and v["kv"] == data
                    and v["commit_index"] == len(data) for v in nodes.values()))


def shop_matches(v, marker, amount):
    orders = SEED if amount is None else f"{SEED},{marker}:{amount}"
    return (v["pg_rows"] == (3 if amount is None else 4)
            and v["pg_sum"] == 300 + (amount or 0)
            and v["pg_orders"] == orders and v["valkey_marker"] == marker)


def manifest(workload, run, image):
    check(re.fullmatch(r"[A-Za-z0-9._:/@-]+", image), "invalid image reference")
    kv = workload == "kv"
    template = "kv-cluster.toml" if kv else "postgres-valkey-app.toml"
    data = (ROOT / "examples" / template).read_text()
    data = re.sub(r'^name = "[^"]+"', f'name = "{run}"', data, count=1)
    # Only replace the workload image. The official database images stay unchanged.
    data, count = re.subn(r'^image = "[^"]+"(?=\nreadiness_command = )',
                          f'image = "{image}"', data, flags=re.M)
    check(count == (3 if kv else 1), "unexpected demo topology")
    if kv:
        # Heartbeats and link challenges continue. Only explicit writes change state.
        data = data.replace('MV_AUTO_TX_MS = "500"', 'MV_AUTO_TX_MS = "0"')
        check(data.count('MV_AUTO_TX_MS = "0"') == 3, "uncontrolled background writes")
    else:
        check('image = "docker.io/library/postgres:16-alpine"' in data and
              'image = "docker.io/valkey/valkey:8-alpine"' in data, "unexpected database images")
        data = data.replace('PG_HOST = ', f'MV_TEST_RUN = "{run}"\nPG_HOST = ')
        check(data.count("MV_TEST_RUN") == 1, "missing disposable marker")
    config = tomllib.loads(data)
    nodes = config["nodes"]
    check(config["name"] == run and len(nodes) == 3, "unexpected topology identity")
    check(tuple(node["name"] for node in nodes) == (KV if kv else SHOP) and
          [node["host_octet"] for node in nodes] == [10, 11, 12], "unexpected topology nodes")
    if not kv:
        db, cache, web = nodes
        check(db["image"] == "docker.io/library/postgres:16-alpine" and
              cache["image"] == "docker.io/valkey/valkey:8-alpine" and
              web["image"] == image, "unexpected database or application image")
        check(web["env"] == dict(MV_TEST_RUN=run, PG_HOST="{{subnet_prefix}}.10",
                                 VALKEY_ADDR="{{subnet_prefix}}.11:6379"),
              "refuse to run outside disposable database network")
    return data


def resolve_cli():
    configured = os.environ.get("MULTIVERSE_BIN")
    if configured:
        return shutil.which(configured)
    found = shutil.which("multiverse")
    if found:
        return found
    for candidate in (ROOT / "target/release/multiverse", ROOT / "target/debug/multiverse"):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


class Live:
    def __init__(self, workload, image, cli=None):
        self.run = "mv" + secrets.token_hex(6)
        self.parent, self.a, self.b = [f"{self.run}-{i}" for i in range(3)]
        self.branches = [self.parent, self.a, self.b]
        self.snapshot = self.run + "-cut"
        self.workload = workload
        self.cli = cli or resolve_cli() or "multiverse"
        self.env = os.environ.copy()
        self.env.setdefault("MULTIVERSE_SUBNET_START", str(256 + secrets.randbelow(15000)))
        self.output = Path(os.environ.get("MULTIVERSE_RESULTS_DIR", ROOT / "benchmarks/results")) / self.run
        self.output.mkdir(mode=0o700, parents=True, exist_ok=False)
        self.report = dict(run_id=self.run, workload=workload, verdict="INCOMPLETE",
                           started=datetime.now(timezone.utc).isoformat(), observations=[],
                           expected_branches=self.branches, expected_nodes=KV if workload == "kv" else SHOP,
                           commands=[], cleanup="INCOMPLETE")
        config = manifest(workload, self.run, image)
        self.private = Path(tempfile.mkdtemp(prefix=self.run + "-"))
        self.state = self.private / "state.json"
        self.config = self.private / "run.toml"
        self.config.write_text(config)
        self.baseline = {}

    def call(self, *args, allowed=(0,)):
        start = time.monotonic()
        proc = subprocess.run([self.cli, "--state", self.state, *args], env=self.env,
                              text=True, capture_output=True,
                              timeout=12 if args[0] == "exec" else 360)
        self.report["commands"].append(dict(action=args[0], code=proc.returncode,
                                            elapsed_ms=round((time.monotonic()-start)*1000)))
        if proc.returncode not in allowed:
            # Do not persist opaque stderr, environment or topology credentials.
            print(proc.stderr, file=sys.stderr)
            raise Failure(f"{args[0]} {args[1:3]} exited {proc.returncode}")
        if args[0] != "exec":
            print(proc.stdout.strip(), flush=True)
        return proc

    def owned(self):
        check(not self.state.is_symlink(), "refuse symlinked state")
        state = decode(self.state.read_text())
        check(state["name"] == state["topology"]["name"] == self.run, "wrong state owner")
        check(set(state["branches"]) <= set(self.branches), "unrelated branches")
        check(set(state["snapshots"]) <= {self.snapshot}, "unrelated snapshots")
        check(all(entry["branch"] in self.branches or
                  (entry["branch"] == "base" and "RetireBase" in entry["work"])
                  for entry in state["pending"].values()),
              "unrelated pending operation")
        return state

    def topology(self):
        state = self.owned()
        check(not state["pending"], "pending operations in healthy cluster")
        check(set(state["branches"]) == set(self.branches), "branch coverage")
        nodes = set(KV if self.workload == "kv" else SHOP)
        check(set(state["snapshots"][self.snapshot]["points"]) == nodes, "Point coverage")
        subnets, networks, machines = set(), set(), set()
        for name, branch in state["branches"].items():
            check(branch["name"] == name, "branch identity mismatch")
            if name != self.parent:
                check(branch["parent_snapshot"] == self.snapshot, "wrong source checkpoint")
            net = ipaddress.ip_network(branch["subnet_cidr"])
            check(net.prefixlen == 24 and net not in subnets, "overlapping subnets")
            subnets.add(net)
            networks.add(branch["network_id"])
            check(set(branch["nodes"]) == nodes, "node coverage")
            for index, node_name in enumerate(KV if self.workload == "kv" else SHOP):
                node = branch["nodes"][node_name]
                check(node["name"] == node_name and node["machine_id"] and
                      ipaddress.ip_address(node["ip"]) == net[10 + index] and not node["killed"],
                      "wrong address or stopped VM")
                machines.add(node["machine_id"])
        check(len(machines) == 9 and len(networks) == 3, "shared VM or network")
        self.report.setdefault("networks", []).append({
            name: dict(subnet=b["subnet_cidr"], network_id=b["network_id"],
                       machines={n: v["machine_id"] for n, v in b["nodes"].items()})
            for name, b in state["branches"].items()
        })
        return state

    def exec(self, branch, node, *args, allowed=(0,)):
        return self.call("exec", branch, node, "--", f"/bin/mv-{self.workload}", *args,
                         allowed=allowed)

    def action(self, branch, node, *args):
        response = decode(self.exec(branch, node, *args).stdout)
        check(response.get("ok") is True, f"failed {args[0]} on {branch}/{node}")
        return response

    def read(self, branch):
        data = {}
        for node in KV if self.workload == "kv" else ("webapp",):
            proc = self.exec(branch, node, "probe", "--json", allowed=(0, 1))
            try:
                data[node] = validate_probe(decode(proc.stdout), proc.returncode, node)
            except (ValueError, TypeError, KeyError, Failure) as error:
                raise Failure(f"{branch}/{node} invalid probe: {error}") from error
            check(data[node]["boot_branch"] == self.parent, f"{branch}/{node} boot identity mismatch")
        if self.workload == "kv":
            check(len({v["instance"] for v in data.values()}) == len(KV), "duplicate KV identity")
            for name, v in data.items():
                for peer, link in v["links"].items():
                    if link["healthy"]:
                        check(link["peer_instance"] == data[peer]["instance"],
                              f"{name} echoed by unexpected peer {peer}")
        if self.baseline:
            continuity(self.baseline, data)
        return data

    def record(self, label, branch, data):
        print(f"{label}  {branch}", flush=True)
        observation = dict(label=label, branch=branch, probes=data)
        if self.baseline:
            observation["reconnect_deltas"] = {
                name: v["tcp_reconnects"] - self.baseline[name]["tcp_reconnects"]
                for name, v in data.items()
            }
        self.report["observations"].append(observation)

    def healthy(self, branch, label, valid=lambda _: True):
        # First read must itself be post-fork. A progress delta since a pre-cut
        # observation could be entirely attributable to pre-pause traffic.
        sample = lambda: self.read(branch)
        first = poll(f"{label} readiness on {branch}", sample,
                     lambda v: all(p["ready"] for p in v.values()) and valid(v))
        last = poll(f"{label} fresh responses on {branch}", sample,
                    lambda v: progressing(first, v) and valid(v))
        self.record(label + " start", branch, first)
        self.record(label, branch, last)
        return last

    def fork(self):
        self.call("snapshot", self.parent, "--name", self.snapshot)
        self.call("fork", self.parent, "--branches", "2", "--prefix", self.run,
                  "--from-snapshot", self.snapshot)
        return self.topology()

    def kv(self):
        initial = self.healthy(self.parent, "boot", lambda v: converged(v, {}))
        leader = initial["node-1"]["leader"]
        checkpoint = {"checkpoint": self.run}
        self.action(self.parent, leader, "put", "checkpoint", self.run)
        self.baseline = self.healthy(self.parent, "baseline", lambda v: converged(v, checkpoint))
        state = self.fork()
        expected = {}
        for branch in self.branches:
            restored = self.healthy(branch, "restore", lambda v: converged(v, checkpoint))
            check(restored[leader]["state_hash"] == self.baseline[leader]["state_hash"],
                  f"wrong checkpoint in {branch}")
            expected[branch] = {**checkpoint, branch: "unique"}
            self.action(branch, restored[leader]["leader"], "put", branch, "unique")
        for branch in self.branches:
            isolated = self.healthy(branch, "isolated", lambda v: converged(v, expected[branch]))
            ip = state["branches"][branch]["nodes"]["node-2"]["ip"]
            # New connections to an explicit listener and a wildcard listener.
            direct = self.action(branch, "node-1", "peer-check", ip, "node-2")
            check(direct["instance"] == isolated["node-2"]["instance"], "wrong TCP peer")
            check(len(direct["sockets"]) == 2 and
                  len({s["local_addr"] for s in direct["sockets"]}) == 2,
                  "missing simultaneous connections")
            for sock in direct["sockets"]:
                validate_socket(sock)
                check(sock["peer_addr"] == f"{ip}:7000", "wrong explicit listener")
            self.report.setdefault("new_connections", {})[branch] = direct
            remote = self.exec(branch, "node-1", "probe", "--json", ip)
            v = validate_probe(decode(remote.stdout), remote.returncode, "node-2")
            check(v["kv"] == expected[branch] and v["instance"] == direct["instance"],
                  "new TCP request crossed branches")

        self.call("chaos", "isolate", self.a, leader)
        try:
            def partitioned(v):
                majority = {n: p for n, p in v.items() if n != leader}
                return (not v[leader]["quorum"] and v[leader]["active_peers"] == 0
                        and all(p["active_peers"] == 1 for p in majority.values())
                        and converged(majority, expected[self.a]))
            sample = lambda: self.read(self.a)
            isolated = poll("minority isolation and majority election", sample, partitioned)
            self.record("partition", self.a, isolated)
            denied = self.exec(self.a, leader, "put", "forbidden", "minority", allowed=(1,))
            check("HTTP 503" in denied.stderr and "not leader or no quorum" in denied.stderr,
                  "minority rejection must be a quorum error")
            elected = next(n for n, p in isolated.items() if n != leader and p["role"] == "Leader")
            check(isolated[elected]["term"] > self.baseline[leader]["term"], "missing election")
            self.action(self.a, elected, "put", "majority", self.run)
            previous = expected[self.a]
            expected[self.a] = {**previous, "majority": self.run}
            def replicated(v):
                return (v[leader]["kv"] == previous and
                        converged({n: p for n, p in v.items() if n != leader}, expected[self.a]))
            self.record("majority write", self.a, poll("majority write", sample, replicated))
            for branch in (self.parent, self.b):
                self.healthy(branch, "unaffected", lambda v: converged(v, expected[branch]))
        finally:
            self.call("chaos", "heal", self.a)
        self.healthy(self.a, "healed", lambda v: converged(v, expected[self.a]))

        self.call("chaos", "loss", self.b, "node-2", "--percent", "100",
                  "--peer", "node-3", "--port", "7000")
        try:
            loss = poll("targeted packet loss", lambda: self.read(self.b),
                        lambda v: not v["node-2"]["links"]["node-3"]["healthy"]
                        and v["node-2"]["links"]["node-1"]["healthy"])
            self.record("targeted packet loss", self.b, loss)
        finally:
            self.call("chaos", "heal", self.b)
        self.healthy(self.b, "loss healed", lambda v: converged(v, expected[self.b]))
        self.call("rewind", self.a, self.snapshot)
        self.topology()
        restored = self.healthy(self.a, "rewound", lambda v: converged(v, checkpoint))
        self.action(self.a, restored[leader]["leader"], "put", "after", self.run)
        expected[self.a] = {**checkpoint, "after": self.run}
        for branch in self.branches:
            self.healthy(branch, "final", lambda v: converged(v, expected[branch]))

    def webapp(self):
        app = "webapp"
        self.healthy(self.parent, "boot", lambda v: shop_matches(v[app], None, None))
        self.action(self.parent, app, "cache-set", self.run)
        checkpoint = lambda v: shop_matches(v[app], self.run, None)
        self.baseline = self.healthy(self.parent, "baseline", checkpoint)
        self.fork()
        for idx, branch in enumerate(self.branches):
            self.healthy(branch, "restore", checkpoint)
            self.action(branch, app, "order", branch, str(100 + idx))
            self.action(branch, app, "cache-set", branch)

        def isolated(branch, label):
            amount = 100 + self.branches.index(branch)
            return self.healthy(branch, label, lambda v: shop_matches(v[app], branch, amount))

        for branch in self.branches:
            isolated(branch, "isolated")

        before = self.read(self.b)[app]
        self.call("chaos", "partition", self.b, app, "cache")
        try:
            def partitioned(data):
                v = data[app]
                return (v["pg_ok"] and v["pg_queries"] > before["pg_queries"]
                        and not v["valkey_ok"] and v["valkey_last_err"] == "timeout"
                        and v["valkey_failures"] > before["valkey_failures"]
                        and shop_matches(v, self.b, 102))
            observed = poll("cache timeout with live SQL", lambda: self.read(self.b),
                            partitioned, seconds=10)
            self.record("cache partition", self.b, observed)
            for branch in (self.parent, self.a):
                isolated(branch, "unaffected")
        finally:
            self.call("chaos", "heal", self.b)
        isolated(self.b, "cache healed")

        # Only the freshly forked synthetic branch with this run's unique order
        # satisfies the webapp's transaction guard. No user database is selected.
        self.topology()
        prior = isolated(self.a, "pre-migration")[app]
        result = self.exec(self.a, app, "bad-migration", self.run)
        check(decode(result.stdout).get("dropped") is True, "orders still exists")
        def dropped(data):
            v = data[app]
            return (not v["pg_ok"] and v["pg_sqlstate"] == "42P01"
                    and v["pg_failures"] > prior["pg_failures"]
                    and v["valkey_ok"] and v["valkey_ops"] > prior["valkey_ops"]
                    and v["valkey_marker"] == self.a)
        self.record("undefined table", self.a,
                    poll("SQLSTATE 42P01", lambda: self.read(self.a), dropped))
        for branch in (self.parent, self.b):
            isolated(branch, "migration unaffected")
        self.call("rewind", self.a, self.snapshot)
        self.topology()
        self.healthy(self.a, "rewound", checkpoint)
        self.action(self.a, app, "order", "after", "123")
        self.action(self.a, app, "cache-set", "after")
        self.healthy(self.a, "new write", lambda v: shop_matches(v[app], "after", 123))
        for branch in (self.parent, self.b):
            isolated(branch, "rewind unaffected")

    def cleanup(self):
        if self.state.exists():
            state = self.owned()
            if state["pending"]:
                self.call("recover")
            if self.state.exists():
                self.owned()
                self.call("destroy", "--all")
            check(not self.state.exists(), "state still present after cleanup")
            self.report["cleanup"] = "scoped destroy completed"
        else:
            check(not self.baseline, "run state vanished before cleanup")
            self.report["cleanup"] = "no state created"
        shutil.rmtree(self.private)

    def complete(self):
        """An early return cannot silently turn a partial test into a success."""
        expected = {"boot": [self.parent], "baseline": [self.parent],
                    "restore": self.branches, "isolated": self.branches, "rewound": [self.a]}
        if self.workload == "kv":
            expected.update({"partition": [self.a], "majority write": [self.a],
                             "unaffected": [self.parent, self.b], "healed": [self.a],
                             "targeted packet loss": [self.b], "loss healed": [self.b],
                             "final": self.branches})
            check(set(self.report.get("new_connections", {})) == set(self.branches),
                  "missing new TCP connections")
        else:
            expected.update({"cache partition": [self.b], "cache healed": [self.b],
                             "unaffected": [self.parent, self.a], "undefined table": [self.a],
                             "migration unaffected": [self.parent, self.b], "new write": [self.a],
                             "rewind unaffected": [self.parent, self.b]})
        for label, branches in expected.items():
            seen = [s["branch"] for s in self.report["observations"] if s["label"] == label]
            check(sorted(seen) == sorted(branches), f"missing or duplicate observations for {label}")

    def execute(self):
        print(f"Run {self.run}, private recovery path {self.state}", flush=True)
        start = time.monotonic()
        try:
            self.call("up", self.config, "--branch", self.parent)
            if self.workload == "kv":
                self.kv()
            else:
                self.webapp()
            self.complete()
        except BaseException as error:
            self.report.update(verdict="FAIL", error=str(error))
            raise
        finally:
            try:
                self.cleanup()
            except BaseException as error:
                self.report.update(verdict="FAIL", cleanup_error=str(error))
                print(f"Recovery required. See {self.state}", file=sys.stderr)
                raise
            finally:
                if self.report["verdict"] == "INCOMPLETE" and self.report["cleanup"] == "scoped destroy completed":
                    self.report["verdict"] = "PASS"
                self.report["elapsed_ms"] = round((time.monotonic() - start)*1000)
                (self.output / "report.json").write_text(json.dumps(self.report, indent=2) + "\n")
                (self.output / "summary.md").write_text(
                    f"# {self.workload} {self.report['verdict']}\n\n"
                    f"Run `{self.run}` completed in {self.report['elapsed_ms']} ms. "
                    f"Cleanup status was `{self.report['cleanup']}`.\n\n"
                    + "".join(f"{self.report[key]}\n\n" for key in ("error", "cleanup_error")
                              if key in self.report)
                    + "".join(f"- {s['branch']} {s['label']}\n" for s in self.report["observations"]))
                print(f"Evidence {self.output}", flush=True)
        check(self.report["verdict"] == "PASS", "incomplete execution")
        print(f"PASS {self.workload} session continuity, isolation, chaos, healing and rewind")


def interrupted(_sig, _frame):
    raise KeyboardInterrupt("received termination signal")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workload", choices=("kv", "webapp"))
    task = parser.parse_args().workload
    image_env = f"MV_{task.upper()}_IMAGE"
    cli = resolve_cli()
    if not os.environ.get(image_env) or not cli:
        print(f"SKIPPED requires multiverse CLI and {image_env} built from this revision", file=sys.stderr)
        sys.exit(77)
    signal.signal(signal.SIGTERM, interrupted)
    Live(task, os.environ[image_env], cli=cli).execute()
