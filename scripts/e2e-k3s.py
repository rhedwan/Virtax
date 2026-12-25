#!/usr/bin/env python3
"""Fork a running K3s cluster and check that it carries on.

Boots examples/k3s-cluster.toml with a K3s token made for this run, forks
it, and checks the fork and the parent for 120 seconds: nodes stay Ready
without a condition change, pods keep their UIDs and restart counts, each
checkout pod keeps its PostgreSQL backend and Valkey client, and no K3s
component logs a reconnect. Then it forks once more with
MULTIVERSE_NO_NAT_CARRY=1, the negative control, and expects the pod
sessions that the node source-NATs to reset there.

Usage (on an idle, disposable Virtax test worker):
  MV_DISPOSABLE_HOST=1 ./scripts/with-test-guest.sh python3 scripts/e2e-k3s.py --out DIR
Set MV_K3S_IMAGE to boot another node image.
"""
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
import time
from pathlib import Path

from verify_workloads import (
    check,
    continuity,
    decode,
    interrupted,
    progressing,
    validate_probe,
)

ROOT = Path(__file__).resolve().parent.parent
IMAGE = "ghcr.io/rhedwan/multiverse-k3s:v0.4.0"
NODES = ("k3s-server", "k3s-agent-1", "k3s-agent-2")
RECONNECT = r"Remotedialer proxy error|reconnecting|connection reset by peer|i/o timeout|broken pipe"
AGENTS = set(NODES[1:])
MEMBERS = {*NODES, "db"}
RUN_ERRORS = (RuntimeError, OSError, ValueError, LookupError, TypeError, subprocess.SubprocessError)


class Run:
    def __init__(self, log):
        self.log = log
        self.work = Path(tempfile.mkdtemp(prefix="mv-k3s-"))
        self.name = "mv" + secrets.token_hex(8)
        os.chmod(self.work, 0o700)
        self.state = self.work / "state.json"
        self.mv = os.environ.get("MULTIVERSE_BIN", str(ROOT / "target/release/multiverse"))

    def say(self, text):
        line = f"{time.strftime('%H:%M:%S')} {text}"
        print(line, flush=True)
        self.log.write(line + "\n")

    def cli(self, *args, env=None, timeout=900, check=True):
        started = time.monotonic()
        res = subprocess.run(
            [self.mv, "--state", self.state, *args],
            capture_output=True, text=True, timeout=timeout, check=False,
            env={**os.environ, **(env or {})},
        )
        self.log.write(f"$ multiverse {' '.join(args)}\n{res.stdout}{res.stderr}\n")
        if check and res.returncode != 0:
            raise RuntimeError(f"multiverse {args[0]} failed: {res.stderr.strip()[-400:]}")
        return res, time.monotonic() - started

    def sh(self, branch, node, script, timeout=60, check=True):
        res, _ = self.cli("exec", branch, node, "--", "/bin/sh", "-c", script,
                          timeout=timeout, check=check)
        return res.stdout

    def owned(self):
        check(not self.state.is_symlink(), "refusing symlinked state")
        state = decode(self.state.read_text())
        check(state["name"] == state["topology"]["name"] == self.name, "unrelated state")
        check(set(state["branches"]) <= {"main", "k3s-fork", "k3s-control"}, "unrelated branches")
        return state

    def cleanup(self):
        # Keep the private journal available for recovery if cleanup fails.
        if self.owned()["pending"]:
            self.cli("recover")
        if self.state.exists():
            self.owned()
            self.cli("destroy", "--all")
        check(not self.state.exists(), "state remains after destroy")
        shutil.rmtree(self.work)


def render(run: Run) -> Path:
    text = (ROOT / "examples/k3s-cluster.toml").read_text()
    text = text.replace('name = "k3s"', f'name = "{run.name}"', 1)
    text = text.replace("@K3S_TOKEN@", secrets.token_hex(24))
    text = text.replace(IMAGE, os.environ.get("MV_K3S_IMAGE") or IMAGE)
    path = run.work / "topology.toml"
    path.write_text(text)
    os.chmod(path, 0o600)
    return path


def observe(run: Run, branch: str) -> dict:
    """Nodes, pods, checkout sessions and K3s reconnect lines of a branch."""
    rows = run.sh(branch, "k3s-server", (
        "kubectl get nodes -o jsonpath='{range .items[*]}N|{.metadata.name}|"
        "{.status.conditions[?(@.type==\"Ready\")].status}|"
        "{.status.conditions[?(@.type==\"Ready\")].lastTransitionTime}{\"\\n\"}{end}';"
        "kubectl get pods -A -o jsonpath='{range .items[*]}P|{.metadata.namespace}/{.metadata.name}|"
        "{.metadata.uid}|{.status.containerStatuses[0].restartCount}|{.status.podIP}|"
        "{.spec.nodeName}|{.metadata.labels.app}{\"\\n\"}{end}'"))
    nodes, pods = {}, {}
    for line in rows.splitlines():
        f = line.split("|")
        if f[0] == "N" and len(f) == 4:
            nodes[f[1]] = {"ready": f[2], "since": f[3]}
        elif f[0] == "P" and len(f) == 7:
            pods[f[1]] = {"uid": f[2], "restarts": f[3], "ip": f[4], "node": f[5], "app": f[6]}
    sessions = {}
    for name, pod in pods.items():
        if pod["app"] != "checkout" or not pod["ip"]:
            continue
        raw = run.sh(branch, "k3s-server", f"wget -q -T 3 -O - http://{pod['ip']}:8080/status")
        check(raw.strip(), f"{branch}: no checkout status from {name}")
        sessions[name] = validate_probe(decode(raw), 0, pod["node"])
    reconnects = {}
    for node in NODES:
        count = run.sh(branch, node, f"grep -c -i -E '{RECONNECT}' /var/log/k3s.log || test $? = 1").strip()
        reconnects[node] = int(count) if count.isdigit() else None
    clock = run.sh(branch, "k3s-server", "echo $(date +%s) $(cut -d' ' -f1 /proc/uptime)").split()
    evidence = {"nodes": nodes, "pods": pods, "sessions": sessions,
                "reconnects": reconnects, "clock": clock}
    validate_observation(branch, evidence)
    return evidence


def validate_observation(branch, sample):
    nodes, pods, sessions = sample["nodes"], sample["pods"], sample["sessions"]
    check(set(nodes) == set(NODES) and all(v["ready"] == "True" and v["since"]
                                         for v in nodes.values()), f"{branch}: missing or unready nodes")
    check(all(v["uid"] and v["restarts"].isdigit() for v in pods.values()),
          f"{branch}: incomplete pod evidence")
    checkout = {name for name, pod in pods.items() if pod["app"] == "checkout"}
    check(checkout == set(sessions) and len(checkout) == len(AGENTS)
          and {pods[p]["node"] for p in checkout} == AGENTS, f"{branch}: expected checkout on each agent")
    check(all(type(sample["reconnects"].get(node)) is int for node in NODES),
          f"{branch}: missing K3s reconnect count")
    for field in ("instance", "pg_backend_pid", "valkey_client_id"):
        check(len({s[field] for s in sessions.values()}) == len(AGENTS),
              f"{branch}: duplicate {field} across checkout pods")


def compare(label: str, base: dict, now: dict, first=None) -> list:
    """Checks of one branch against the baseline, as (name, ok, detail)."""
    checks = []
    ready = [n for n, v in now["nodes"].items() if v["ready"] == "True"]
    checks.append((f"{label}: every node Ready", len(ready) == len(NODES), now["nodes"]))
    flipped = [n for n in NODES if now["nodes"].get(n, {}).get("since") != base["nodes"][n]["since"]]
    checks.append((f"{label}: no Ready condition changed", not flipped, flipped))
    same_pods = {k: (v["uid"], v["restarts"]) for k, v in now["pods"].items()} == \
        {k: (v["uid"], v["restarts"]) for k, v in base["pods"].items()}
    checks.append((f"{label}: same pod UIDs and restart counts", same_pods, now["pods"]))
    if first is not None:
        # Use two post-fork observations. Copied progress counters alone do not prove liveness.
        held = all(progressing({"webapp": first[p]}, {"webapp": now["sessions"][p]}) for p in first)
        checks.append((f"{label}: checkout sessions preserved and advancing", held, now["sessions"]))
        new = {n: now["reconnects"][n] - base["reconnects"][n] for n in NODES}
        checks.append((f"{label}: no new K3s reconnect lines", not any(new.values()), new))
    else:
        reset = control_reset(base["sessions"], now["sessions"])
        checks.append((f"{label}: NAT'd PostgreSQL sessions reset without NAT carry-over", reset, now["sessions"]))
    return checks


def check_sample(before, after):
    check(len(before) == len(AGENTS) and set(before) == set(after), "missing checkout session")
    for name, old in before.items():
        continuity({"webapp": old}, {"webapp": after[name]})


def control_reset(before, after):
    # An absent response is not proof of a successful reconnect.
    if len(before) != len(AGENTS) or set(before) != set(after):
        return False
    for name, old in before.items():
        new = after[name]
        if not (new.get("ready") is True and new["instance"] == old["instance"]
                and new["pg_backend_pid"] > 0 and new["pg_backend_pid"] != old["pg_backend_pid"]
                and new["pg_reconnects"] > old["pg_reconnects"]):
            return False
    return True


def nat_counts(run: Run, branch: str) -> dict:
    res, _ = run.cli("status", branch)
    out = {}
    for m in re.finditer(r"(\S+) capacity: .* nat saved=(\d+) restored=(\d+) ct_flows=(\d+)", res.stdout):
        out[m.group(1)] = {"saved": int(m.group(2)), "restored": int(m.group(3)), "ct_flows": int(m.group(4))}
    return out


def verify_fork(state, name, snap, nat, control):
    source = state["snapshots"][snap]
    child = state["branches"][name]
    cut = source["cut"]
    check(child["parent_snapshot"] == snap and source["source_branch"] == "main"
          and child["restored_cut"] is True, f"{name}: missing restore proof")
    check(set(source["points"]) == set(cut["digests"]) == MEMBERS
          and len({p["point_id"] for p in source["points"].values()}) == len(MEMBERS)
          and cut["sealed"] is True and cut["consistent"] is True and cut["connections"] > 0
          and cut["violations"] == [] and cut["unverifiable"] == [], f"{name}: incomplete cut proof")
    check(set(nat) == MEMBERS, f"{name}: missing NAT counters")
    for agent in AGENTS:
        bindings = nat[agent]
        check(bindings["saved"] == bindings["restored"] and (bindings["saved"] == 0) == control,
              f"{name}: unexpected NAT counters on {agent}")
    return cut


def fork(run: Run, name: str, control=False) -> dict:
    before = set(run.owned()["snapshots"])
    env = {"MULTIVERSE_NO_NAT_CARRY": "1" if control else "0"}
    res, seconds = run.cli("fork", "main", "--name", name, env=env)
    state = run.owned()
    snap, = set(state["snapshots"]) - before
    nat = nat_counts(run, name)
    cut = verify_fork(state, name, snap, nat, control)
    report = re.search(r"Fork complete in (\d+) ms \(checkpoint: (\d+) ms", res.stdout)
    started = time.monotonic()
    first = None
    while time.monotonic() - started < 60:
        status = run.sh(name, "k3s-agent-1", "wget -q -T 2 -O - http://127.0.0.1:30080/status",
                        check=False)
        if status.strip() and decode(status).get("ready") is True:
            first = round(time.monotonic() - started, 2)
            break
        time.sleep(0.5)
    check(first is not None, f"{name}: checkout NodePort unavailable")
    return {
        "branch": name, "snapshot": snap, "wall_s": round(seconds, 1),
        "fork_ms": int(report.group(1)) if report else None,
        "checkpoint_ms": int(report.group(2)) if report else None,
        "first_checkout_after_fork_s": first,
        "cut": cut,
        "nat": nat,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", required=True)
    ap.add_argument("--watch", type=int, default=120, help="seconds to watch the fork")
    args = ap.parse_args()
    if args.watch < 1:
        ap.error("--watch must be positive")
    if os.environ.get("MV_DISPOSABLE_HOST") != "1":
        print("SKIPPED: requires MV_DISPOSABLE_HOST=1 on a disposable Virtax test worker", file=sys.stderr)
        return 77
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    check(not any((out / name).exists() for name in ("summary.json", "e2e.log")), "use a new output path")
    signal.signal(signal.SIGTERM, interrupted)
    with (out / "e2e.log").open("x", buffering=1) as log:
        return execute(Run(log), args.watch, out)


def execute(run, watch, out):
    summary = {"image": os.environ.get("MV_K3S_IMAGE") or IMAGE, "checks": []}
    try:
        topology = render(run)
        run.say("booting the K3s cluster")
        _, seconds = run.cli("up", str(topology), "--branch", "main")
        summary["boot_s"] = round(seconds, 1)
        run.say(f"cluster ready in {seconds:.0f} s")
        time.sleep(10)
        base = observe(run, "main")
        summary["baseline"] = base
        run.say(f"baseline checkout pods {sorted(base['sessions'])}")

        run.say("forking main -> k3s-fork")
        summary["fork"] = fork(run, "k3s-fork")
        run.say(f"fork {summary['fork']}")
        deadline = time.monotonic() + watch
        samples = summary["samples"] = []
        while True:
            fork_now, main_now = observe(run, "k3s-fork"), observe(run, "main")
            for label, obs in (("fork", fork_now), ("main", main_now)):
                previous = samples[-1][label] if samples else base["sessions"]
                check_sample(previous, obs["sessions"])
            samples.append({"t": round(watch - (deadline - time.monotonic())),
                            "fork": fork_now["sessions"], "main": main_now["sessions"]})
            if len(samples) > 1 and time.monotonic() >= deadline:
                break
            time.sleep(min(15, watch))
        summary["checks"] += compare("fork", base, fork_now, samples[0]["fork"])
        summary["checks"] += compare("parent", base, main_now, samples[0]["main"])
        summary["fork_final"], summary["parent_final"] = fork_now, main_now
        run.cli("destroy", "--branch", "k3s-fork")
        if summary["fork"]["snapshot"]:
            run.cli("destroy", "--snapshot", summary["fork"]["snapshot"])

        run.say("negative control: fork without NAT carry-over")
        summary["control"] = fork(run, "k3s-control", control=True)
        time.sleep(15)
        control_now = observe(run, "k3s-control")
        summary["control_final"] = control_now
        summary["checks"] += compare("control", main_now, control_now)
    except (*RUN_ERRORS, KeyboardInterrupt) as error:
        summary["error"] = str(error)
        run.say(f"ERROR {error}")
    finally:
        try:
            run.cleanup()
            summary["cleanup"] = True
        except RUN_ERRORS as error:
            summary["cleanup"] = False
            summary["cleanup_error"] = str(error)
            run.say(f"ERROR cleanup: {error}. Check private state at {run.state}")
    summary["checks"] = [{"check": c, "ok": ok, "observed": d} for c, ok, d in summary["checks"]]
    passed = (summary["cleanup"] and "error" not in summary
              and len(summary["checks"]) == 14 and all(c["ok"] for c in summary["checks"]))
    summary["passed"] = passed
    (out / "summary.json").write_text(json.dumps(summary, indent=1, default=str) + "\n")
    for c in summary["checks"]:
        run.say(f"{'PASS' if c['ok'] else 'FAIL'} {c['check']}")
    run.say("PASS" if passed else "FAIL")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
