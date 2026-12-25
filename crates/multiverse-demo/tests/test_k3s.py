"""Exercise the K3s evidence and cleanup gates without provisioning VMs."""

import importlib.util
import io
import json
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import Mock, patch

from test_workloads import advance, sample

spec = importlib.util.spec_from_file_location(
    "k3s_driver", Path(__file__).resolve().parents[3] / "scripts/e2e-k3s.py"
)
k3s = importlib.util.module_from_spec(spec)
spec.loader.exec_module(k3s)


def observation():
    pods, sessions = {}, {}
    for i, node in enumerate(k3s.NODES[1:], 1):
        name = f"default/checkout-{i}"
        pods[name] = {"app": "checkout", "node": node, "uid": f"uid-{i}", "restarts": "0"}
        sessions[name] = dict(
            sample(), instance=str(i) * 32, node=node, pg_backend_pid=20 + i, valkey_client_id=10 + i
        )
    return {
        "nodes": {n: {"ready": "True", "since": "start"} for n in k3s.NODES},
        "reconnects": dict.fromkeys(k3s.NODES, 0),
        "pods": pods,
        "sessions": sessions,
    }


class K3sEvidence(unittest.TestCase):
    def test_incomplete_baseline(self):
        k3s.validate_observation("main", observation())
        for key in ("pods", "sessions", "nodes", "reconnects"):
            data = observation()
            data[key].popitem()
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                k3s.validate_observation("main", data)

    def test_negative_control_needs_two_reconnected_sessions(self):
        before = observation()["sessions"]
        after = deepcopy(before)
        self.assertFalse(k3s.control_reset({}, {}))
        for row in after.values():
            row["pg_backend_pid"] += 1
        self.assertFalse(k3s.control_reset(before, after))
        for row in after.values():
            row["pg_reconnects"] += 1
        self.assertTrue(k3s.control_reset(before, after))
        after["default/checkout-1"] = {"error": "no answer"}
        self.assertFalse(k3s.control_reset(before, after))
        after.pop("default/checkout-1")
        self.assertFalse(k3s.control_reset(before, after))

    def test_new_socket_or_stale_progress_cannot_pass(self):
        base = observation()
        now = deepcopy(base)
        first = base["sessions"]
        for n in (0, 1, 3):
            now["sessions"] = {p: advance(v, n) for p, v in first.items()}
            checks = k3s.compare("fork", base, now, first)
            self.assertEqual(all(ok for _, ok, _ in checks), n >= 2)
        now["sessions"]["default/checkout-1"]["links"]["db"]["socket"]["inode"] += 1
        with self.assertRaises(RuntimeError):
            k3s.check_sample(first, now["sessions"])

    def test_cut_and_nat_proof(self):
        cut = {
            "sealed": True,
            "consistent": True,
            "connections": 8,
            "violations": [],
            "unverifiable": [],
            "digests": {n: f"digest-{n}" for n in k3s.MEMBERS},
        }
        snapshot = {
            "source_branch": "main",
            "cut": cut,
            "points": {n: {"point_id": n} for n in k3s.MEMBERS},
        }
        child = {"parent_snapshot": "s", "restored_cut": True}
        state = {"snapshots": {"s": snapshot}, "branches": {"fork": child}}
        nat = {n: {"saved": 1, "restored": 1} for n in k3s.MEMBERS}

        def verify(control=False):
            return k3s.verify_fork(state, "fork", "s", nat, control)

        self.assertEqual(verify(), cut)
        with self.assertRaises(RuntimeError):
            verify(control=True)
        for target, key in (
            (cut, "sealed"),
            (cut, "consistent"),
            (child, "restored_cut"),
            (nat["k3s-agent-1"], "restored"),
        ):
            with self.subTest(key=key), patch.dict(target, {key: 0}), self.assertRaises(RuntimeError):
                verify()
        nat.pop("k3s-agent-2")
        with self.assertRaises(RuntimeError):
            verify()

    def test_failed_cleanup_retains_recovery_state(self):
        with (
            tempfile.TemporaryDirectory() as work,
            patch.object(k3s.tempfile, "mkdtemp", return_value=work),
        ):
            run = k3s.Run(io.StringIO())
            run.state.write_text(
                json.dumps(
                    {
                        "name": run.name,
                        "topology": {"name": run.name},
                        "branches": {"main": {}},
                        "pending": {},
                    }
                )
            )
            run.cli = Mock(side_effect=RuntimeError("failed to destroy"))
            with self.assertRaisesRegex(RuntimeError, "failed to destroy"):
                run.cleanup()
            self.assertTrue(run.state.is_file())
            run.cli.assert_called_once_with("destroy", "--all")
