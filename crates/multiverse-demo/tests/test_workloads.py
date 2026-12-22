"""Regression checks for the live verifier. These tests do not invoke Virtax."""

import copy
import json
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "scripts"))
import verify_workloads as verify


def sample():
    db, cache = ("pg-abc-1", "cache-abc-2")
    links = {}
    for name, identity, port in [("db", db, 5432), ("cache", cache, 6379)]:
        links[name] = dict(id=identity, peer_instance=None, healthy=True, progress=10,
                           socket=dict(local_addr="10.64.2.12:49152",
                                       peer_addr=f"10.64.2.10:{port}", inode=port))
    return dict(schema_version=1, boot_branch="root", node="webapp", instance="a"*32,
                ready=True, active_peers=2, expected_peers=2, tcp_attempts=4, tcp_connects=3,
                tcp_reconnects=1, failed_ops=2, successful_ops=20, links=links,
                pg_attempts=2, pg_connects=1, pg_reconnects=0, pg_failures=1,
                pg_ok=True, pg_backend_pid=42, pg_session=db, pg_queries=10,
                pg_sum=300, pg_rows=3, pg_orders=verify.SEED,
                valkey_attempts=2, valkey_connects=2, valkey_reconnects=1, valkey_failures=1,
                valkey_ok=True, valkey_client_id=8, valkey_session=cache, valkey_ops=10,
                valkey_hits=50, valkey_marker="checkpoint")


def advance(v, n):
    copy_v = copy.deepcopy(v)
    for backend in ("pg_queries", "valkey_ops", "valkey_hits"):
        copy_v[backend] += n
    for link in copy_v["links"].values():
        link["progress"] += n
    copy_v["successful_ops"] += 2*n
    return copy_v


class WorkloadChecks(unittest.TestCase):
    def test_inherited_reconnect_is_allowed_with_two_fresh_round_trips(self):
        before = verify.validate_probe(sample(), 0, "webapp")
        for n in [0, 1, 2]:
            after = verify.validate_probe(advance(before, n), 0, "webapp")
            self.assertEqual(verify.progressing({"webapp": before}, {"webapp": after}), n == 2)

    def test_reset_restart_failed_attempt_or_replaced_socket_cannot_pass(self):
        before = sample()
        for key, replacement in [("instance", "b"*32), ("pg_session", "different"),
                                 ("tcp_attempts", 5), ("tcp_reconnects", 0),
                                 ("valkey_client_id", 9), ("pg_backend_pid", 99)]:
            with self.subTest(key=key), self.assertRaises(verify.Failure):
                verify.progressing({"webapp": before}, {"webapp": {**advance(before, 3),
                                                                    key: replacement}})
        after = advance(before, 2)
        after["links"]["db"]["socket"]["inode"] += 1
        with self.assertRaises(verify.Failure):
            verify.continuity({"webapp": before}, {"webapp": after})

    def test_missing_duplicate_and_bad_metrics_are_rejected(self):
        with self.assertRaises(verify.Failure):
            verify.decode('{"ok":false,"ok":true}')
        with self.assertRaises(verify.Failure):
            verify.validate_probe(sample(), 1, "webapp")
        for key, value in [("pg_ok", 1), ("tcp_reconnects", -1), ("pg_queries", None),
                           ("valkey_hits", False), ("valkey_attempts", 2**65),
                           ("valkey_ops", 9), ("ready", False)]:
            with self.subTest(key=key), self.assertRaises(verify.Failure):
                verify.validate_probe({**sample(), key: value}, 0, "webapp")
        missing = sample()
        del missing["links"]["cache"]
        with self.assertRaises(verify.Failure):
            verify.validate_probe(missing, 0, "webapp")

    def test_rows_and_ids_are_not_a_substitute_for_actual_order_values(self):
        self.assertTrue(verify.shop_matches(sample(), "checkpoint", None))
        changed = sample()
        changed["pg_orders"] = "gpu-node:50,nvme-pool:150,ebpf-tap:100"
        self.assertFalse(verify.shop_matches(changed, "checkpoint", None))

    def test_fresh_manifest_and_external_database_rejection(self):
        run = "mvdemo12345678"
        shop = tomllib.loads(verify.manifest("webapp", run, "local:mv-webapp"))
        self.assertEqual(shop["nodes"][-1]["env"]["MV_TEST_RUN"], run)
        kv = tomllib.loads(verify.manifest("kv", run, "local:mv-kv"))
        self.assertTrue(all(node["env"]["MV_AUTO_TX_MS"] == "0" for node in kv["nodes"]))
        old = (verify.ROOT / "examples/postgres-valkey-app.toml").read_text()
        wrong = old.replace("{{subnet_prefix}}.10", "outside.invalid")
        with patch.object(Path, "read_text", return_value=wrong), self.assertRaises(verify.Failure):
            verify.manifest("webapp", run, "local:mv-webapp")

    def test_cleanup_rejects_unrelated_state_before_invoking_cli(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = object.__new__(verify.Live)
            fixture.state = Path(directory) / "state.json"
            fixture.run = "run-a"
            fixture.branches = ["a"]
            fixture.snapshot = "snap-a"
            for field, value in [("branches", {"unrelated": {}}),
                                 ("pending", {"x": {"branch": "unrelated"}}),
                                 ("snapshots", {"unrelated": {}}),
                                 ("name", "other")]:
                content = dict(name="run-a", topology={"name": "run-a"}, branches={},
                               snapshots={}, pending={})
                content[field] = value
                fixture.state.write_text(json.dumps(content))
                with patch.object(fixture, "call") as call, self.assertRaises(verify.Failure):
                    fixture.cleanup()
                call.assert_not_called()

    def test_partial_run_does_not_satisfy_evidence_coverage(self):
        fixture = object.__new__(verify.Live)
        fixture.branches = ["a", "b", "c"]
        fixture.parent, fixture.a, fixture.b = fixture.branches
        fixture.report = dict(observations=[dict(label="boot", branch="a")],
                              new_connections={n: {} for n in fixture.branches})
        for workload in ("kv", "webapp"):
            fixture.workload = workload
            with self.assertRaisesRegex(verify.Failure, "baseline"):
                fixture.complete()
