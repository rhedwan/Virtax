"""Exercise the recovery evidence checker without a Virtax control plane."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "recover_driver", Path(__file__).resolve().parents[3]/"scripts/test-recovery.py")
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)


def sample(progress):
    return {n: dict(instance=n, tcp_attempts=2, tcp_connects=2, tcp_reconnects=0,
                    commit_index=progress, term=1, state_hash="sample",
                    links={peer: dict(socket=f"{n}-{peer}", id=peer, peer_instance=peer,
                                      progress=progress) for peer in driver.NODES if peer != n})
            for n in driver.NODES}


class RecoveryEvidence(unittest.TestCase):
    def observe(self, latest, baseline=1):
        suite = driver.Suite.__new__(driver.Suite)
        suite.call = lambda *args: "gated=false translation=0 parse=0\n"*3
        readings = iter([sample(20), latest])
        suite.probes = lambda _: deepcopy(next(readings))
        with patch.object(driver, "poll", lambda check: check()):
            return suite.healthy("main", sample(baseline))

    def test_earlier_progress_does_not_prove_recovery(self):
        self.assertIsNone(self.observe(sample(20)))
        self.assertIsNone(self.observe(sample(21)))
        self.assertEqual(self.observe(sample(22)), sample(22))

    def test_rollback_before_first_sample_cannot_pass(self):
        with self.assertRaisesRegex(RuntimeError, "state regressed"):
            self.observe(sample(22), baseline=30)

    def test_socket_replacement_cannot_pass(self):
        changed = sample(22)
        changed["node-1"]["links"]["node-3"]["socket"] = "other"
        with self.assertRaisesRegex(RuntimeError, "replaced socket"):
            self.observe(changed)

    def test_attempt_drift_cannot_pass(self):
        changed = sample(22)
        changed["node-3"]["tcp_attempts"] += 1
        with self.assertRaisesRegex(RuntimeError, "changed session"):
            self.observe(changed)
