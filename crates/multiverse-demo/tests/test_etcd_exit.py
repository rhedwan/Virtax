"""Exercise the actual Bash EXIT trap without a Virtax installation."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[3] / "scripts/e2e-etcd-cluster.sh"


class EtcdExit(unittest.TestCase):
    def run_suite(self, fault):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        root = Path(work.name)
        cli = root / "fake-cli"
        cli.write_text("""#!/bin/bash
set -eu
state=$2
case "$3" in
  up)
    observed=12
    if [[ $FAULT == partial ]]; then observed=11; fi
    cat > "$state" <<EOF
{"snapshots":{"snap-quorum":{"cut":{"sealed":true,"consistent":true,
"violations":[],"unverifiable":[],"matched_syn":$observed,"connections":12,
"digests":{"etcd-1":"a","etcd-2":"b","etcd-3":"c"}}}},
"branches":{"clean-fork":{"parent_snapshot":"snap-quorum","restored_cut":true},
"grey-fault":{"parent_snapshot":"snap-quorum","restored_cut":true}}}
EOF
    ;;
  snapshot) if [[ $FAULT == snapshot ]]; then exit 43; fi ;;
  fork) if [[ $FAULT == fork ]]; then exit 44; fi ;;
  exec)
    case "$*" in
      *'endpoint status'*) echo '[{"Status":{"header":{"member_id":1},"leader":1}}]' ;;
      *should-fail*) exit 1 ;;
      *genesis*) echo gen0-ok ;;
      *after-rewind*) echo restored ;;
      *branch*) echo "${4#clean-}-val" ;;
    esac ;;
  bisect)
    if [[ $FAULT == bisect ]]; then
      echo '{"minimal_faults":[]}' > "${!#}"
      exit 0
    fi
    echo '{"minimal_faults":[{"id":"f2-raft-2380-peer-a"},{"id":"f3-raft-2380-peer-b"}]}' > "${!#}" ;;
  destroy)
    if [[ $4 == --all ]]; then
      echo "$state" >> "$TMPDIR/cleanup.log"
      if [[ $FAULT == destroy ]]; then exit 45; fi
      if [[ $FAULT == leftover ]]; then exit 0; fi
      rm "$state"
    fi ;;
esac
""")
        cli.chmod(0o700)
        # Avoid a real election wait in the mocked successful run.
        (root / "sleep").symlink_to("/usr/bin/true")
        env = dict(os.environ, MULTIVERSE_BIN=str(cli), TMPDIR=work.name, FAULT=fault, PYTHONOPTIMIZE="1",
                   PATH=f"{root}:{os.environ['PATH']}")
        result = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True,
                                text=True, timeout=15, check=False)
        self.assertTrue((root / "cleanup.log").exists(), result.stderr)
        state, = (root / "cleanup.log").read_text().splitlines()
        self.assertEqual(Path(state).exists(), fault in ("destroy", "leftover"), result.stderr)
        return result

    def test_early_failure_survives_cleanup(self):
        for fault, expected in (("snapshot", 43), ("fork", 44)):
            with self.subTest(fault=fault):
                result = self.run_suite(fault)
                self.assertEqual(result.returncode, expected, result.stderr)
                self.assertNotIn("PASS:", result.stdout)

    def test_failed_destroy_keeps_state_and_cannot_pass(self):
        for fault in ("destroy", "leftover"):
            with self.subTest(fault=fault):
                result = self.run_suite(fault)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("state.json", result.stderr)
                self.assertNotIn("PASS:", result.stdout)

    def test_success(self):
        result = self.run_suite("none")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("PASS:", result.stdout)

    def test_partial_handshake_coverage_is_not_a_pass(self):
        result = self.run_suite("partial")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("incomplete etcd", result.stderr)
        self.assertNotIn("PASS:", result.stdout)

    def test_wrong_faults_cannot_pass_under_optimized_python(self):
        result = self.run_suite("bisect")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("got []", result.stderr)
        self.assertNotIn("PASS:", result.stdout)
