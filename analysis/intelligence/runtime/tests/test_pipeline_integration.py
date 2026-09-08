"""
Integration tests for RuntimePipeline: real TLS handshake (in-process
server, no Docker) + real Discovery scan (unmodified RepositoryScanner)
+ real snapshot persistence, wired together end-to-end.

Does NOT test the individual pieces' internal logic in depth -- see
test_tls_observer.py, test_comparison_engine.py, test_drift_engine.py,
and test_snapshot_store.py for that.
"""

from pathlib import Path
import shutil
import ssl
import tempfile
import unittest

from analysis.intelligence.contracts.runtime_contract import ComparisonOutcome
from analysis.intelligence.runtime.pipeline import RuntimePipeline
from analysis.intelligence.runtime.snapshots.store import SnapshotStore
from analysis.intelligence.runtime.tests.server_helper import InProcessTLSServer

REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent.parent
RUNTIME_CORROBORATED_REPO = REPO_ROOT / "demo_scenarios" / "runtime_corroborated"
SHADOW_CRYPTO_REPO = REPO_ROOT / "demo_scenarios" / "shadow_crypto"


class TestRuntimePipelineObserveAndCompare(unittest.TestCase):
    """observe_endpoints() against a real server, compare_repository() against a real scan."""

    @classmethod
    def setUpClass(cls):
        cls.server = InProcessTLSServer(
            min_version=ssl.TLSVersion.TLSv1_2,
            max_version=ssl.TLSVersion.TLSv1_2,
        )

    @classmethod
    def tearDownClass(cls):
        cls.server.close()

    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp()
        self.pipeline = RuntimePipeline(snapshot_store=SnapshotStore(root=Path(self.tmp_dir) / "snapshots"))

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_observe_endpoints_returns_a_snapshot_with_real_handshake_data(self):
        snapshot = self.pipeline.observe_endpoints([self.server.endpoint])
        self.assertEqual(len(snapshot.observations), 1)
        self.assertEqual(snapshot.observations[0].tls_version, "TLSv1.2")

    def test_observe_endpoints_tolerates_one_unreachable_endpoint(self):
        # A dead endpoint alongside a live one must not abort the whole snapshot.
        snapshot = self.pipeline.observe_endpoints([self.server.endpoint, "127.0.0.1:1"])
        self.assertEqual(len(snapshot.observations), 2)
        live, dead = snapshot.observations
        self.assertEqual(live.tls_version, "TLSv1.2")
        self.assertIsNone(dead.tls_version)

    def test_compare_repository_runs_real_discovery_and_corroborates_rsa_and_aes(self):
        snapshot = self.pipeline.observe_endpoints([self.server.endpoint])
        report = self.pipeline.compare_repository(RUNTIME_CORROBORATED_REPO, snapshot.observations)

        outcomes = {r.finding_id: r.outcome for r in report.results if r.finding_id}
        self.assertEqual(len(outcomes), 2)
        self.assertTrue(all(o == ComparisonOutcome.CORROBORATED.value for o in outcomes.values()))

    def test_compare_repository_against_shadow_crypto_is_out_of_scope(self):
        # No observations at all -- the DES finding must still resolve to
        # OUT_OF_RUNTIME_SCOPE, not NO_RUNTIME_COVERAGE, because a TLS
        # observer could never have seen file-level DES regardless.
        report = self.pipeline.compare_repository(SHADOW_CRYPTO_REPO, [])
        des_results = [r for r in report.results if r.finding_id]
        self.assertEqual(len(des_results), 1)
        self.assertEqual(des_results[0].outcome, ComparisonOutcome.OUT_OF_RUNTIME_SCOPE.value)


class TestRuntimePipelineSnapshotAndDrift(unittest.TestCase):
    """Save two real snapshots, then diff them -- exercising SnapshotStore + DriftEngine together."""

    @classmethod
    def setUpClass(cls):
        cls.server = InProcessTLSServer()

    @classmethod
    def tearDownClass(cls):
        cls.server.close()

    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp()
        self.pipeline = RuntimePipeline(snapshot_store=SnapshotStore(root=Path(self.tmp_dir) / "snapshots"))

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_observing_the_same_server_twice_produces_no_drift(self):
        snap1 = self.pipeline.observe_endpoints([self.server.endpoint])
        self.pipeline.snapshot_store.save(snap1)
        snap2 = self.pipeline.observe_endpoints([self.server.endpoint])
        self.pipeline.snapshot_store.save(snap2)

        report = self.pipeline.detect_drift(snap1, snap2)

        self.assertFalse(report.has_drift)

    def test_snapshot_store_round_trip_survives_a_real_observation(self):
        snapshot = self.pipeline.observe_endpoints([self.server.endpoint])
        path = self.pipeline.snapshot_store.save(snapshot)
        loaded = self.pipeline.snapshot_store.load(path)
        self.assertEqual(loaded, snapshot)


if __name__ == "__main__":
    unittest.main()
