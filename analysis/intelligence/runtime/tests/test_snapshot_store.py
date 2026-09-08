"""
Unit tests for SnapshotStore: local JSON persistence of RuntimeSnapshots.

Uses a real temporary directory (stdlib tempfile) rather than a pytest
fixture, matching this repo's unittest.TestCase-only convention.
"""

from pathlib import Path
import shutil
import tempfile
import unittest

from analysis.intelligence.contracts.runtime_contract import RuntimeObservation, RuntimeSnapshot
from analysis.intelligence.runtime.snapshots.store import SnapshotStore


def _snapshot(endpoint, captured_at):
    obs = RuntimeObservation.create(
        endpoint=endpoint, tls_version="TLSv1.2", cipher_suite="ECDHE-RSA-AES256-GCM-SHA384",
        cert_fields={"fingerprint": "fp1"}, derived_algorithms=("AES", "RSA"), unavailable_fields=(),
        observed_at=captured_at, observer_name="test",
    )
    return RuntimeSnapshot.create([obs], captured_at=captured_at)


class TestSnapshotStore(unittest.TestCase):

    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp()
        self.store = SnapshotStore(root=Path(self.tmp_dir) / ".ecdat" / "snapshots")

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_empty_store_lists_nothing_and_has_no_latest_two(self):
        self.assertEqual(self.store.list_snapshots(), [])
        self.assertIsNone(self.store.latest_two())

    def test_save_creates_the_root_directory(self):
        self.assertFalse(self.store.root.exists())
        self.store.save(_snapshot("host:443", "2026-01-01T00:00:00+00:00"))
        self.assertTrue(self.store.root.exists())

    def test_save_then_load_round_trips_to_an_equal_snapshot(self):
        original = _snapshot("host:443", "2026-01-01T00:00:00+00:00")
        path = self.store.save(original)
        loaded = self.store.load(path)
        self.assertEqual(loaded, original)

    def test_colons_in_timestamp_are_sanitized_in_the_filename(self):
        path = self.store.save(_snapshot("host:443", "2026-01-01T00:00:00+00:00"))
        self.assertNotIn(":", path.name)

    def test_list_snapshots_is_chronologically_sorted(self):
        snap1 = _snapshot("host:443", "2026-01-01T00:00:00+00:00")
        snap2 = _snapshot("host:443", "2026-02-01T00:00:00+00:00")
        snap3 = _snapshot("host:443", "2026-03-01T00:00:00+00:00")
        # Save out of order -- the store must sort by filename, not save order.
        self.store.save(snap3)
        self.store.save(snap1)
        self.store.save(snap2)

        listed = [self.store.load(p) for p in self.store.list_snapshots()]
        self.assertEqual(listed, [snap1, snap2, snap3])

    def test_latest_two_returns_earlier_then_later(self):
        snap1 = _snapshot("host:443", "2026-01-01T00:00:00+00:00")
        snap2 = _snapshot("host:443", "2026-02-01T00:00:00+00:00")
        snap3 = _snapshot("host:443", "2026-03-01T00:00:00+00:00")
        for s in (snap1, snap2, snap3):
            self.store.save(s)

        pair = self.store.latest_two()
        self.assertIsNotNone(pair)
        earlier, later = pair
        self.assertEqual(earlier, snap2)
        self.assertEqual(later, snap3)

    def test_latest_two_is_none_with_only_one_snapshot(self):
        self.store.save(_snapshot("host:443", "2026-01-01T00:00:00+00:00"))
        self.assertIsNone(self.store.latest_two())


if __name__ == "__main__":
    unittest.main()
