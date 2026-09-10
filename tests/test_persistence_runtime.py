"""
Tests for analysis/intelligence/persistence/runtime.py: RuntimeSnapshot/
RuntimeObservation <-> SQLite round-trip. No observation, comparison, or
drift logic is exercised here -- only storage/reconstruction fidelity.
"""

import unittest

from analysis.intelligence.contracts.runtime_contract import RuntimeObservation, RuntimeSnapshot
from analysis.intelligence.persistence.database import create_database
from analysis.intelligence.persistence.runtime import (
    get_latest_runtime_snapshot,
    get_latest_two_runtime_snapshots,
    get_runtime_snapshot,
    list_runtime_snapshots,
    save_runtime_snapshot,
)


def _observation(obs_id, endpoint="localhost:8443", derived=("RSA", "AES"), key_type="RSA", key_size=2048, unavailable=()):
    return RuntimeObservation(
        id=obs_id,
        endpoint=endpoint,
        tls_version="TLSv1.2",
        cipher_suite="ECDHE-RSA-AES256-GCM-SHA384",
        certificate_subject="CN=localhost",
        certificate_issuer="CN=localhost",
        certificate_fingerprint="a" * 64,
        certificate_not_before="2026-01-01T00:00:00+00:00",
        certificate_not_after="2027-01-01T00:00:00+00:00",
        key_type=key_type,
        key_size=key_size,
        signature_algorithm="sha256WithRSAEncryption",
        derived_algorithms=derived,
        unavailable_fields=unavailable,
        observed_at="2026-01-01T00:00:00+00:00",
        observer_name="test",
    )


class TestRuntimeSnapshotPersistence(unittest.TestCase):
    def setUp(self):
        self.conn = create_database(":memory:")

    def tearDown(self):
        self.conn.close()

    def test_01_save_and_get_round_trip_is_field_exact(self):
        obs = _observation("runtime_abc")
        snapshot = RuntimeSnapshot.create([obs], captured_at="2026-01-01T00:00:00+00:00")

        returned_id = save_runtime_snapshot(self.conn, snapshot)
        self.assertEqual(returned_id, snapshot.snapshot_id)

        retrieved = get_runtime_snapshot(self.conn, snapshot.snapshot_id)
        self.assertEqual(retrieved, snapshot)

    def test_02_none_fields_round_trip_as_none_not_zero_or_empty_string(self):
        obs = RuntimeObservation(
            id="runtime_unavailable",
            endpoint="localhost:9999",
            tls_version=None,
            cipher_suite=None,
            certificate_subject=None,
            certificate_issuer=None,
            certificate_fingerprint=None,
            certificate_not_before=None,
            certificate_not_after=None,
            key_type=None,
            key_size=None,
            signature_algorithm=None,
            derived_algorithms=(),
            unavailable_fields=("ALL",),
            observed_at="2026-01-01T00:00:00+00:00",
            observer_name="test",
        )
        snapshot = RuntimeSnapshot.create([obs], captured_at="2026-01-01T00:00:00+00:00")
        save_runtime_snapshot(self.conn, snapshot)

        retrieved = get_runtime_snapshot(self.conn, snapshot.snapshot_id)
        retrieved_obs = retrieved.observations[0]
        self.assertIsNone(retrieved_obs.tls_version)
        self.assertIsNone(retrieved_obs.key_type)
        self.assertIsNone(retrieved_obs.key_size)
        self.assertEqual(retrieved_obs.unavailable_fields, ("ALL",))

    def test_03_derived_algorithms_order_preserved_exactly(self):
        obs = _observation("runtime_order", derived=("SHA384", "AES", "RSA", "ECDH"))
        snapshot = RuntimeSnapshot.create([obs], captured_at="2026-01-01T00:00:00+00:00")
        save_runtime_snapshot(self.conn, snapshot)

        retrieved = get_runtime_snapshot(self.conn, snapshot.snapshot_id)
        self.assertEqual(list(retrieved.observations[0].derived_algorithms), ["SHA384", "AES", "RSA", "ECDH"])

    def test_04_reobserving_identical_state_upserts_not_duplicates(self):
        obs = _observation("runtime_stable")
        snapshot_a = RuntimeSnapshot.create([obs], captured_at="2026-01-01T00:00:00+00:00")
        snapshot_b = RuntimeSnapshot.create([obs], captured_at="2026-01-01T00:05:00+00:00")
        # Same observation -> same deterministic snapshot_id (id derivation
        # excludes captured_at) -- re-persisting must not create a duplicate row.
        self.assertEqual(snapshot_a.snapshot_id, snapshot_b.snapshot_id)

        save_runtime_snapshot(self.conn, snapshot_a)
        save_runtime_snapshot(self.conn, snapshot_b)

        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM runtime_snapshots").fetchone()[0], 1)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM runtime_observations").fetchone()[0], 1)

    def test_05_a_changed_observation_produces_a_new_row_not_an_overwrite(self):
        # compute_observation_id() hashes endpoint:tls_version:cipher_suite:
        # certificate_fingerprint (runtime_contract.py) -- vary the
        # fingerprint (a real certificate rotation) so the two observations
        # actually get distinct, content-derived ids, exactly like
        # RuntimeObservation.create() would produce for a genuinely
        # different handshake.
        obs_before = RuntimeObservation.create(
            endpoint="localhost:8443", tls_version="TLSv1.2", cipher_suite="ECDHE-RSA-AES256-GCM-SHA384",
            cert_fields={"fingerprint": "a" * 64}, derived_algorithms=("RSA", "AES"), unavailable_fields=(),
            observed_at="2026-01-01T00:00:00+00:00", observer_name="test",
        )
        obs_after = RuntimeObservation.create(
            endpoint="localhost:8443", tls_version="TLSv1.2", cipher_suite="ECDHE-RSA-AES256-GCM-SHA384",
            cert_fields={"fingerprint": "b" * 64}, derived_algorithms=("RSA", "AES"), unavailable_fields=(),
            observed_at="2026-01-02T00:00:00+00:00", observer_name="test",
        )
        self.assertNotEqual(obs_before.id, obs_after.id)

        snapshot_before = RuntimeSnapshot.create([obs_before], captured_at="2026-01-01T00:00:00+00:00")
        snapshot_after = RuntimeSnapshot.create([obs_after], captured_at="2026-01-02T00:00:00+00:00")
        self.assertNotEqual(snapshot_before.snapshot_id, snapshot_after.snapshot_id)

        save_runtime_snapshot(self.conn, snapshot_before)
        save_runtime_snapshot(self.conn, snapshot_after)

        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM runtime_snapshots").fetchone()[0], 2)
        self.assertEqual(list_runtime_snapshots(self.conn), [snapshot_before, snapshot_after])

    def test_06_list_runtime_snapshots_ordered_oldest_first(self):
        snap1 = RuntimeSnapshot.create([_observation("runtime_1", endpoint="a:1")], captured_at="2026-01-01T00:00:00+00:00")
        snap2 = RuntimeSnapshot.create([_observation("runtime_2", endpoint="a:2")], captured_at="2026-02-01T00:00:00+00:00")
        save_runtime_snapshot(self.conn, snap2)
        save_runtime_snapshot(self.conn, snap1)

        listed = list_runtime_snapshots(self.conn)
        self.assertEqual([s.snapshot_id for s in listed], [snap1.snapshot_id, snap2.snapshot_id])

    def test_07_get_latest_runtime_snapshot(self):
        snap1 = RuntimeSnapshot.create([_observation("runtime_1", endpoint="a:1")], captured_at="2026-01-01T00:00:00+00:00")
        snap2 = RuntimeSnapshot.create([_observation("runtime_2", endpoint="a:2")], captured_at="2026-02-01T00:00:00+00:00")
        save_runtime_snapshot(self.conn, snap1)
        save_runtime_snapshot(self.conn, snap2)

        self.assertEqual(get_latest_runtime_snapshot(self.conn), snap2)

    def test_08_get_latest_runtime_snapshot_returns_none_when_empty(self):
        self.assertIsNone(get_latest_runtime_snapshot(self.conn))

    def test_09_get_latest_two_returns_none_with_fewer_than_two(self):
        save_runtime_snapshot(
            self.conn, RuntimeSnapshot.create([_observation("runtime_1")], captured_at="2026-01-01T00:00:00+00:00")
        )
        self.assertIsNone(get_latest_two_runtime_snapshots(self.conn))

    def test_10_get_latest_two_returns_earlier_then_later(self):
        snap1 = RuntimeSnapshot.create([_observation("runtime_1", endpoint="a:1")], captured_at="2026-01-01T00:00:00+00:00")
        snap2 = RuntimeSnapshot.create([_observation("runtime_2", endpoint="a:2")], captured_at="2026-02-01T00:00:00+00:00")
        save_runtime_snapshot(self.conn, snap2)
        save_runtime_snapshot(self.conn, snap1)

        pair = get_latest_two_runtime_snapshots(self.conn)
        self.assertEqual(pair, (snap1, snap2))

    def test_11_get_runtime_snapshot_returns_none_for_unknown_id(self):
        self.assertIsNone(get_runtime_snapshot(self.conn, "snap_doesnotexist"))

    def test_12_multi_observation_snapshot_preserves_all_observations(self):
        obs1 = _observation("runtime_a", endpoint="localhost:8443")
        obs2 = _observation("runtime_b", endpoint="localhost:8444", key_type=None, key_size=None)
        snapshot = RuntimeSnapshot.create([obs1, obs2], captured_at="2026-01-01T00:00:00+00:00")
        save_runtime_snapshot(self.conn, snapshot)

        retrieved = get_runtime_snapshot(self.conn, snapshot.snapshot_id)
        self.assertEqual(len(retrieved.observations), 2)
        self.assertEqual({o.endpoint for o in retrieved.observations}, {"localhost:8443", "localhost:8444"})

    def test_13_a_fresh_database_automatically_has_the_runtime_tables(self):
        tables = {row[0] for row in self.conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        self.assertIn("runtime_snapshots", tables)
        self.assertIn("runtime_observations", tables)


if __name__ == "__main__":
    unittest.main()
