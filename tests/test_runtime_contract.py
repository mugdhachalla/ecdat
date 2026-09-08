"""
Unit tests for ECDAT Runtime Contract (ECDAT_RUNTIME_V1).

Verifies the data boundary, typing, immutability, structural validation,
and serialization of:
- RuntimeObservation, RuntimeSnapshot
- RuntimeComparisonResult, ComparisonReport
- DriftEvent, DriftReport
- Associated enums, model versioning, and deterministic id helpers

Does NOT test TLS observation, comparison, or drift calculation logic --
see analysis/intelligence/runtime/tests/ for that.
"""

from dataclasses import FrozenInstanceError
import json
from pathlib import Path
import sys
import unittest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from analysis.intelligence.contracts.runtime_contract import (
    RUNTIME_MODEL_VERSION,
    ALLOWED_COMPARISON_OUTCOMES,
    ALLOWED_DRIFT_TYPES,
    ALLOWED_KEY_TYPES,
    ALLOWED_TLS_OBSERVATION_FIELDS,
    UNAVAILABLE_ALL,
    ComparisonOutcome,
    ComparisonReport,
    DriftEvent,
    DriftReport,
    DriftType,
    KeyType,
    RuntimeComparisonResult,
    RuntimeObservation,
    RuntimeSnapshot,
    TLSObservationField,
    compute_drift_event_id,
    compute_observation_id,
    compute_snapshot_id,
)


def _valid_observation(**overrides) -> RuntimeObservation:
    fields = dict(
        id="runtime_test0000001",
        endpoint="host:443",
        tls_version="TLSv1.2",
        cipher_suite="ECDHE-RSA-AES256-GCM-SHA384",
        certificate_subject=None,
        certificate_issuer=None,
        certificate_fingerprint="fp123",
        certificate_not_before=None,
        certificate_not_after=None,
        key_type="RSA",
        key_size=2048,
        signature_algorithm=None,
        derived_algorithms=("AES", "RSA"),
        unavailable_fields=("SIGNATURE_ALGORITHM",),
        observed_at="2026-01-01T00:00:00+00:00",
        observer_name="test_observer",
    )
    fields.update(overrides)
    return RuntimeObservation(**fields)


class TestRuntimeObservationContract(unittest.TestCase):

    # --------------------------------------------------------------------------
    # 1. Valid Construction
    # --------------------------------------------------------------------------
    def test_01_valid_construction(self):
        obs = _valid_observation()
        self.assertEqual(obs.endpoint, "host:443")
        self.assertEqual(obs.key_type, "RSA")
        self.assertIsInstance(obs.derived_algorithms, tuple)
        self.assertIsInstance(obs.unavailable_fields, tuple)

    # --------------------------------------------------------------------------
    # 2. Validation Failures
    # --------------------------------------------------------------------------
    def test_02_empty_id_rejected(self):
        with self.assertRaises(ValueError):
            _valid_observation(id="")

    def test_02b_empty_endpoint_rejected(self):
        with self.assertRaises(ValueError):
            _valid_observation(endpoint="")

    def test_02c_empty_observed_at_rejected(self):
        with self.assertRaises(ValueError):
            _valid_observation(observed_at="")

    def test_02d_empty_observer_name_rejected(self):
        with self.assertRaises(ValueError):
            _valid_observation(observer_name="")

    def test_02e_invalid_key_type_rejected(self):
        with self.assertRaises(ValueError):
            _valid_observation(key_type="NOT_A_REAL_KEY_TYPE")

    def test_02f_non_positive_key_size_rejected(self):
        with self.assertRaises(ValueError):
            _valid_observation(key_size=0)

    def test_02g_invalid_unavailable_fields_entry_rejected(self):
        with self.assertRaises(ValueError):
            _valid_observation(unavailable_fields=("NOT_A_REAL_FIELD",))

    def test_02h_all_sentinel_is_a_valid_unavailable_fields_entry(self):
        obs = _valid_observation(unavailable_fields=(UNAVAILABLE_ALL,))
        self.assertEqual(obs.unavailable_fields, ("ALL",))

    # --------------------------------------------------------------------------
    # 3. Deterministic ID (create() factory and verify_id())
    # --------------------------------------------------------------------------
    def test_03_create_factory_computes_deterministic_id(self):
        obs = RuntimeObservation.create(
            endpoint="host:443", tls_version="TLSv1.2", cipher_suite="ECDHE-RSA-AES256-GCM-SHA384",
            cert_fields={"fingerprint": "fp123"}, derived_algorithms=("AES", "RSA"),
            unavailable_fields=(), observed_at="2026-01-01T00:00:00+00:00", observer_name="test",
        )
        expected_id = compute_observation_id("host:443", "TLSv1.2", "ECDHE-RSA-AES256-GCM-SHA384", "fp123")
        self.assertEqual(obs.id, expected_id)
        self.assertTrue(obs.verify_id())

    def test_03b_id_is_independent_of_observed_at(self):
        # Re-observing an unchanged endpoint at a different time must produce
        # the same id -- observed_at is deliberately excluded from the hash.
        id_at_t1 = compute_observation_id("host:443", "TLSv1.2", "CIPHER-X", "fp123")
        id_at_t2 = compute_observation_id("host:443", "TLSv1.2", "CIPHER-X", "fp123")
        self.assertEqual(id_at_t1, id_at_t2)

    def test_03c_different_cipher_produces_different_id(self):
        id_a = compute_observation_id("host:443", "TLSv1.2", "CIPHER-A", "fp123")
        id_b = compute_observation_id("host:443", "TLSv1.2", "CIPHER-B", "fp123")
        self.assertNotEqual(id_a, id_b)

    # --------------------------------------------------------------------------
    # 4. Immutability
    # --------------------------------------------------------------------------
    def test_04_immutability(self):
        obs = _valid_observation()
        with self.assertRaises(FrozenInstanceError):
            obs.tls_version = "TLSv1.3"

    # --------------------------------------------------------------------------
    # 5. Serialization Round-Trip
    # --------------------------------------------------------------------------
    def test_05_to_dict_serialization(self):
        obs = _valid_observation()
        d = obs.to_dict()
        self.assertEqual(d["endpoint"], "host:443")
        self.assertIsInstance(d["derived_algorithms"], list)
        self.assertIsInstance(d["unavailable_fields"], list)

    def test_06_json_round_trip(self):
        original = _valid_observation()
        recovered = RuntimeObservation.from_json(original.to_json())
        self.assertEqual(recovered, original)
        self.assertIsInstance(json.loads(original.to_json()), dict)


class TestRuntimeSnapshotContract(unittest.TestCase):

    def test_01_valid_construction_and_create_factory(self):
        obs = _valid_observation()
        snapshot = RuntimeSnapshot.create([obs], captured_at="2026-01-01T00:00:00+00:00")
        self.assertEqual(snapshot.snapshot_id, compute_snapshot_id([obs.id]))
        self.assertEqual(snapshot.model_version, RUNTIME_MODEL_VERSION)

    def test_02_non_observation_member_rejected(self):
        with self.assertRaises(TypeError):
            RuntimeSnapshot(snapshot_id="snap_x", captured_at="2026-01-01T00:00:00+00:00", observations=("not an observation",))

    def test_03_empty_captured_at_rejected(self):
        with self.assertRaises(ValueError):
            RuntimeSnapshot(snapshot_id="snap_x", captured_at="", observations=())

    def test_04_observations_by_endpoint_groups_correctly(self):
        obs_a = _valid_observation(id="runtime_a", endpoint="a:443")
        obs_b = _valid_observation(id="runtime_b", endpoint="b:443")
        snapshot = RuntimeSnapshot(snapshot_id="snap_x", captured_at="2026-01-01T00:00:00+00:00", observations=(obs_a, obs_b))
        grouped = snapshot.observations_by_endpoint()
        self.assertEqual(set(grouped.keys()), {"a:443", "b:443"})
        self.assertEqual(grouped["a:443"], (obs_a,))

    def test_05_immutability(self):
        snapshot = RuntimeSnapshot.create([_valid_observation()], captured_at="2026-01-01T00:00:00+00:00")
        with self.assertRaises(FrozenInstanceError):
            snapshot.captured_at = "2027-01-01T00:00:00+00:00"

    def test_06_json_round_trip(self):
        original = RuntimeSnapshot.create([_valid_observation()], captured_at="2026-01-01T00:00:00+00:00")
        recovered = RuntimeSnapshot.from_json(original.to_json())
        self.assertEqual(recovered, original)


class TestRuntimeComparisonResultContract(unittest.TestCase):

    def test_01_valid_construction(self):
        result = RuntimeComparisonResult(
            finding_id="crypto_1", observation_id="runtime_1", outcome="CORROBORATED",
            explanation="matched", matched_algorithms=("RSA",),
        )
        self.assertEqual(result.outcome, "CORROBORATED")
        self.assertEqual(result.model_version, RUNTIME_MODEL_VERSION)

    def test_02_must_reference_at_least_one_id(self):
        with self.assertRaises(ValueError):
            RuntimeComparisonResult(finding_id=None, observation_id=None, outcome="NO_RUNTIME_COVERAGE", explanation="x")

    def test_03_invalid_outcome_rejected(self):
        with self.assertRaises(ValueError):
            RuntimeComparisonResult(finding_id="crypto_1", observation_id=None, outcome="NOT_A_REAL_OUTCOME", explanation="x")

    def test_04_empty_explanation_rejected(self):
        with self.assertRaises(ValueError):
            RuntimeComparisonResult(finding_id="crypto_1", observation_id=None, outcome="NO_RUNTIME_COVERAGE", explanation="")

    def test_05_json_round_trip(self):
        original = RuntimeComparisonResult(
            finding_id="crypto_1", observation_id="runtime_1", outcome="CORROBORATED",
            explanation="matched", matched_algorithms=("RSA", "AES"),
        )
        recovered = RuntimeComparisonResult.from_json(original.to_json())
        self.assertEqual(recovered, original)


class TestComparisonReportContract(unittest.TestCase):

    def test_01_non_result_member_rejected(self):
        with self.assertRaises(TypeError):
            ComparisonReport(repository="repo", snapshot_id=None, results=("not a result",), generated_at="2026-01-01T00:00:00+00:00")

    def test_02_empty_repository_rejected(self):
        with self.assertRaises(ValueError):
            ComparisonReport(repository="", snapshot_id=None, results=(), generated_at="2026-01-01T00:00:00+00:00")

    def test_03_outcomes_by_type_includes_every_outcome_key_even_when_empty(self):
        report = ComparisonReport(repository="repo", snapshot_id=None, results=(), generated_at="2026-01-01T00:00:00+00:00")
        grouped = report.outcomes_by_type()
        self.assertEqual(set(grouped.keys()), ALLOWED_COMPARISON_OUTCOMES)
        self.assertTrue(all(v == () for v in grouped.values()))

    def test_04_json_round_trip(self):
        result = RuntimeComparisonResult(finding_id="crypto_1", observation_id=None, outcome="NO_RUNTIME_COVERAGE", explanation="x")
        original = ComparisonReport(repository="repo", snapshot_id="snap_1", results=(result,), generated_at="2026-01-01T00:00:00+00:00")
        recovered = ComparisonReport.from_json(original.to_json())
        self.assertEqual(recovered, original)


class TestDriftEventContract(unittest.TestCase):

    def test_01_valid_construction_via_create(self):
        event = DriftEvent.create(
            endpoint="host:443", drift_type="CERTIFICATE_CHANGED", before_snapshot_id="snap_1",
            after_snapshot_id="snap_2", before_value="fp_old", after_value="fp_new",
            changed_fields=("CERTIFICATE",), detected_at="2026-01-01T00:00:00+00:00", explanation="cert changed",
        )
        expected_id = compute_drift_event_id("host:443", "CERTIFICATE_CHANGED", "snap_1", "snap_2")
        self.assertEqual(event.id, expected_id)

    def test_02_must_reference_at_least_one_snapshot_id(self):
        with self.assertRaises(ValueError):
            DriftEvent(
                id="drift_x", endpoint="host:443", drift_type="ENDPOINT_APPEARED",
                before_snapshot_id=None, after_snapshot_id=None, before_value=None, after_value="host:443",
                explanation="x", detected_at="2026-01-01T00:00:00+00:00",
            )

    def test_03_invalid_drift_type_rejected(self):
        with self.assertRaises(ValueError):
            DriftEvent(
                id="drift_x", endpoint="host:443", drift_type="NOT_A_REAL_DRIFT_TYPE",
                before_snapshot_id="snap_1", after_snapshot_id=None, before_value="x", after_value=None,
                explanation="x", detected_at="2026-01-01T00:00:00+00:00",
            )

    def test_04_invalid_changed_fields_entry_rejected(self):
        with self.assertRaises(ValueError):
            DriftEvent(
                id="drift_x", endpoint="host:443", drift_type="CERTIFICATE_CHANGED",
                before_snapshot_id="snap_1", after_snapshot_id="snap_2", before_value="fp1", after_value="fp2",
                changed_fields=("NOT_A_REAL_FIELD",), explanation="x", detected_at="2026-01-01T00:00:00+00:00",
            )

    def test_05_json_round_trip(self):
        original = DriftEvent.create(
            endpoint="host:443", drift_type="TLS_VERSION_CHANGED", before_snapshot_id="snap_1",
            after_snapshot_id="snap_2", before_value="TLSv1.2", after_value="TLSv1.3",
            changed_fields=("TLS_VERSION",), detected_at="2026-01-01T00:00:00+00:00", explanation="version changed",
        )
        recovered = DriftEvent.from_json(original.to_json())
        self.assertEqual(recovered, original)


class TestDriftReportContract(unittest.TestCase):

    def test_01_non_event_member_rejected(self):
        with self.assertRaises(TypeError):
            DriftReport(
                endpoint_scope=("host:443",), before_snapshot_id="snap_1", after_snapshot_id="snap_2",
                events=("not an event",), generated_at="2026-01-01T00:00:00+00:00",
            )

    def test_02_has_drift_false_with_no_events(self):
        report = DriftReport(
            endpoint_scope=("host:443",), before_snapshot_id="snap_1", after_snapshot_id="snap_2",
            events=(), generated_at="2026-01-01T00:00:00+00:00",
        )
        self.assertFalse(report.has_drift)

    def test_03_has_drift_true_with_at_least_one_event(self):
        event = DriftEvent.create(
            endpoint="host:443", drift_type="CERTIFICATE_CHANGED", before_snapshot_id="snap_1",
            after_snapshot_id="snap_2", before_value="fp1", after_value="fp2",
            changed_fields=("CERTIFICATE",), detected_at="2026-01-01T00:00:00+00:00", explanation="x",
        )
        report = DriftReport(
            endpoint_scope=("host:443",), before_snapshot_id="snap_1", after_snapshot_id="snap_2",
            events=(event,), generated_at="2026-01-01T00:00:00+00:00",
        )
        self.assertTrue(report.has_drift)

    def test_04_json_round_trip(self):
        original = DriftReport(
            endpoint_scope=("host:443",), before_snapshot_id="snap_1", after_snapshot_id="snap_2",
            events=(), generated_at="2026-01-01T00:00:00+00:00",
        )
        recovered = DriftReport.from_json(original.to_json())
        self.assertEqual(recovered, original)


class TestRuntimeContractEnums(unittest.TestCase):
    """Every enum's ALLOWED_* frozenset must exactly match its members' values."""

    def test_01_tls_observation_field_values(self):
        expected = {"TLS_VERSION", "CIPHER_SUITE", "CERTIFICATE", "KEY_TYPE", "SIGNATURE_ALGORITHM"}
        self.assertEqual(ALLOWED_TLS_OBSERVATION_FIELDS, expected)
        self.assertEqual(TLSObservationField.TLS_VERSION.value, "TLS_VERSION")

    def test_02_key_type_values(self):
        self.assertEqual(ALLOWED_KEY_TYPES, {"RSA", "EC", "DSA", "UNKNOWN"})
        self.assertEqual(KeyType.EC.value, "EC")

    def test_03_comparison_outcome_values(self):
        expected = {
            "CORROBORATED", "STATIC_ONLY_UNVERIFIED", "RUNTIME_ONLY_UNMAPPED",
            "NO_RUNTIME_COVERAGE", "OUT_OF_RUNTIME_SCOPE",
        }
        self.assertEqual(ALLOWED_COMPARISON_OUTCOMES, expected)
        self.assertEqual(ComparisonOutcome.CORROBORATED.value, "CORROBORATED")

    def test_04_drift_type_values(self):
        expected = {
            "ALGORITHM_CHANGED", "KEY_TYPE_CHANGED", "CERTIFICATE_CHANGED",
            "TLS_VERSION_CHANGED", "CIPHER_SUITE_CHANGED", "ENDPOINT_APPEARED", "ENDPOINT_DISAPPEARED",
        }
        self.assertEqual(ALLOWED_DRIFT_TYPES, expected)
        self.assertEqual(DriftType.ENDPOINT_APPEARED.value, "ENDPOINT_APPEARED")

    def test_05_model_version_constant(self):
        self.assertEqual(RUNTIME_MODEL_VERSION, "ECDAT_RUNTIME_V1")


if __name__ == "__main__":
    unittest.main()
