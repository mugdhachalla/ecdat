"""
Unit tests for DriftEngine: snapshot-to-snapshot comparison.

Pure dataclass-level -- no network, no filesystem. Does NOT test the
SnapshotStore's file persistence.
"""

import unittest

from analysis.intelligence.contracts.runtime_contract import DriftType, RuntimeObservation, RuntimeSnapshot
from analysis.intelligence.runtime.drift.engine import DriftEngine


def _observation(endpoint, tls_version, cipher_suite, derived_algorithms, key_type, fingerprint):
    return RuntimeObservation.create(
        endpoint=endpoint, tls_version=tls_version, cipher_suite=cipher_suite,
        cert_fields={"fingerprint": fingerprint, "key_type": key_type},
        derived_algorithms=derived_algorithms, unavailable_fields=(),
        observed_at="2026-01-01T00:00:00+00:00", observer_name="test",
    )


def _snapshot(observations, captured_at="2026-01-01T00:00:00+00:00"):
    return RuntimeSnapshot.create(observations, captured_at=captured_at)


class TestDriftEngineNoChange(unittest.TestCase):
    """Identical snapshots must never produce a false positive."""

    def test_identical_snapshots_have_no_drift(self):
        obs = _observation("host:443", "TLSv1.2", "ECDHE-RSA-AES256-GCM-SHA384", ("AES", "RSA"), "RSA", "fp1")
        before = _snapshot([obs], captured_at="2026-01-01T00:00:00+00:00")
        after = _snapshot([obs], captured_at="2026-02-01T00:00:00+00:00")

        report = DriftEngine().diff(before, after)

        self.assertFalse(report.has_drift)
        self.assertEqual(report.events, ())


class TestDriftEngineFieldChanges(unittest.TestCase):
    """Each field-level DriftType, tested in isolation."""

    def setUp(self):
        self.engine = DriftEngine(clock=lambda: "2026-03-01T00:00:00+00:00")

    def _diff_single_field_change(self, before_obs, after_obs):
        before = _snapshot([before_obs])
        after = _snapshot([after_obs])
        return self.engine.diff(before, after)

    def test_tls_version_change_is_detected_in_isolation(self):
        before_obs = _observation("host:443", "TLSv1.2", "SAME-CIPHER", ("AES",), "RSA", "fp1")
        after_obs = _observation("host:443", "TLSv1.3", "SAME-CIPHER", ("AES",), "RSA", "fp1")
        report = self._diff_single_field_change(before_obs, after_obs)
        types = {e.drift_type for e in report.events}
        self.assertEqual(types, {DriftType.TLS_VERSION_CHANGED.value})
        event = report.events[0]
        self.assertEqual(event.before_value, "TLSv1.2")
        self.assertEqual(event.after_value, "TLSv1.3")

    def test_cipher_suite_change_is_detected_in_isolation(self):
        before_obs = _observation("host:443", "TLSv1.2", "CIPHER-A", ("AES",), "RSA", "fp1")
        after_obs = _observation("host:443", "TLSv1.2", "CIPHER-B", ("AES",), "RSA", "fp1")
        report = self._diff_single_field_change(before_obs, after_obs)
        types = {e.drift_type for e in report.events}
        self.assertEqual(types, {DriftType.CIPHER_SUITE_CHANGED.value})

    def test_algorithm_change_is_detected_in_isolation(self):
        before_obs = _observation("host:443", "TLSv1.2", "SAME-CIPHER", ("RSA", "AES"), "RSA", "fp1")
        after_obs = _observation("host:443", "TLSv1.2", "SAME-CIPHER", ("ECDSA", "AES"), "RSA", "fp1")
        report = self._diff_single_field_change(before_obs, after_obs)
        types = {e.drift_type for e in report.events}
        self.assertEqual(types, {DriftType.ALGORITHM_CHANGED.value})

    def test_key_type_change_is_detected_in_isolation(self):
        before_obs = _observation("host:443", "TLSv1.2", "SAME-CIPHER", ("AES",), "RSA", "fp1")
        after_obs = _observation("host:443", "TLSv1.2", "SAME-CIPHER", ("AES",), "EC", "fp1")
        report = self._diff_single_field_change(before_obs, after_obs)
        types = {e.drift_type for e in report.events}
        self.assertEqual(types, {DriftType.KEY_TYPE_CHANGED.value})

    def test_certificate_change_is_detected_in_isolation(self):
        before_obs = _observation("host:443", "TLSv1.2", "SAME-CIPHER", ("AES",), "RSA", "fp_old")
        after_obs = _observation("host:443", "TLSv1.2", "SAME-CIPHER", ("AES",), "RSA", "fp_new")
        report = self._diff_single_field_change(before_obs, after_obs)
        types = {e.drift_type for e in report.events}
        self.assertEqual(types, {DriftType.CERTIFICATE_CHANGED.value})
        event = report.events[0]
        self.assertEqual(event.before_value, "fp_old")
        self.assertEqual(event.after_value, "fp_new")

    def test_all_fields_changing_produces_all_five_field_level_events(self):
        before_obs = _observation("host:443", "TLSv1.2", "ECDHE-RSA-AES256-GCM-SHA384", ("AES", "ECDH", "RSA"), "RSA", "fp1")
        after_obs = _observation("host:443", "TLSv1.3", "TLS_AES_256_GCM_SHA384", ("AES",), "EC", "fp2")
        report = self._diff_single_field_change(before_obs, after_obs)
        types = {e.drift_type for e in report.events}
        self.assertEqual(types, {
            DriftType.TLS_VERSION_CHANGED.value,
            DriftType.CIPHER_SUITE_CHANGED.value,
            DriftType.ALGORITHM_CHANGED.value,
            DriftType.KEY_TYPE_CHANGED.value,
            DriftType.CERTIFICATE_CHANGED.value,
        })


class TestDriftEngineEndpointPresence(unittest.TestCase):
    """An endpoint missing from one snapshot -- never phrased as removed/added."""

    def setUp(self):
        self.engine = DriftEngine(clock=lambda: "2026-03-01T00:00:00+00:00")

    def test_endpoint_only_in_before_is_disappeared(self):
        before_obs = _observation("gone:443", "TLSv1.2", "X", (), None, None)
        before = _snapshot([before_obs])
        after = _snapshot([])

        report = self.engine.diff(before, after)

        self.assertEqual(len(report.events), 1)
        self.assertEqual(report.events[0].drift_type, DriftType.ENDPOINT_DISAPPEARED.value)
        self.assertEqual(report.events[0].endpoint, "gone:443")
        self.assertIn("not reachable", report.events[0].explanation)

    def test_endpoint_only_in_after_is_appeared(self):
        after_obs = _observation("new:443", "TLSv1.2", "X", (), None, None)
        before = _snapshot([])
        after = _snapshot([after_obs])

        report = self.engine.diff(before, after)

        self.assertEqual(len(report.events), 1)
        self.assertEqual(report.events[0].drift_type, DriftType.ENDPOINT_APPEARED.value)
        self.assertEqual(report.events[0].endpoint, "new:443")

    def test_endpoint_scope_covers_the_union_of_both_snapshots(self):
        before_obs = _observation("a:443", "TLSv1.2", "X", (), None, None)
        after_obs = _observation("b:443", "TLSv1.2", "X", (), None, None)
        report = self.engine.diff(_snapshot([before_obs]), _snapshot([after_obs]))
        self.assertEqual(set(report.endpoint_scope), {"a:443", "b:443"})


class TestDriftEngineMultiEndpoint(unittest.TestCase):
    """Multiple endpoints in one snapshot pair are diffed independently."""

    def test_only_the_changed_endpoint_produces_events(self):
        engine = DriftEngine(clock=lambda: "2026-03-01T00:00:00+00:00")
        stable_before = _observation("stable:443", "TLSv1.2", "X", ("AES",), "RSA", "fp_stable")
        stable_after = _observation("stable:443", "TLSv1.2", "X", ("AES",), "RSA", "fp_stable")
        changed_before = _observation("changed:443", "TLSv1.2", "X", ("AES",), "RSA", "fp_old")
        changed_after = _observation("changed:443", "TLSv1.2", "X", ("AES",), "RSA", "fp_new")

        before = _snapshot([stable_before, changed_before])
        after = _snapshot([stable_after, changed_after])

        report = engine.diff(before, after)

        self.assertEqual(len(report.events), 1)
        self.assertEqual(report.events[0].endpoint, "changed:443")
        self.assertEqual(report.events[0].drift_type, DriftType.CERTIFICATE_CHANGED.value)


if __name__ == "__main__":
    unittest.main()
