"""
Unit tests for ComparisonEngine: the static-vs-runtime verdict logic.

Pure dataclass-level -- no network, no filesystem, no Discovery calls.
Does NOT test the TLS observer or Discovery scanning themselves.
"""

import unittest

from analysis.normalization.findings import CryptoFinding
from analysis.intelligence.contracts.runtime_contract import ComparisonOutcome, RuntimeObservation
from analysis.intelligence.runtime.comparison.engine import ComparisonEngine
from analysis.intelligence.runtime.policies.observability_policy import RuntimeObservabilityPolicy


def _finding(algorithm, operation, purpose, line=1, finding_id=None):
    return CryptoFinding.create(
        asset="test-asset", algorithm=algorithm, operation=operation, file_path="app.py",
        line=line, purpose=purpose, finding_id=finding_id,
    )


def _observation(endpoint, derived_algorithms, obs_id):
    return RuntimeObservation(
        id=obs_id, endpoint=endpoint, tls_version="TLSv1.2", cipher_suite="TEST-CIPHER",
        certificate_subject=None, certificate_issuer=None, certificate_fingerprint=None,
        certificate_not_before=None, certificate_not_after=None, key_type=None, key_size=None,
        signature_algorithm=None, derived_algorithms=derived_algorithms, unavailable_fields=(),
        observed_at="2026-01-01T00:00:00+00:00", observer_name="test",
    )


class TestComparisonEngineOutcomes(unittest.TestCase):
    """Each of the five ComparisonOutcomes, exercised independently."""

    def setUp(self):
        self.engine = ComparisonEngine(clock=lambda: "2026-01-01T00:00:00+00:00")

    def test_in_scope_finding_with_zero_observations_is_no_runtime_coverage(self):
        finding = _finding("RSA", "SIGN", "AUTHENTICATION")
        report = self.engine.compare([finding], [], repository="test-repo")
        self.assertEqual(len(report.results), 1)
        self.assertEqual(report.results[0].outcome, ComparisonOutcome.NO_RUNTIME_COVERAGE.value)
        self.assertIsNone(report.results[0].observation_id)

    def test_out_of_scope_finding_is_out_of_runtime_scope_even_with_observations(self):
        finding = _finding("DES", "ENCRYPT", "ENCRYPTION")
        obs = _observation("host:443", ("AES", "RSA"), "obs_1")
        report = self.engine.compare([finding], [obs], repository="test-repo")
        self.assertEqual(report.results[0].outcome, ComparisonOutcome.OUT_OF_RUNTIME_SCOPE.value)

    def test_matching_algorithm_is_corroborated(self):
        finding = _finding("RSA", "SIGN", "AUTHENTICATION")
        obs = _observation("host:443", ("AES", "ECDH", "RSA"), "obs_1")
        report = self.engine.compare([finding], [obs], repository="test-repo")
        result = report.results[0]
        self.assertEqual(result.outcome, ComparisonOutcome.CORROBORATED.value)
        self.assertEqual(result.observation_id, "obs_1")
        self.assertEqual(result.matched_algorithms, ("RSA",))

    def test_in_scope_no_matching_algorithm_is_static_only_unverified(self):
        finding = _finding("ECDSA", "SIGN", "AUTHENTICATION")
        obs = _observation("host:443", ("AES", "RSA"), "obs_1")  # RSA, not ECDSA
        report = self.engine.compare([finding], [obs], repository="test-repo")
        self.assertEqual(report.results[0].outcome, ComparisonOutcome.STATIC_ONLY_UNVERIFIED.value)

    def test_observation_with_no_matching_finding_is_runtime_only_unmapped(self):
        obs = _observation("host:443", ("AES", "RSA"), "obs_1")
        report = self.engine.compare([], [obs], repository="test-repo")
        self.assertEqual(len(report.results), 1)
        self.assertEqual(report.results[0].outcome, ComparisonOutcome.RUNTIME_ONLY_UNMAPPED.value)
        self.assertEqual(report.results[0].observation_id, "obs_1")
        self.assertIsNone(report.results[0].finding_id)

    def test_observation_with_empty_derived_algorithms_is_never_reported_as_unmapped(self):
        # A failed-handshake observation (derived_algorithms=()) carries no
        # algorithm signal -- it must not be reported as RUNTIME_ONLY_UNMAPPED.
        obs = _observation("host:443", (), "obs_1")
        report = self.engine.compare([], [obs], repository="test-repo")
        self.assertEqual(len(report.results), 0)


class TestComparisonEngineMultipleInputs(unittest.TestCase):
    """Findings and observations are evaluated independently, not consumed pairwise."""

    def setUp(self):
        self.engine = ComparisonEngine(clock=lambda: "2026-01-01T00:00:00+00:00")

    def test_one_observation_can_corroborate_multiple_findings(self):
        # A single TLS handshake's cipher suite carries both the cert's auth
        # algorithm and the record cipher -- both findings should corroborate.
        rsa_finding = _finding("RSA", "SIGN", "AUTHENTICATION", line=1)
        aes_finding = _finding("AES", "ENCRYPT", "ENCRYPTION", line=2)
        obs = _observation("host:443", ("AES", "ECDH", "RSA"), "obs_1")

        report = self.engine.compare([rsa_finding, aes_finding], [obs], repository="test-repo")

        outcomes = {r.finding_id: r.outcome for r in report.results}
        self.assertEqual(outcomes[rsa_finding.id], ComparisonOutcome.CORROBORATED.value)
        self.assertEqual(outcomes[aes_finding.id], ComparisonOutcome.CORROBORATED.value)

    def test_mixed_scope_and_coverage_produces_independent_verdicts(self):
        rsa_finding = _finding("RSA", "SIGN", "AUTHENTICATION", line=1)
        des_finding = _finding("DES", "ENCRYPT", "ENCRYPTION", line=2)
        ecdsa_finding = _finding("ECDSA", "SIGN", "AUTHENTICATION", line=3)
        obs = _observation("host:443", ("AES", "RSA"), "obs_1")

        report = self.engine.compare(
            [rsa_finding, des_finding, ecdsa_finding], [obs], repository="test-repo"
        )
        outcomes = {r.finding_id: r.outcome for r in report.results}
        self.assertEqual(outcomes[rsa_finding.id], ComparisonOutcome.CORROBORATED.value)
        self.assertEqual(outcomes[des_finding.id], ComparisonOutcome.OUT_OF_RUNTIME_SCOPE.value)
        self.assertEqual(outcomes[ecdsa_finding.id], ComparisonOutcome.STATIC_ONLY_UNVERIFIED.value)


class TestComparisonEngineReportMetadata(unittest.TestCase):
    """The ComparisonReport wrapper itself: repository, snapshot_id, clock injection."""

    def test_report_carries_repository_and_snapshot_id(self):
        engine = ComparisonEngine(clock=lambda: "2026-06-01T00:00:00+00:00")
        report = engine.compare([], [], repository="demo_scenarios/shadow_crypto", snapshot_id="snap_abc123")
        self.assertEqual(report.repository, "demo_scenarios/shadow_crypto")
        self.assertEqual(report.snapshot_id, "snap_abc123")
        self.assertEqual(report.generated_at, "2026-06-01T00:00:00+00:00")

    def test_outcomes_by_type_groups_every_outcome_key(self):
        engine = ComparisonEngine(clock=lambda: "2026-01-01T00:00:00+00:00")
        finding = _finding("RSA", "SIGN", "AUTHENTICATION")
        report = engine.compare([finding], [], repository="test-repo")
        grouped = report.outcomes_by_type()
        self.assertEqual(len(grouped[ComparisonOutcome.NO_RUNTIME_COVERAGE.value]), 1)
        self.assertEqual(len(grouped[ComparisonOutcome.CORROBORATED.value]), 0)


class TestComparisonEngineCustomPolicy(unittest.TestCase):
    """The observability policy is injectable, not hardcoded."""

    def test_custom_policy_can_broaden_scope(self):
        custom_policy = RuntimeObservabilityPolicy(in_scope=frozenset({("DES", "ENCRYPT", "ENCRYPTION")}))
        engine = ComparisonEngine(policy=custom_policy, clock=lambda: "2026-01-01T00:00:00+00:00")
        des_finding = _finding("DES", "ENCRYPT", "ENCRYPTION")
        report = engine.compare([des_finding], [], repository="test-repo")
        # With the custom policy, DES is now in scope -- so absent observations
        # means NO_RUNTIME_COVERAGE, not OUT_OF_RUNTIME_SCOPE.
        self.assertEqual(report.results[0].outcome, ComparisonOutcome.NO_RUNTIME_COVERAGE.value)


if __name__ == "__main__":
    unittest.main()
