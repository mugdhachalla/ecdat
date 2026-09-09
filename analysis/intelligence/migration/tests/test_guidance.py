"""
Unit tests for DeterministicMigrationStrategy and mapping policies.
"""

from dataclasses import dataclass
from typing import Optional, Tuple
import unittest

from analysis.intelligence.migration.guidance import DeterministicMigrationStrategy
from analysis.intelligence.migration.models import (
    GuidanceType,
    MigrationPriority,
    MigrationStrategy,
)
from analysis.intelligence.migration.pipeline import MigrationPipeline


# Lightweight mock objects for duck-typed upstream inputs
@dataclass
class MockFinding:
    id: str = "crypto_1"
    algorithm: str = "RSA"
    variant: Optional[str] = "2048"
    operation: str = "SIGN"
    purpose: str = "AUTHENTICATION"
    file: str = "auth/service.py"
    line: int = 10


@dataclass
class MockConfidence:
    finding_id: str = "crypto_1"
    confidence_score: float = 0.95
    classification: str = "CONFIRMED"


@dataclass
class MockRisk:
    finding_id: str = "crypto_1"
    overall_risk_classification: str = "HIGH"
    assessment_state: str = "ASSESSED"
    confidence_score: float = 0.95
    confidence_classification: str = "CONFIRMED"
    contextual_priority_score: float = 0.8


@dataclass
class MockPQC:
    finding_id: str = "crypto_1"
    input_algorithm: str = "RSA"
    input_variant: Optional[str] = "2048"
    input_operation: str = "SIGN"
    recommended_action: str = "MIGRATE_TO_PQC"
    primary_candidate: Optional[str] = "ML-DSA"
    alternate_candidates: Tuple[str, ...] = ("SLH-DSA",)
    migration_strategy: str = "DIRECT_REPLACEMENT"
    migration_priority: str = "HIGH"
    risk_assessment_state: str = "ASSESSED"
    confidence_score: float = 0.95
    confidence_classification: str = "CONFIRMED"
    requires_manual_review: bool = False
    unknown_factors: Tuple[str, ...] = ()


class TestMigrationGuidanceMapping(unittest.TestCase):
    """Test policy mappings across all algorithm and operation combinations."""

    def setUp(self):
        self.strategy = DeterministicMigrationStrategy()

    def test_01_rsa_sign_maps_to_direct_pqc(self):
        finding = MockFinding(algorithm="RSA", operation="SIGN")
        pqc = MockPQC(input_algorithm="RSA", input_operation="SIGN", primary_candidate="ML-DSA")
        guidance = self.strategy.generate_guidance(finding, MockConfidence(), MockRisk(), pqc)

        self.assertEqual(guidance.guidance_type, GuidanceType.DIRECT_PQC_MIGRATION.value)
        self.assertEqual(guidance.recommended_target, "ML-DSA")
        self.assertEqual(guidance.migration_strategy, MigrationStrategy.DIRECT_REPLACEMENT.value)
        self.assertEqual(guidance.alternate_targets, ("SLH-DSA",))

    def test_02_rsa_encrypt_maps_to_hybrid(self):
        finding = MockFinding(algorithm="RSA", operation="ENCRYPT")
        pqc = MockPQC(
            input_algorithm="RSA",
            input_operation="ENCRYPT",
            primary_candidate="ML-KEM",
            migration_strategy="HYBRID",
            alternate_candidates=(),
        )
        guidance = self.strategy.generate_guidance(finding, MockConfidence(), MockRisk(), pqc)

        self.assertEqual(guidance.guidance_type, GuidanceType.HYBRID_TRANSITION.value)
        self.assertEqual(guidance.recommended_target, "ML-KEM")
        self.assertEqual(guidance.migration_strategy, MigrationStrategy.HYBRID.value)

    def test_03_rsa_key_generation_ambiguity(self):
        finding = MockFinding(algorithm="RSA", operation="KEY_GENERATION")
        pqc = MockPQC(
            input_algorithm="RSA",
            input_operation="KEY_GENERATION",
            recommended_action="MANUAL_REVIEW_AMBIGUOUS_ROLE",
            primary_candidate=None,
            alternate_candidates=("ML-KEM", "ML-DSA"),
            migration_strategy="NOT_APPLICABLE",
            requires_manual_review=True,
        )
        guidance = self.strategy.generate_guidance(finding, MockConfidence(), MockRisk(), pqc)

        self.assertEqual(guidance.guidance_type, GuidanceType.MANUAL_REVIEW.value)
        self.assertIsNone(guidance.recommended_target)
        self.assertEqual(guidance.alternate_targets, ("ML-KEM", "ML-DSA"))
        self.assertTrue(guidance.manual_review_required)
        self.assertIn("cryptographic_role", guidance.unknown_factors)

    def test_04_ecdsa_sign_verify_keygen(self):
        for op in ("SIGN", "VERIFY", "KEY_GENERATION"):
            finding = MockFinding(algorithm="ECDSA", operation=op)
            pqc = MockPQC(input_algorithm="ECDSA", input_operation=op, primary_candidate="ML-DSA")
            guidance = self.strategy.generate_guidance(finding, MockConfidence(), MockRisk(), pqc)

            self.assertEqual(guidance.guidance_type, GuidanceType.DIRECT_PQC_MIGRATION.value)
            self.assertEqual(guidance.recommended_target, "ML-DSA")

    def test_05_ecdh_agreement_keygen(self):
        for op in ("KEY_AGREEMENT", "KEY_GENERATION"):
            finding = MockFinding(algorithm="ECDH", operation=op)
            pqc = MockPQC(input_algorithm="ECDH", input_operation=op, primary_candidate="ML-KEM", migration_strategy="HYBRID")
            guidance = self.strategy.generate_guidance(finding, MockConfidence(), MockRisk(), pqc)

            self.assertEqual(guidance.guidance_type, GuidanceType.HYBRID_TRANSITION.value)
            self.assertEqual(guidance.recommended_target, "ML-KEM")
            self.assertEqual(guidance.migration_strategy, MigrationStrategy.HYBRID.value)

    def test_06_aes_256_no_action(self):
        finding = MockFinding(algorithm="AES", variant="256", operation="ENCRYPT")
        pqc = MockPQC(
            input_algorithm="AES",
            input_variant="256",
            input_operation="ENCRYPT",
            recommended_action="NO_PQC_MIGRATION_REQUIRED",
            primary_candidate=None,
            alternate_candidates=(),
            migration_strategy="NOT_APPLICABLE",
            migration_priority="NOT_APPLICABLE",
        )
        guidance = self.strategy.generate_guidance(finding, MockConfidence(), MockRisk(), pqc)

        self.assertEqual(guidance.guidance_type, GuidanceType.NO_ACTION.value)
        self.assertIsNone(guidance.recommended_target)
        self.assertEqual(guidance.migration_strategy, MigrationStrategy.NOT_APPLICABLE.value)

    def test_07_aes_128_symmetric_key_review(self):
        finding = MockFinding(algorithm="AES", variant="128", operation="ENCRYPT")
        pqc = MockPQC(
            input_algorithm="AES",
            input_variant="128",
            input_operation="ENCRYPT",
            recommended_action="SYMMETRIC_KEY_LENGTH_REVIEW",
            primary_candidate=None,
            alternate_candidates=(),
            migration_strategy="NOT_APPLICABLE",
            migration_priority="NOT_APPLICABLE",
        )
        guidance = self.strategy.generate_guidance(finding, MockConfidence(), MockRisk(), pqc)

        self.assertEqual(guidance.guidance_type, GuidanceType.SYMMETRIC_KEY_REVIEW.value)
        self.assertIsNone(guidance.recommended_target)
        self.assertEqual(guidance.migration_strategy, MigrationStrategy.NOT_APPLICABLE.value)

    def test_08_classical_remediation_does_not_invent_replacement(self):
        for algo in ("MD5", "SHA1", "DES", "TripleDES"):
            finding = MockFinding(algorithm=algo, operation="HASH" if "SHA" in algo or algo == "MD5" else "ENCRYPT")
            pqc = MockPQC(
                input_algorithm=algo,
                recommended_action="NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY",
                primary_candidate=None,
                alternate_candidates=(),
                migration_strategy="NOT_APPLICABLE",
                migration_priority="NOT_APPLICABLE",
            )
            guidance = self.strategy.generate_guidance(finding, MockConfidence(), MockRisk(), pqc)

            self.assertEqual(guidance.guidance_type, GuidanceType.CLASSICAL_REMEDIATION.value)
            self.assertIsNone(guidance.recommended_target)
            self.assertEqual(guidance.migration_strategy, MigrationStrategy.NOT_APPLICABLE.value)

    def test_09_unknown_algorithm_and_operation(self):
        # Unknown algorithm
        finding_algo = MockFinding(algorithm="UNKNOWN", operation="SIGN")
        pqc_algo = MockPQC(input_algorithm="UNKNOWN", recommended_action="UNKNOWN_ALGORITHM", primary_candidate=None)
        guidance_algo = self.strategy.generate_guidance(finding_algo, MockConfidence(), MockRisk(), pqc_algo)
        self.assertEqual(guidance_algo.guidance_type, GuidanceType.MANUAL_REVIEW.value)
        self.assertIsNone(guidance_algo.recommended_target)
        self.assertTrue(guidance_algo.manual_review_required)

        # Unknown operation
        finding_op = MockFinding(algorithm="RSA", operation="UNKNOWN")
        pqc_op = MockPQC(input_algorithm="RSA", input_operation="UNKNOWN", recommended_action="UNKNOWN_OPERATION", primary_candidate=None)
        guidance_op = self.strategy.generate_guidance(finding_op, MockConfidence(), MockRisk(), pqc_op)
        self.assertEqual(guidance_op.guidance_type, GuidanceType.MANUAL_REVIEW.value)
        self.assertIsNone(guidance_op.recommended_target)
        self.assertTrue(guidance_op.manual_review_required)

    def test_10_unsupported_combination(self):
        finding = MockFinding(algorithm="RSA", operation="HASH")
        pqc = MockPQC(input_algorithm="RSA", input_operation="HASH", recommended_action="UNSUPPORTED_COMBINATION", primary_candidate=None)
        guidance = self.strategy.generate_guidance(finding, MockConfidence(), MockRisk(), pqc)
        self.assertEqual(guidance.guidance_type, GuidanceType.UNSUPPORTED.value)
        self.assertIsNone(guidance.recommended_target)
        self.assertTrue(guidance.manual_review_required)

    def test_11_aes_unspecified_variant_none(self):
        """AES with variant=None maps to SYMMETRIC_KEY_REVIEW with target None."""
        finding = MockFinding(algorithm="AES", variant=None, operation="ENCRYPT")
        pqc = MockPQC(
            input_algorithm="AES",
            input_variant=None,
            input_operation="ENCRYPT",
            recommended_action="SYMMETRIC_KEY_LENGTH_REVIEW",
            primary_candidate=None,
            alternate_candidates=(),
            migration_strategy="NOT_APPLICABLE",
            migration_priority="LOW",
        )
        guidance = self.strategy.generate_guidance(finding, MockConfidence(), MockRisk(), pqc)

        self.assertEqual(guidance.guidance_type, GuidanceType.SYMMETRIC_KEY_REVIEW.value)
        self.assertIsNone(guidance.recommended_target)
        self.assertEqual(guidance.migration_strategy, MigrationStrategy.NOT_APPLICABLE.value)

    def test_12_aes_unspecified_variant_empty_string(self):
        """AES with variant='' maps to SYMMETRIC_KEY_REVIEW with target None."""
        finding = MockFinding(algorithm="AES", variant="", operation="ENCRYPT")
        pqc = MockPQC(
            input_algorithm="AES",
            input_variant="",
            input_operation="ENCRYPT",
            recommended_action="SYMMETRIC_KEY_LENGTH_REVIEW",
            primary_candidate=None,
            alternate_candidates=(),
            migration_strategy="NOT_APPLICABLE",
            migration_priority="LOW",
        )
        guidance = self.strategy.generate_guidance(finding, MockConfidence(), MockRisk(), pqc)

        self.assertEqual(guidance.guidance_type, GuidanceType.SYMMETRIC_KEY_REVIEW.value)
        self.assertIsNone(guidance.recommended_target)
        self.assertEqual(guidance.migration_strategy, MigrationStrategy.NOT_APPLICABLE.value)


class TestAlternateCandidatePreservation(unittest.TestCase):
    """Test preservation of alternate candidates without sorting, deduplication, or reinterpretation."""

    def setUp(self):
        self.strategy = DeterministicMigrationStrategy()

    def test_01_empty_alternate_candidates(self):
        finding = MockFinding(algorithm="RSA", operation="SIGN")
        pqc = MockPQC(input_algorithm="RSA", input_operation="SIGN", primary_candidate="ML-DSA", alternate_candidates=())
        guidance = self.strategy.generate_guidance(finding, MockConfidence(), MockRisk(), pqc)
        self.assertEqual(guidance.alternate_targets, ())

    def test_02_single_alternate_candidate(self):
        finding = MockFinding(algorithm="RSA", operation="SIGN")
        pqc = MockPQC(input_algorithm="RSA", input_operation="SIGN", primary_candidate="ML-DSA", alternate_candidates=("SLH-DSA",))
        guidance = self.strategy.generate_guidance(finding, MockConfidence(), MockRisk(), pqc)
        self.assertEqual(guidance.alternate_targets, ("SLH-DSA",))

    def test_03_multiple_alternate_candidates_preserves_order(self):
        finding = MockFinding(algorithm="RSA", operation="SIGN")
        pqc = MockPQC(
            input_algorithm="RSA",
            input_operation="SIGN",
            primary_candidate="ML-DSA",
            alternate_candidates=("SLH-DSA", "SECOND-CANDIDATE"),
        )
        guidance = self.strategy.generate_guidance(finding, MockConfidence(), MockRisk(), pqc)
        self.assertEqual(guidance.alternate_targets, ("SLH-DSA", "SECOND-CANDIDATE"))
        self.assertEqual(guidance.alternate_targets, tuple(pqc.alternate_candidates))

    def test_04_alternate_candidates_not_sorted_or_deduplicated(self):
        finding = MockFinding(algorithm="RSA", operation="SIGN")
        pqc = MockPQC(
            input_algorithm="RSA",
            input_operation="SIGN",
            primary_candidate="ML-DSA",
            alternate_candidates=("Z-CANDIDATE", "A-CANDIDATE"),
        )
        guidance = self.strategy.generate_guidance(finding, MockConfidence(), MockRisk(), pqc)
        # Must strictly preserve ("Z-CANDIDATE", "A-CANDIDATE") and not sort alphabetically
        self.assertEqual(guidance.alternate_targets, ("Z-CANDIDATE", "A-CANDIDATE"))

    def test_05_rsa_key_generation_exception_retained(self):
        finding = MockFinding(algorithm="RSA", operation="KEY_GENERATION")
        pqc = MockPQC(
            input_algorithm="RSA",
            input_operation="KEY_GENERATION",
            primary_candidate=None,
            alternate_candidates=("IGNORED-A", "IGNORED-B"),
        )
        guidance = self.strategy.generate_guidance(finding, MockConfidence(), MockRisk(), pqc)
        # Policy exception: RSA KEY_GENERATION role ambiguity strictly defines ("ML-KEM", "ML-DSA")
        self.assertEqual(guidance.alternate_targets, ("ML-KEM", "ML-DSA"))


class TestMigrationPriorityPassThrough(unittest.TestCase):
    """Explicit test verifying Migration Guidance does NOT calculate migration priority itself."""

    def test_01_priority_is_direct_pass_through_from_pqc(self):
        strategy = DeterministicMigrationStrategy()
        finding = MockFinding(algorithm="RSA", operation="SIGN")

        for priority in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NOT_APPLICABLE"):
            # Set PQC priority
            pqc = MockPQC(migration_priority=priority)
            # Even if Risk has a different contextual priority score
            risk = MockRisk(overall_risk_classification="LOW", contextual_priority_score=0.1)

            guidance = strategy.generate_guidance(finding, MockConfidence(), risk, pqc)
            self.assertEqual(guidance.migration_priority, priority)
            self.assertEqual(guidance.migration_priority, pqc.migration_priority)

    def test_02_changing_risk_context_cannot_override_pqc_priority(self):
        strategy = DeterministicMigrationStrategy()
        finding = MockFinding(algorithm="RSA", operation="SIGN")
        pqc = MockPQC(migration_priority="CRITICAL")

        # Context with low score and minimal severity
        risk_low = MockRisk(overall_risk_classification="LOW", contextual_priority_score=0.01)
        guidance_low = strategy.generate_guidance(finding, MockConfidence(), risk_low, pqc)
        self.assertEqual(guidance_low.migration_priority, "CRITICAL")

        # Context with high score
        risk_high = MockRisk(overall_risk_classification="HIGH", contextual_priority_score=0.99)
        guidance_high = strategy.generate_guidance(finding, MockConfidence(), risk_high, pqc)
        self.assertEqual(guidance_high.migration_priority, "CRITICAL")


class TestMigrationPipelineBatch(unittest.TestCase):
    """Test MigrationPipeline batch execution."""

    def setUp(self):
        self.pipeline = MigrationPipeline()
        self.f1 = MockFinding(id="f1", algorithm="RSA", operation="SIGN")
        self.f2 = MockFinding(id="f2", algorithm="AES", variant="256", operation="ENCRYPT")
        self.pqc1 = MockPQC(finding_id="f1", input_algorithm="RSA", input_operation="SIGN", primary_candidate="ML-DSA")
        self.pqc2 = MockPQC(
            finding_id="f2",
            input_algorithm="AES",
            input_variant="256",
            input_operation="ENCRYPT",
            recommended_action="NO_PQC_MIGRATION_REQUIRED",
            primary_candidate=None,
            migration_priority="NOT_APPLICABLE",
        )

    def test_01_batch_generation_multiple_findings(self):
        results = self.pipeline.generate_batch(
            findings=[self.f1, self.f2],
            confidences={"f1": MockConfidence(finding_id="f1"), "f2": MockConfidence(finding_id="f2")},
            risk_assessments={"f1": MockRisk(finding_id="f1"), "f2": MockRisk(finding_id="f2")},
            pqc_recommendations={"f1": self.pqc1, "f2": self.pqc2},
        )

        self.assertEqual(len(results), 2)
        self.assertEqual(results["f1"].guidance_type, GuidanceType.DIRECT_PQC_MIGRATION.value)
        self.assertEqual(results["f2"].guidance_type, GuidanceType.NO_ACTION.value)
        self.assertEqual(results["f1"].finding_id, "f1")
        self.assertEqual(results["f2"].finding_id, "f2")

    def test_02_batch_with_missing_confidence(self):
        """Missing ConfidenceResult falls back cleanly without failing."""
        results = self.pipeline.generate_batch(
            findings=[self.f1],
            confidences={},  # Empty confidences map
            risk_assessments={"f1": MockRisk(finding_id="f1")},
            pqc_recommendations={"f1": self.pqc1},
        )
        self.assertIn("f1", results)
        self.assertEqual(results["f1"].recommended_target, "ML-DSA")

    def test_03_batch_with_missing_risk_assessment(self):
        """Missing RiskAssessment falls back cleanly without failing."""
        results = self.pipeline.generate_batch(
            findings=[self.f1],
            confidences={"f1": MockConfidence(finding_id="f1")},
            risk_assessments={},  # Empty risk map
            pqc_recommendations={"f1": self.pqc1},
        )
        self.assertIn("f1", results)
        self.assertEqual(results["f1"].recommended_target, "ML-DSA")

    def test_04_batch_with_missing_pqc_skips_finding(self):
        """Findings lacking PQC recommendations are intentionally skipped."""
        results = self.pipeline.generate_batch(
            findings=[self.f1, self.f2],
            confidences={"f1": MockConfidence(finding_id="f1"), "f2": MockConfidence(finding_id="f2")},
            risk_assessments={"f1": MockRisk(finding_id="f1"), "f2": MockRisk(finding_id="f2")},
            pqc_recommendations={"f1": self.pqc1},  # f2 missing
        )
        self.assertEqual(len(results), 1)
        self.assertIn("f1", results)
        self.assertNotIn("f2", results)

    def test_05_batch_determinism(self):
        """Repeated batch runs produce identical results."""
        conf_map = {"f1": MockConfidence(finding_id="f1"), "f2": MockConfidence(finding_id="f2")}
        risk_map = {"f1": MockRisk(finding_id="f1"), "f2": MockRisk(finding_id="f2")}
        pqc_map = {"f1": self.pqc1, "f2": self.pqc2}

        res1 = self.pipeline.generate_batch([self.f1, self.f2], conf_map, risk_map, pqc_map)
        res2 = self.pipeline.generate_batch([self.f1, self.f2], conf_map, risk_map, pqc_map)

        self.assertEqual(list(res1.keys()), list(res2.keys()))
        for k in res1:
            self.assertEqual(res1[k], res2[k])

    def test_06_batch_input_collection_immutability(self):
        """Input collections are not modified during batch execution."""
        findings_list = [self.f1, self.f2]
        conf_map = {"f1": MockConfidence(finding_id="f1"), "f2": MockConfidence(finding_id="f2")}
        risk_map = {"f1": MockRisk(finding_id="f1"), "f2": MockRisk(finding_id="f2")}
        pqc_map = {"f1": self.pqc1, "f2": self.pqc2}

        findings_len_before = len(findings_list)
        conf_keys_before = set(conf_map.keys())
        risk_keys_before = set(risk_map.keys())
        pqc_keys_before = set(pqc_map.keys())

        _ = self.pipeline.generate_batch(findings_list, conf_map, risk_map, pqc_map)

        self.assertEqual(len(findings_list), findings_len_before)
        self.assertEqual(set(conf_map.keys()), conf_keys_before)
        self.assertEqual(set(risk_map.keys()), risk_keys_before)
        self.assertEqual(set(pqc_map.keys()), pqc_keys_before)


if __name__ == "__main__":
    unittest.main()

