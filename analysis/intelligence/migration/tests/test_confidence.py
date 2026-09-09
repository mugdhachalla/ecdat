"""
Tests for Confidence Orthogonality in ECDAT Migration Guidance Engine.

Validates that confidence levels strictly inform review flags, pre-migration checks,
unknown tracking, and explanations, while remaining completely orthogonal to:
- recommended_target
- guidance_type
- migration_strategy
- migration_priority

Proves that across HIGH, MEDIUM, LOW, and UNKNOWN confidence levels, the PQC technical
target and core migration parameters remain invariant.
"""

from dataclasses import dataclass
from typing import Optional, Tuple
import unittest

from analysis.intelligence.contracts.evidence_contract import ConfidenceResult
from analysis.intelligence.contracts.pqc_contract import PQCRecommendation
from analysis.intelligence.contracts.risk_contract import RiskAssessment
from analysis.intelligence.migration.guidance import DeterministicMigrationStrategy
from analysis.intelligence.migration.models import (
    GuidanceType,
    MigrationPriority,
    MigrationStrategy,
)
from analysis.normalization.findings import CryptoFinding


@dataclass
class SimpleFinding:
    id: str = "find_test"
    algorithm: str = "RSA"
    variant: Optional[str] = "2048"
    operation: str = "SIGN"
    purpose: str = "AUTHENTICATION"
    file: str = "crypto/signer.py"
    line: int = 42


@dataclass
class SimpleRisk:
    finding_id: str = "find_test"
    overall_risk_classification: str = "HIGH"
    assessment_state: str = "ASSESSED"
    confidence_score: float = 0.95
    confidence_classification: str = "CONFIRMED"


@dataclass
class SimplePQC:
    finding_id: str = "find_test"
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


class TestConfidenceOrthogonality(unittest.TestCase):
    """Verify that confidence informs review/checks without altering technical migration outputs."""

    def setUp(self):
        self.strategy = DeterministicMigrationStrategy()

    def test_01_high_confidence_confirmed(self):
        """High confidence (0.95, CONFIRMED) preserves all technical parameters and requires no review."""
        finding = SimpleFinding(algorithm="RSA", operation="SIGN")
        conf = ConfidenceResult(
            finding_id="find_test",
            confidence_score=0.95,
            classification="CONFIRMED",
            supporting_evidence=("SOURCE_CODE",),
            explanation="Exact AST match with high certainty.",
        )
        pqc = SimplePQC(primary_candidate="ML-DSA", migration_priority="HIGH")
        guidance = self.strategy.generate_guidance(finding, conf, SimpleRisk(), pqc)

        # Technical invariants
        self.assertEqual(guidance.recommended_target, "ML-DSA")
        self.assertEqual(guidance.guidance_type, GuidanceType.DIRECT_PQC_MIGRATION.value)
        self.assertEqual(guidance.migration_strategy, MigrationStrategy.DIRECT_REPLACEMENT.value)
        self.assertEqual(guidance.migration_priority, MigrationPriority.HIGH.value)

        # Review & checks
        self.assertFalse(guidance.manual_review_required)
        self.assertEqual(guidance.confidence_score, 0.95)
        self.assertEqual(guidance.confidence_classification, "CONFIRMED")
        self.assertNotIn("evidential_confidence", guidance.unknown_factors)
        self.assertFalse(
            any("uncertain evidential confidence" in c for c in guidance.pre_migration_checks)
        )

    def test_02_medium_confidence_probable(self):
        """Medium confidence (0.75, PROBABLE) preserves all technical parameters."""
        finding = SimpleFinding(algorithm="RSA", operation="SIGN")
        conf = ConfidenceResult(
            finding_id="find_test",
            confidence_score=0.75,
            classification="PROBABLE",
            supporting_evidence=("SOURCE_CODE",),
            explanation="Probable AST match.",
        )
        pqc = SimplePQC(primary_candidate="ML-DSA", migration_priority="HIGH")
        guidance = self.strategy.generate_guidance(finding, conf, SimpleRisk(), pqc)

        # Technical invariants
        self.assertEqual(guidance.recommended_target, "ML-DSA")
        self.assertEqual(guidance.guidance_type, GuidanceType.DIRECT_PQC_MIGRATION.value)
        self.assertEqual(guidance.migration_strategy, MigrationStrategy.DIRECT_REPLACEMENT.value)
        self.assertEqual(guidance.migration_priority, MigrationPriority.HIGH.value)

        # Review & checks
        self.assertFalse(guidance.manual_review_required)
        self.assertEqual(guidance.confidence_score, 0.75)
        self.assertEqual(guidance.confidence_classification, "PROBABLE")
        self.assertNotIn("evidential_confidence", guidance.unknown_factors)

    def test_03_low_confidence_possible_preserves_target(self):
        """Low confidence (0.40, POSSIBLE) requires review but preserves target, type, strategy, priority."""
        finding = SimpleFinding(algorithm="RSA", operation="SIGN")
        conf = ConfidenceResult(
            finding_id="find_test",
            confidence_score=0.40,
            classification="POSSIBLE",
            supporting_evidence=("SOURCE_CODE",),
            explanation="Inferred from comment only.",
        )
        pqc = SimplePQC(primary_candidate="ML-DSA", migration_priority="HIGH")
        guidance = self.strategy.generate_guidance(finding, conf, SimpleRisk(), pqc)

        # TECHNICAL INVARIANTS MUST REMAIN UNTOUCHED
        self.assertEqual(guidance.recommended_target, "ML-DSA")
        self.assertEqual(guidance.guidance_type, GuidanceType.DIRECT_PQC_MIGRATION.value)
        self.assertEqual(guidance.migration_strategy, MigrationStrategy.DIRECT_REPLACEMENT.value)
        self.assertEqual(guidance.migration_priority, MigrationPriority.HIGH.value)
        self.assertEqual(guidance.alternate_targets, ("SLH-DSA",))

        # Review flags and pre-checks must be triggered
        self.assertTrue(guidance.manual_review_required)
        self.assertEqual(guidance.confidence_score, 0.40)
        self.assertEqual(guidance.confidence_classification, "POSSIBLE")
        self.assertIn("evidential_confidence", guidance.unknown_factors)
        self.assertTrue(
            any("uncertain evidential confidence" in c for c in guidance.pre_migration_checks)
        )
        self.assertIn("Evidential confidence is POSSIBLE", guidance.explanation)

    def test_04_unknown_confidence_preserves_target(self):
        """Classification UNKNOWN triggers manual review but preserves technical outputs."""
        finding = SimpleFinding(algorithm="ECDSA", operation="SIGN")
        conf = ConfidenceResult(
            finding_id="find_test",
            confidence_score=0.0,
            classification="UNKNOWN",
            supporting_evidence=(),
            explanation="No evidence available.",
        )
        pqc = SimplePQC(
            input_algorithm="ECDSA",
            input_operation="SIGN",
            primary_candidate="ML-DSA",
            alternate_candidates=("SLH-DSA",),
            migration_strategy="DIRECT_REPLACEMENT",
            migration_priority="HIGH",
        )
        guidance = self.strategy.generate_guidance(finding, conf, SimpleRisk(), pqc)

        # Technical invariants
        self.assertEqual(guidance.recommended_target, "ML-DSA")
        self.assertEqual(guidance.guidance_type, GuidanceType.DIRECT_PQC_MIGRATION.value)
        self.assertEqual(guidance.migration_strategy, MigrationStrategy.DIRECT_REPLACEMENT.value)
        self.assertEqual(guidance.migration_priority, MigrationPriority.HIGH.value)

        # Review flags triggered
        self.assertTrue(guidance.manual_review_required)
        self.assertEqual(guidance.confidence_classification, "UNKNOWN")
        self.assertIn("evidential_confidence", guidance.unknown_factors)

    def test_05_score_threshold_boundary_conditions(self):
        """Verify behavior right around the 0.60 score threshold."""
        finding = SimpleFinding(algorithm="RSA", operation="ENCRYPT")
        pqc = SimplePQC(
            input_algorithm="RSA",
            input_operation="ENCRYPT",
            primary_candidate="ML-KEM",
            migration_strategy="HYBRID",
            migration_priority="HIGH",
            alternate_candidates=(),
        )

        # 0.59 with PROBABLE classification -> triggers manual review due to score < 0.6
        conf_below = ConfidenceResult(
            finding_id="find_test",
            confidence_score=0.59,
            classification="PROBABLE",
            supporting_evidence=("SOURCE_CODE",),
            explanation="Just below threshold.",
        )
        g_below = self.strategy.generate_guidance(finding, conf_below, SimpleRisk(), pqc)
        self.assertEqual(g_below.recommended_target, "ML-KEM")
        self.assertEqual(g_below.guidance_type, GuidanceType.HYBRID_TRANSITION.value)
        self.assertEqual(g_below.migration_strategy, MigrationStrategy.HYBRID.value)
        self.assertEqual(g_below.migration_priority, MigrationPriority.HIGH.value)
        self.assertTrue(g_below.manual_review_required)
        self.assertIn("evidential_confidence", g_below.unknown_factors)

        # 0.60 with PROBABLE classification -> no manual review triggered by confidence
        conf_at = ConfidenceResult(
            finding_id="find_test",
            confidence_score=0.60,
            classification="PROBABLE",
            supporting_evidence=("SOURCE_CODE",),
            explanation="At threshold.",
        )
        g_at = self.strategy.generate_guidance(finding, conf_at, SimpleRisk(), pqc)
        self.assertEqual(g_at.recommended_target, "ML-KEM")
        self.assertEqual(g_at.guidance_type, GuidanceType.HYBRID_TRANSITION.value)
        self.assertEqual(g_at.migration_strategy, MigrationStrategy.HYBRID.value)
        self.assertEqual(g_at.migration_priority, MigrationPriority.HIGH.value)
        self.assertFalse(g_at.manual_review_required)
        self.assertNotIn("evidential_confidence", g_at.unknown_factors)

    def test_06_hybrid_key_establishment_orthogonality(self):
        """ECDH Key Agreement with low confidence keeps ML-KEM hybrid target, type, and priority."""
        finding = SimpleFinding(algorithm="ECDH", operation="KEY_AGREEMENT")
        conf = ConfidenceResult(
            finding_id="find_test",
            confidence_score=0.35,
            classification="POSSIBLE",
            supporting_evidence=("SOURCE_CODE",),
            explanation="Heuristic inference.",
        )
        pqc = SimplePQC(
            input_algorithm="ECDH",
            input_operation="KEY_AGREEMENT",
            primary_candidate="ML-KEM",
            migration_strategy="HYBRID",
            migration_priority="HIGH",
            alternate_candidates=(),
        )
        guidance = self.strategy.generate_guidance(finding, conf, SimpleRisk(), pqc)

        self.assertEqual(guidance.recommended_target, "ML-KEM")
        self.assertEqual(guidance.guidance_type, GuidanceType.HYBRID_TRANSITION.value)
        self.assertEqual(guidance.migration_strategy, MigrationStrategy.HYBRID.value)
        self.assertEqual(guidance.migration_priority, MigrationPriority.HIGH.value)
        self.assertTrue(guidance.manual_review_required)

    def test_07_classical_remediation_orthogonality(self):
        """Classical primitives (SHA1) keep target None regardless of confidence score."""
        finding = SimpleFinding(algorithm="SHA1", operation="HASH")
        conf = ConfidenceResult(
            finding_id="find_test",
            confidence_score=0.20,
            classification="POSSIBLE",
            supporting_evidence=("SOURCE_CODE",),
            explanation="Found string SHA1.",
        )
        pqc = SimplePQC(
            input_algorithm="SHA1",
            input_operation="HASH",
            primary_candidate=None,
            alternate_candidates=(),
            recommended_action="CLASSICAL_REMEDIATION",
            migration_strategy="NOT_APPLICABLE",
            migration_priority="HIGH",
        )
        guidance = self.strategy.generate_guidance(finding, conf, SimpleRisk(), pqc)

        self.assertIsNone(guidance.recommended_target)
        self.assertEqual(guidance.guidance_type, GuidanceType.CLASSICAL_REMEDIATION.value)
        self.assertEqual(guidance.migration_strategy, MigrationStrategy.NOT_APPLICABLE.value)
        self.assertEqual(guidance.migration_priority, MigrationPriority.HIGH.value)
        self.assertTrue(guidance.manual_review_required)
        self.assertIn("evidential_confidence", guidance.unknown_factors)


if __name__ == "__main__":
    unittest.main()
