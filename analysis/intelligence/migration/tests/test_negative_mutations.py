"""
Targeted Negative and Mutation Detection Tests for ECDAT Migration Guidance Engine.

Explicitly verifies that the test suite detects and fails under incorrect implementation mutations:
1. RSA SIGN -> ML-KEM
2. RSA ENCRYPT -> ML-DSA
3. AES128 -> AES256
4. SHA1 -> SHA256
5. RSA KEY_GENERATION -> ML-KEM primary
6. LOW confidence -> changes target
7. LOW confidence -> changes priority
8. RUNTIME_ONLY -> DIRECT_PQC_MIGRATION
9. SHADOW -> described as unused or dead
10. Alternate candidates reordered
"""

from dataclasses import dataclass
from typing import Optional, Tuple
import unittest

from analysis.intelligence.contracts.evidence_contract import ConfidenceResult
from analysis.intelligence.contracts.pqc_contract import PQCRecommendation
from analysis.intelligence.contracts.risk_contract import RiskAssessment
from analysis.intelligence.contracts.runtime_contract import RuntimeComparisonResult
from analysis.intelligence.migration.guidance import DeterministicMigrationStrategy
from analysis.intelligence.migration.models import (
    GuidanceType,
    MigrationPriority,
    MigrationStrategy,
    RuntimeStatus,
)


@dataclass
class SimpleFinding:
    id: str = "find_mut"
    algorithm: str = "RSA"
    variant: Optional[str] = "2048"
    operation: str = "SIGN"
    purpose: str = "AUTHENTICATION"
    file: str = "crypto.py"
    line: int = 10


@dataclass
class SimpleRisk:
    finding_id: str = "find_mut"
    overall_risk_classification: str = "HIGH"
    assessment_state: str = "ASSESSED"
    confidence_score: float = 0.95
    confidence_classification: str = "CONFIRMED"


@dataclass
class SimplePQC:
    finding_id: str = "find_mut"
    input_algorithm: str = "RSA"
    input_variant: Optional[str] = "2048"
    input_operation: str = "SIGN"
    quantum_vulnerability_status: str = "QUANTUM_VULNERABLE"
    recommended_action: str = "MIGRATE_TO_SIGNATURE_PQC"
    primary_candidate: Optional[str] = "ML-DSA"
    alternate_candidates: Tuple[str, ...] = ("SLH-DSA",)
    migration_strategy: str = "DIRECT_REPLACEMENT"
    migration_priority: str = "HIGH"
    risk_assessment_state: str = "ASSESSED"
    confidence_score: float = 0.95
    confidence_classification: str = "CONFIRMED"
    requires_manual_review: bool = False
    unknown_factors: Tuple[str, ...] = ()


class TestNegativeMutations(unittest.TestCase):
    """Verify that specific incorrect implementation mutations are actively caught and rejected."""

    def setUp(self):
        self.strategy = DeterministicMigrationStrategy()
        self.finding = SimpleFinding()
        self.conf = ConfidenceResult(
            finding_id="find_mut",
            confidence_score=0.95,
            classification="CONFIRMED",
            supporting_evidence=("SOURCE_CODE",),
            explanation="Exact AST match.",
        )
        self.risk = SimpleRisk()
        self.pqc = SimplePQC()

    def test_01_rsa_sign_rejects_ml_kem(self):
        """Mutation detection: RSA SIGN must recommend ML-DSA and strictly reject ML-KEM."""
        guidance = self.strategy.generate_guidance(self.finding, self.conf, self.risk, self.pqc)
        self.assertEqual(guidance.recommended_target, "ML-DSA")
        self.assertNotEqual(guidance.recommended_target, "ML-KEM")

    def test_02_rsa_encrypt_rejects_ml_dsa(self):
        """Mutation detection: RSA ENCRYPT must recommend ML-KEM and strictly reject ML-DSA."""
        f_enc = SimpleFinding(algorithm="RSA", operation="ENCRYPT")
        p_enc = SimplePQC(
            input_algorithm="RSA",
            input_operation="ENCRYPT",
            recommended_action="MIGRATE_TO_KEY_ESTABLISHMENT_PQC",
            primary_candidate="ML-KEM",
            migration_strategy="HYBRID",
            alternate_candidates=(),
        )
        guidance = self.strategy.generate_guidance(f_enc, self.conf, self.risk, p_enc)
        self.assertEqual(guidance.recommended_target, "ML-KEM")
        self.assertNotEqual(guidance.recommended_target, "ML-DSA")

    def test_03_aes128_rejects_aes256_recommendation(self):
        """Mutation detection: AES128 must NOT automatically recommend AES-256."""
        f_aes = SimpleFinding(algorithm="AES", variant="128", operation="ENCRYPT")
        p_aes = SimplePQC(
            input_algorithm="AES",
            input_variant="128",
            input_operation="ENCRYPT",
            recommended_action="SYMMETRIC_KEY_LENGTH_REVIEW",
            primary_candidate=None,
            alternate_candidates=(),
            migration_strategy="NOT_APPLICABLE",
            migration_priority="LOW",
        )
        guidance = self.strategy.generate_guidance(f_aes, self.conf, self.risk, p_aes)
        self.assertIsNone(guidance.recommended_target)
        self.assertNotEqual(guidance.recommended_target, "AES-256")
        self.assertEqual(guidance.guidance_type, GuidanceType.SYMMETRIC_KEY_REVIEW.value)

    def test_04_sha1_rejects_sha256_recommendation(self):
        """Mutation detection: SHA1 must NOT automatically recommend SHA-256."""
        f_sha = SimpleFinding(algorithm="SHA1", operation="HASH")
        p_sha = SimplePQC(
            input_algorithm="SHA1",
            input_operation="HASH",
            recommended_action="NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY",
            primary_candidate=None,
            alternate_candidates=(),
            migration_strategy="NOT_APPLICABLE",
            migration_priority="HIGH",
        )
        guidance = self.strategy.generate_guidance(f_sha, self.conf, self.risk, p_sha)
        self.assertIsNone(guidance.recommended_target)
        self.assertNotEqual(guidance.recommended_target, "SHA-256")
        self.assertEqual(guidance.guidance_type, GuidanceType.CLASSICAL_REMEDIATION.value)

    def test_05_rsa_key_generation_rejects_primary_target(self):
        """Mutation detection: RSA KEY_GENERATION role ambiguity prevents assigning a primary target."""
        f_keygen = SimpleFinding(algorithm="RSA", operation="KEY_GENERATION")
        p_keygen = SimplePQC(
            input_algorithm="RSA",
            input_operation="KEY_GENERATION",
            recommended_action="ROLE_AMBIGUOUS_MULTIPLE_CANDIDATES",
            primary_candidate=None,
            alternate_candidates=("ML-KEM", "ML-DSA"),
            migration_strategy="NOT_APPLICABLE",
            migration_priority="HIGH",
            requires_manual_review=True,
        )
        guidance = self.strategy.generate_guidance(f_keygen, self.conf, self.risk, p_keygen)
        self.assertIsNone(guidance.recommended_target)
        self.assertNotEqual(guidance.recommended_target, "ML-KEM")
        self.assertNotEqual(guidance.recommended_target, "ML-DSA")
        self.assertEqual(guidance.guidance_type, GuidanceType.MANUAL_REVIEW.value)

    def test_06_low_confidence_never_changes_target(self):
        """Mutation detection: Low confidence must NEVER alter recommended_target."""
        conf_low = ConfidenceResult(
            finding_id="find_mut",
            confidence_score=0.25,
            classification="POSSIBLE",
            supporting_evidence=("SOURCE_CODE",),
            explanation="Uncertain match.",
        )
        g_high = self.strategy.generate_guidance(self.finding, self.conf, self.risk, self.pqc)
        g_low = self.strategy.generate_guidance(self.finding, conf_low, self.risk, self.pqc)

        self.assertEqual(g_low.recommended_target, g_high.recommended_target)
        self.assertEqual(g_low.recommended_target, "ML-DSA")
        self.assertEqual(g_low.guidance_type, g_high.guidance_type)
        self.assertEqual(g_low.migration_strategy, g_high.migration_strategy)

    def test_07_low_confidence_never_changes_priority(self):
        """Mutation detection: Low confidence must NEVER alter migration_priority."""
        conf_low = ConfidenceResult(
            finding_id="find_mut",
            confidence_score=0.25,
            classification="POSSIBLE",
            supporting_evidence=("SOURCE_CODE",),
            explanation="Uncertain match.",
        )
        g_high = self.strategy.generate_guidance(self.finding, self.conf, self.risk, self.pqc)
        g_low = self.strategy.generate_guidance(self.finding, conf_low, self.risk, self.pqc)

        self.assertEqual(g_low.migration_priority, g_high.migration_priority)
        self.assertEqual(g_low.migration_priority, MigrationPriority.HIGH.value)

    def test_08_runtime_only_rejects_direct_pqc_migration(self):
        """Mutation detection: RUNTIME_ONLY must produce MANUAL_REVIEW and reject DIRECT_PQC_MIGRATION."""
        guidance = self.strategy.generate_guidance(
            self.finding, self.conf, self.risk, self.pqc, runtime_status=RuntimeStatus.RUNTIME_ONLY
        )
        self.assertEqual(guidance.guidance_type, GuidanceType.MANUAL_REVIEW.value)
        self.assertNotEqual(guidance.guidance_type, GuidanceType.DIRECT_PQC_MIGRATION.value)
        self.assertIsNone(guidance.recommended_target)
        self.assertTrue(guidance.manual_review_required)

    def test_09_shadow_never_described_as_unused_or_dead(self):
        """Mutation detection: SHADOW cryptography must not be described as 'unused' or 'dead'."""
        guidance = self.strategy.generate_guidance(
            self.finding, self.conf, self.risk, self.pqc, runtime_status=RuntimeStatus.SHADOW
        )
        exp_lower = guidance.explanation.lower()
        self.assertNotIn("unused", exp_lower)
        self.assertNotIn("dead code", exp_lower)

        for check in guidance.pre_migration_checks:
            self.assertNotIn("unused", check.lower())
            self.assertNotIn("dead", check.lower())

    def test_10_alternate_candidates_reordering_detected(self):
        """Mutation detection: Alternate candidates must preserve sequence and not be reordered."""
        p_multi = SimplePQC(alternate_candidates=("CAND_A", "CAND_B"))
        guidance = self.strategy.generate_guidance(self.finding, self.conf, self.risk, p_multi)
        self.assertEqual(guidance.alternate_targets, ("CAND_A", "CAND_B"))
        self.assertNotEqual(guidance.alternate_targets, ("CAND_B", "CAND_A"))


if __name__ == "__main__":
    unittest.main()
