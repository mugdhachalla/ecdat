"""
Golden Case and Upstream Immutability Tests for ECDAT Migration Guidance Engine (ECDAT_MIGRATION_V1).

Validates all 20 canonical golden cases (MG001 - MG020) by explicitly asserting the six
canonical Migration Guidance outputs on every single case:
1. guidance_type
2. recommended_target
3. alternate_targets
4. migration_strategy
5. migration_priority
6. manual_review_required

Also tests strict immutability of all upstream intelligence contract objects consumed by
Migration Guidance (CryptoFinding, ConfidenceResult, RiskAssessment, PQCRecommendation, and
RuntimeComparisonResult).
"""

import copy
from typing import Optional, Tuple
import unittest

from analysis.intelligence.contracts.evidence_contract import ConfidenceResult
from analysis.intelligence.contracts.pqc_contract import PQCRecommendation
from analysis.intelligence.contracts.risk_contract import RiskAssessment
from analysis.intelligence.contracts.runtime_contract import RuntimeComparisonResult
from analysis.intelligence.migration.models import (
    GuidanceType,
    MigrationPriority,
    MigrationStrategy,
    RuntimeStatus,
)
from analysis.intelligence.migration.pipeline import MigrationPipeline
from analysis.normalization.findings import CryptoFinding


def _make_finding(
    fid: str, algo: str, op: str, var: Optional[str] = None, purpose: str = "GENERAL"
) -> CryptoFinding:
    return CryptoFinding(
        id=fid,
        asset="auth_service",
        algorithm=algo,
        variant=var,
        operation=op,
        purpose=purpose,
        file="app/crypto.py",
        line=42,
        evidence_sources=["AST", "CONFIGURATION"],
    )


def _make_conf(
    fid: str, score: float = 0.95, cls_name: str = "CONFIRMED"
) -> ConfidenceResult:
    return ConfidenceResult(
        finding_id=fid,
        confidence_score=score,
        classification=cls_name,
        supporting_evidence=("SOURCE_CODE",),
        explanation="Validated AST evidence.",
    )


def _make_risk(fid: str, priority: str = "HIGH") -> RiskAssessment:
    q_urg = "MODERATE" if priority == "MEDIUM" else priority
    ctx_pri = "MODERATE" if priority == "MEDIUM" else priority
    return RiskAssessment(
        finding_id=fid,
        cryptographic_severity=priority,
        quantum_urgency=q_urg,
        quantum_exposure_ratio=1.0,
        contextual_priority_score=0.85,
        contextual_priority_classification=ctx_pri,
        overall_risk_classification=priority,
        confidence_score=0.95,
        confidence_classification="CONFIRMED",
        assessment_state="ASSESSED",
        explanation="Deterministic risk score.",
    )


def _make_pqc(
    fid: str,
    algo: str,
    op: str,
    act: str,
    primary: Optional[str] = None,
    alts: Tuple[str, ...] = (),
    strat: str = "PURE_PQC",
    prio: str = "HIGH",
    review: bool = False,
    var: Optional[str] = None,
) -> PQCRecommendation:
    return PQCRecommendation(
        finding_id=fid,
        input_algorithm=algo,
        input_variant=var,
        input_operation=op,
        quantum_vulnerability_status="QUANTUM_VULNERABLE",
        recommended_action=act,
        primary_candidate=primary,
        alternate_candidates=alts,
        migration_strategy=strat,
        migration_priority=prio,
        risk_assessment_state="ASSESSED",
        confidence_score=0.95,
        confidence_classification="CONFIRMED",
        requires_manual_review=review,
        explanation="Deterministic PQC recommendation.",
    )


class TestGoldenCases(unittest.TestCase):
    """
    Test all 20 canonical Golden Cases (MG001 - MG020).

    Every test case explicitly asserts all six canonical output attributes:
    1. guidance_type
    2. recommended_target
    3. alternate_targets
    4. migration_strategy
    5. migration_priority
    6. manual_review_required
    """

    def setUp(self):
        self.pipeline = MigrationPipeline()

    def test_mg001_rsa_sign_high(self):
        """MG001: RSA SIGN HIGH -> ML-DSA, DIRECT_PQC_MIGRATION, priority HIGH."""
        f = _make_finding("MG001", "RSA", "SIGN", "2048")
        c = _make_conf("MG001")
        r = _make_risk("MG001", "HIGH")
        p = _make_pqc(
            "MG001",
            "RSA",
            "SIGN",
            "MIGRATE_TO_SIGNATURE_PQC",
            "ML-DSA",
            ("SLH-DSA",),
            strat="PURE_PQC",
            prio="HIGH",
            var="2048",
        )
        g = self.pipeline.generate_guidance(f, c, r, p)

        self.assertEqual(g.finding_id, "MG001")
        self.assertEqual(g.guidance_type, GuidanceType.DIRECT_PQC_MIGRATION.value)
        self.assertEqual(g.recommended_target, "ML-DSA")
        self.assertEqual(g.alternate_targets, ("SLH-DSA",))
        self.assertEqual(g.migration_strategy, MigrationStrategy.DIRECT_REPLACEMENT.value)
        self.assertEqual(g.migration_priority, MigrationPriority.HIGH.value)
        self.assertFalse(g.manual_review_required)

    def test_mg002_rsa_sign_low(self):
        """MG002: RSA SIGN LOW -> ML-DSA, DIRECT_PQC_MIGRATION, priority LOW."""
        f = _make_finding("MG002", "RSA", "SIGN", "2048")
        c = _make_conf("MG002")
        r = _make_risk("MG002", "LOW")
        p = _make_pqc(
            "MG002",
            "RSA",
            "SIGN",
            "MIGRATE_TO_SIGNATURE_PQC",
            "ML-DSA",
            ("SLH-DSA",),
            strat="PURE_PQC",
            prio="LOW",
            var="2048",
        )
        g = self.pipeline.generate_guidance(f, c, r, p)

        self.assertEqual(g.finding_id, "MG002")
        self.assertEqual(g.guidance_type, GuidanceType.DIRECT_PQC_MIGRATION.value)
        self.assertEqual(g.recommended_target, "ML-DSA")
        self.assertEqual(g.alternate_targets, ("SLH-DSA",))
        self.assertEqual(g.migration_strategy, MigrationStrategy.DIRECT_REPLACEMENT.value)
        self.assertEqual(g.migration_priority, MigrationPriority.LOW.value)
        self.assertFalse(g.manual_review_required)

    def test_mg003_rsa_verify_high(self):
        """MG003: RSA VERIFY HIGH -> ML-DSA, DIRECT_PQC_MIGRATION, priority HIGH."""
        f = _make_finding("MG003", "RSA", "VERIFY", "2048")
        c = _make_conf("MG003")
        r = _make_risk("MG003", "HIGH")
        p = _make_pqc(
            "MG003",
            "RSA",
            "VERIFY",
            "MIGRATE_TO_SIGNATURE_PQC",
            "ML-DSA",
            ("SLH-DSA",),
            strat="PURE_PQC",
            prio="HIGH",
            var="2048",
        )
        g = self.pipeline.generate_guidance(f, c, r, p)

        self.assertEqual(g.finding_id, "MG003")
        self.assertEqual(g.guidance_type, GuidanceType.DIRECT_PQC_MIGRATION.value)
        self.assertEqual(g.recommended_target, "ML-DSA")
        self.assertEqual(g.alternate_targets, ("SLH-DSA",))
        self.assertEqual(g.migration_strategy, MigrationStrategy.DIRECT_REPLACEMENT.value)
        self.assertEqual(g.migration_priority, MigrationPriority.HIGH.value)
        self.assertFalse(g.manual_review_required)

    def test_mg004_rsa_encrypt_high(self):
        """MG004: RSA ENCRYPT HIGH -> ML-KEM, HYBRID_TRANSITION, priority HIGH."""
        f = _make_finding("MG004", "RSA", "ENCRYPT", "2048")
        c = _make_conf("MG004")
        r = _make_risk("MG004", "HIGH")
        p = _make_pqc(
            "MG004",
            "RSA",
            "ENCRYPT",
            "MIGRATE_TO_KEY_ESTABLISHMENT_PQC",
            "ML-KEM",
            (),
            strat="HYBRID_TRANSITIONAL",
            prio="HIGH",
            var="2048",
        )
        g = self.pipeline.generate_guidance(f, c, r, p)

        self.assertEqual(g.finding_id, "MG004")
        self.assertEqual(g.guidance_type, GuidanceType.HYBRID_TRANSITION.value)
        self.assertEqual(g.recommended_target, "ML-KEM")
        self.assertEqual(g.alternate_targets, ())
        self.assertEqual(g.migration_strategy, MigrationStrategy.HYBRID.value)
        self.assertEqual(g.migration_priority, MigrationPriority.HIGH.value)
        self.assertFalse(g.manual_review_required)

    def test_mg005_rsa_decrypt_medium(self):
        """MG005: RSA DECRYPT MEDIUM -> ML-KEM, HYBRID_TRANSITION, priority MEDIUM."""
        f = _make_finding("MG005", "RSA", "DECRYPT", "2048")
        c = _make_conf("MG005")
        r = _make_risk("MG005", "MEDIUM")
        p = _make_pqc(
            "MG005",
            "RSA",
            "DECRYPT",
            "MIGRATE_TO_KEY_ESTABLISHMENT_PQC",
            "ML-KEM",
            (),
            strat="HYBRID_TRANSITIONAL",
            prio="MEDIUM",
            var="2048",
        )
        g = self.pipeline.generate_guidance(f, c, r, p)

        self.assertEqual(g.finding_id, "MG005")
        self.assertEqual(g.guidance_type, GuidanceType.HYBRID_TRANSITION.value)
        self.assertEqual(g.recommended_target, "ML-KEM")
        self.assertEqual(g.alternate_targets, ())
        self.assertEqual(g.migration_strategy, MigrationStrategy.HYBRID.value)
        self.assertEqual(g.migration_priority, MigrationPriority.MEDIUM.value)
        self.assertFalse(g.manual_review_required)

    def test_mg006_rsa_key_generation(self):
        """MG006: RSA KEY GENERATION -> MANUAL_REVIEW, target None, alternates (ML-KEM, ML-DSA)."""
        f = _make_finding("MG006", "RSA", "KEY_GENERATION", "2048")
        c = _make_conf("MG006")
        r = _make_risk("MG006", "HIGH")
        p = _make_pqc(
            "MG006",
            "RSA",
            "KEY_GENERATION",
            "ROLE_AMBIGUOUS_MULTIPLE_CANDIDATES",
            None,
            ("ML-KEM", "ML-DSA"),
            strat="NOT_APPLICABLE",
            prio="HIGH",
            review=True,
            var="2048",
        )
        g = self.pipeline.generate_guidance(f, c, r, p)

        self.assertEqual(g.finding_id, "MG006")
        self.assertEqual(g.guidance_type, GuidanceType.MANUAL_REVIEW.value)
        self.assertIsNone(g.recommended_target)
        self.assertEqual(g.alternate_targets, ("ML-KEM", "ML-DSA"))
        self.assertEqual(g.migration_strategy, MigrationStrategy.NOT_APPLICABLE.value)
        self.assertEqual(g.migration_priority, MigrationPriority.HIGH.value)
        self.assertTrue(g.manual_review_required)
        self.assertIn("cryptographic_role", g.unknown_factors)

    def test_mg007_ecdsa_sign(self):
        """MG007: ECDSA SIGN -> ML-DSA, DIRECT_PQC_MIGRATION."""
        f = _make_finding("MG007", "ECDSA", "SIGN", "P-256")
        c = _make_conf("MG007")
        r = _make_risk("MG007", "HIGH")
        p = _make_pqc(
            "MG007",
            "ECDSA",
            "SIGN",
            "MIGRATE_TO_SIGNATURE_PQC",
            "ML-DSA",
            (),
            strat="PURE_PQC",
            prio="HIGH",
            var="P-256",
        )
        g = self.pipeline.generate_guidance(f, c, r, p)

        self.assertEqual(g.finding_id, "MG007")
        self.assertEqual(g.guidance_type, GuidanceType.DIRECT_PQC_MIGRATION.value)
        self.assertEqual(g.recommended_target, "ML-DSA")
        self.assertEqual(g.alternate_targets, ())
        self.assertEqual(g.migration_strategy, MigrationStrategy.DIRECT_REPLACEMENT.value)
        self.assertEqual(g.migration_priority, MigrationPriority.HIGH.value)
        self.assertFalse(g.manual_review_required)

    def test_mg008_ecdsa_verify(self):
        """MG008: ECDSA VERIFY -> ML-DSA, DIRECT_PQC_MIGRATION."""
        f = _make_finding("MG008", "ECDSA", "VERIFY", "P-256")
        c = _make_conf("MG008")
        r = _make_risk("MG008", "HIGH")
        p = _make_pqc(
            "MG008",
            "ECDSA",
            "VERIFY",
            "MIGRATE_TO_SIGNATURE_PQC",
            "ML-DSA",
            (),
            strat="PURE_PQC",
            prio="HIGH",
            var="P-256",
        )
        g = self.pipeline.generate_guidance(f, c, r, p)

        self.assertEqual(g.finding_id, "MG008")
        self.assertEqual(g.guidance_type, GuidanceType.DIRECT_PQC_MIGRATION.value)
        self.assertEqual(g.recommended_target, "ML-DSA")
        self.assertEqual(g.alternate_targets, ())
        self.assertEqual(g.migration_strategy, MigrationStrategy.DIRECT_REPLACEMENT.value)
        self.assertEqual(g.migration_priority, MigrationPriority.HIGH.value)
        self.assertFalse(g.manual_review_required)

    def test_mg009_ecdsa_key_generation(self):
        """MG009: ECDSA KEY GENERATION -> ML-DSA, DIRECT_PQC_MIGRATION."""
        f = _make_finding("MG009", "ECDSA", "KEY_GENERATION", "P-256")
        c = _make_conf("MG009")
        r = _make_risk("MG009", "HIGH")
        p = _make_pqc(
            "MG009",
            "ECDSA",
            "KEY_GENERATION",
            "MIGRATE_TO_SIGNATURE_PQC",
            "ML-DSA",
            (),
            strat="PURE_PQC",
            prio="HIGH",
            var="P-256",
        )
        g = self.pipeline.generate_guidance(f, c, r, p)

        self.assertEqual(g.finding_id, "MG009")
        self.assertEqual(g.guidance_type, GuidanceType.DIRECT_PQC_MIGRATION.value)
        self.assertEqual(g.recommended_target, "ML-DSA")
        self.assertEqual(g.alternate_targets, ())
        self.assertEqual(g.migration_strategy, MigrationStrategy.DIRECT_REPLACEMENT.value)
        self.assertEqual(g.migration_priority, MigrationPriority.HIGH.value)
        self.assertFalse(g.manual_review_required)

    def test_mg010_ecdh_key_agreement(self):
        """MG010: ECDH KEY AGREEMENT -> ML-KEM, HYBRID_TRANSITION."""
        f = _make_finding("MG010", "ECDH", "KEY_AGREEMENT", "P-256")
        c = _make_conf("MG010")
        r = _make_risk("MG010", "HIGH")
        p = _make_pqc(
            "MG010",
            "ECDH",
            "KEY_AGREEMENT",
            "MIGRATE_TO_KEY_ESTABLISHMENT_PQC",
            "ML-KEM",
            (),
            strat="HYBRID_TRANSITIONAL",
            prio="HIGH",
            var="P-256",
        )
        g = self.pipeline.generate_guidance(f, c, r, p)

        self.assertEqual(g.finding_id, "MG010")
        self.assertEqual(g.guidance_type, GuidanceType.HYBRID_TRANSITION.value)
        self.assertEqual(g.recommended_target, "ML-KEM")
        self.assertEqual(g.alternate_targets, ())
        self.assertEqual(g.migration_strategy, MigrationStrategy.HYBRID.value)
        self.assertEqual(g.migration_priority, MigrationPriority.HIGH.value)
        self.assertFalse(g.manual_review_required)

    def test_mg011_ecdh_key_generation(self):
        """MG011: ECDH KEY GENERATION -> ML-KEM, HYBRID_TRANSITION."""
        f = _make_finding("MG011", "ECDH", "KEY_GENERATION", "P-256")
        c = _make_conf("MG011")
        r = _make_risk("MG011", "HIGH")
        p = _make_pqc(
            "MG011",
            "ECDH",
            "KEY_GENERATION",
            "MIGRATE_TO_KEY_ESTABLISHMENT_PQC",
            "ML-KEM",
            (),
            strat="HYBRID_TRANSITIONAL",
            prio="HIGH",
            var="P-256",
        )
        g = self.pipeline.generate_guidance(f, c, r, p)

        self.assertEqual(g.finding_id, "MG011")
        self.assertEqual(g.guidance_type, GuidanceType.HYBRID_TRANSITION.value)
        self.assertEqual(g.recommended_target, "ML-KEM")
        self.assertEqual(g.alternate_targets, ())
        self.assertEqual(g.migration_strategy, MigrationStrategy.HYBRID.value)
        self.assertEqual(g.migration_priority, MigrationPriority.HIGH.value)
        self.assertFalse(g.manual_review_required)

    def test_mg012_aes_256(self):
        """MG012: AES 256 -> NO_ACTION, target None."""
        f = _make_finding("MG012", "AES", "ENCRYPT", "256")
        c = _make_conf("MG012")
        r = _make_risk("MG012", "LOW")
        p = _make_pqc(
            "MG012",
            "AES",
            "ENCRYPT",
            "NO_PQC_MIGRATION_REQUIRED",
            None,
            (),
            strat="NOT_APPLICABLE",
            prio="NOT_APPLICABLE",
            var="256",
        )
        g = self.pipeline.generate_guidance(f, c, r, p)

        self.assertEqual(g.finding_id, "MG012")
        self.assertEqual(g.guidance_type, GuidanceType.NO_ACTION.value)
        self.assertIsNone(g.recommended_target)
        self.assertEqual(g.alternate_targets, ())
        self.assertEqual(g.migration_strategy, MigrationStrategy.NOT_APPLICABLE.value)
        self.assertEqual(g.migration_priority, MigrationPriority.NOT_APPLICABLE.value)
        self.assertFalse(g.manual_review_required)

    def test_mg013_aes_128(self):
        """MG013: AES 128 -> SYMMETRIC_KEY_REVIEW, target None."""
        f = _make_finding("MG013", "AES", "ENCRYPT", "128")
        c = _make_conf("MG013")
        r = _make_risk("MG013", "LOW")
        p = _make_pqc(
            "MG013",
            "AES",
            "ENCRYPT",
            "SYMMETRIC_KEY_LENGTH_REVIEW",
            None,
            (),
            strat="NOT_APPLICABLE",
            prio="LOW",
            var="128",
        )
        g = self.pipeline.generate_guidance(f, c, r, p)

        self.assertEqual(g.finding_id, "MG013")
        self.assertEqual(g.guidance_type, GuidanceType.SYMMETRIC_KEY_REVIEW.value)
        self.assertIsNone(g.recommended_target)
        self.assertEqual(g.alternate_targets, ())
        self.assertEqual(g.migration_strategy, MigrationStrategy.NOT_APPLICABLE.value)
        self.assertEqual(g.migration_priority, MigrationPriority.LOW.value)
        self.assertFalse(g.manual_review_required)

    def test_mg014_sha1(self):
        """MG014: SHA1 -> CLASSICAL_REMEDIATION, target None."""
        f = _make_finding("MG014", "SHA1", "HASH")
        c = _make_conf("MG014")
        r = _make_risk("MG014", "HIGH")
        p = _make_pqc(
            "MG014",
            "SHA1",
            "HASH",
            "NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY",
            None,
            (),
            strat="NOT_APPLICABLE",
            prio="HIGH",
        )
        g = self.pipeline.generate_guidance(f, c, r, p)

        self.assertEqual(g.finding_id, "MG014")
        self.assertEqual(g.guidance_type, GuidanceType.CLASSICAL_REMEDIATION.value)
        self.assertIsNone(g.recommended_target)
        self.assertEqual(g.alternate_targets, ())
        self.assertEqual(g.migration_strategy, MigrationStrategy.NOT_APPLICABLE.value)
        self.assertEqual(g.migration_priority, MigrationPriority.HIGH.value)
        self.assertFalse(g.manual_review_required)

    def test_mg015_triple_des(self):
        """MG015: TripleDES -> CLASSICAL_REMEDIATION, target None."""
        f = _make_finding("MG015", "TripleDES", "ENCRYPT")
        c = _make_conf("MG015")
        r = _make_risk("MG015", "HIGH")
        p = _make_pqc(
            "MG015",
            "TripleDES",
            "ENCRYPT",
            "NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY",
            None,
            (),
            strat="NOT_APPLICABLE",
            prio="HIGH",
        )
        g = self.pipeline.generate_guidance(f, c, r, p)

        self.assertEqual(g.finding_id, "MG015")
        self.assertEqual(g.guidance_type, GuidanceType.CLASSICAL_REMEDIATION.value)
        self.assertIsNone(g.recommended_target)
        self.assertEqual(g.alternate_targets, ())
        self.assertEqual(g.migration_strategy, MigrationStrategy.NOT_APPLICABLE.value)
        self.assertEqual(g.migration_priority, MigrationPriority.HIGH.value)
        self.assertFalse(g.manual_review_required)

    def test_mg016_unknown_algorithm(self):
        """MG016: UNKNOWN ALGORITHM -> MANUAL_REVIEW, target None, review required."""
        f = _make_finding("MG016", "UNKNOWN", "ENCRYPT")
        c = _make_conf("MG016", score=0.0, cls_name="UNKNOWN")
        r = _make_risk("MG016", "HIGH")
        p = _make_pqc(
            "MG016",
            "UNKNOWN",
            "ENCRYPT",
            "UNKNOWN_ALGORITHM",
            None,
            (),
            strat="NOT_APPLICABLE",
            prio="HIGH",
            review=True,
        )
        g = self.pipeline.generate_guidance(f, c, r, p)

        self.assertEqual(g.finding_id, "MG016")
        self.assertEqual(g.guidance_type, GuidanceType.MANUAL_REVIEW.value)
        self.assertIsNone(g.recommended_target)
        self.assertEqual(g.alternate_targets, ())
        self.assertEqual(g.migration_strategy, MigrationStrategy.NOT_APPLICABLE.value)
        self.assertEqual(g.migration_priority, MigrationPriority.HIGH.value)
        self.assertTrue(g.manual_review_required)

    def test_mg017_unknown_operation(self):
        """MG017: UNKNOWN OPERATION -> MANUAL_REVIEW, target None, review required."""
        f = _make_finding("MG017", "RSA", "UNKNOWN", "2048")
        c = _make_conf("MG017")
        r = _make_risk("MG017", "HIGH")
        p = _make_pqc(
            "MG017",
            "RSA",
            "UNKNOWN",
            "UNKNOWN_OPERATION",
            None,
            (),
            strat="NOT_APPLICABLE",
            prio="HIGH",
            review=True,
            var="2048",
        )
        g = self.pipeline.generate_guidance(f, c, r, p)

        self.assertEqual(g.finding_id, "MG017")
        self.assertEqual(g.guidance_type, GuidanceType.MANUAL_REVIEW.value)
        self.assertIsNone(g.recommended_target)
        self.assertEqual(g.alternate_targets, ())
        self.assertEqual(g.migration_strategy, MigrationStrategy.NOT_APPLICABLE.value)
        self.assertEqual(g.migration_priority, MigrationPriority.HIGH.value)
        self.assertTrue(g.manual_review_required)

    def test_mg018_rsa_sign_low_confidence_corroborated(self):
        """MG018: RSA SIGN + LOW CONFIDENCE + RUNTIME CORROBORATED -> ML-DSA, review required, runtime validation."""
        f = _make_finding("MG018", "RSA", "SIGN", "2048")
        c = _make_conf("MG018", score=0.40, cls_name="POSSIBLE")
        r = _make_risk("MG018", "HIGH")
        p = _make_pqc(
            "MG018",
            "RSA",
            "SIGN",
            "MIGRATE_TO_SIGNATURE_PQC",
            "ML-DSA",
            (),
            strat="PURE_PQC",
            prio="HIGH",
            var="2048",
        )
        rt = RuntimeComparisonResult(
            finding_id="MG018",
            observation_id="obs_18",
            outcome="CORROBORATED",
            explanation="Live corroborated observation.",
        )
        g = self.pipeline.generate_guidance(f, c, r, p, runtime_status=rt)

        self.assertEqual(g.finding_id, "MG018")
        self.assertEqual(g.guidance_type, GuidanceType.DIRECT_PQC_MIGRATION.value)
        self.assertEqual(g.recommended_target, "ML-DSA")
        self.assertEqual(g.alternate_targets, ())
        self.assertEqual(g.migration_strategy, MigrationStrategy.DIRECT_REPLACEMENT.value)
        self.assertEqual(g.migration_priority, MigrationPriority.HIGH.value)
        self.assertEqual(g.runtime_status, RuntimeStatus.CORROBORATED.value)
        self.assertTrue(g.manual_review_required)
        self.assertTrue(
            any("runtime handshake and traffic verification" in v for v in g.validation_steps)
        )

    def test_mg019_rsa_sign_shadow(self):
        """MG019: RSA SIGN + SHADOW -> ML-DSA, runtime_status SHADOW, unexercised path check."""
        f = _make_finding("MG019", "RSA", "SIGN", "2048")
        c = _make_conf("MG019")
        r = _make_risk("MG019", "HIGH")
        p = _make_pqc(
            "MG019",
            "RSA",
            "SIGN",
            "MIGRATE_TO_SIGNATURE_PQC",
            "ML-DSA",
            (),
            strat="PURE_PQC",
            prio="HIGH",
            var="2048",
        )
        rt = RuntimeComparisonResult(
            finding_id="MG019",
            observation_id=None,
            outcome="STATIC_ONLY_UNVERIFIED",
            explanation="Unobserved during window.",
        )
        g = self.pipeline.generate_guidance(f, c, r, p, runtime_status=rt)

        self.assertEqual(g.finding_id, "MG019")
        self.assertEqual(g.guidance_type, GuidanceType.DIRECT_PQC_MIGRATION.value)
        self.assertEqual(g.recommended_target, "ML-DSA")
        self.assertEqual(g.alternate_targets, ())
        self.assertEqual(g.migration_strategy, MigrationStrategy.DIRECT_REPLACEMENT.value)
        self.assertEqual(g.migration_priority, MigrationPriority.HIGH.value)
        self.assertEqual(g.runtime_status, RuntimeStatus.SHADOW.value)
        self.assertFalse(g.manual_review_required)
        self.assertTrue(
            any("inactive, conditional, test, fallback, or unexercised" in chk for chk in g.pre_migration_checks)
        )

    def test_mg020_rsa_runtime_only(self):
        """MG020: RSA RUNTIME ONLY -> MANUAL_REVIEW, target None, runtime_status RUNTIME_ONLY, review required."""
        f = _make_finding("MG020", "RSA", "SIGN", "2048")
        c = _make_conf("MG020")
        r = _make_risk("MG020", "HIGH")
        p = _make_pqc(
            "MG020",
            "RSA",
            "SIGN",
            "MIGRATE_TO_SIGNATURE_PQC",
            "ML-DSA",
            (),
            strat="PURE_PQC",
            prio="HIGH",
            var="2048",
        )
        rt = RuntimeComparisonResult(
            finding_id=None,
            observation_id="obs_20",
            outcome="RUNTIME_ONLY_UNMAPPED",
            explanation="Runtime observation without static finding.",
        )
        g = self.pipeline.generate_guidance(f, c, r, p, runtime_status=rt)

        self.assertEqual(g.finding_id, "MG020")
        self.assertEqual(g.guidance_type, GuidanceType.MANUAL_REVIEW.value)
        self.assertIsNone(g.recommended_target)
        self.assertEqual(g.alternate_targets, ())
        self.assertEqual(g.migration_strategy, MigrationStrategy.NOT_APPLICABLE.value)
        self.assertEqual(g.migration_priority, MigrationPriority.HIGH.value)
        self.assertEqual(g.runtime_status, RuntimeStatus.RUNTIME_ONLY.value)
        self.assertTrue(g.manual_review_required)
        self.assertIn("static_code_mapping", g.unknown_factors)
        self.assertTrue(
            any("generated code, external dependencies, configuration" in act for act in g.recommended_actions)
        )


class TestUpstreamImmutability(unittest.TestCase):
    """
    Test that all upstream intelligence contract objects consumed by Migration Guidance
    remain strictly unmutated after guidance generation.

    Note on EvidenceResult:
    Migration Guidance is strictly downstream of Confidence, Risk, and PQC. It directly consumes
    ConfidenceResult (which summarizes evidence via supporting_evidence), not EvidenceResult.
    Therefore, EvidenceResult is not an input to MigrationPipeline.generate_guidance().
    """

    def setUp(self):
        self.pipeline = MigrationPipeline()

    def test_upstream_immutability_all_consumed_objects(self):
        """Verify zero mutation across CryptoFinding, ConfidenceResult, RiskAssessment, PQCRecommendation, and RuntimeComparisonResult."""
        f = _make_finding("IMMUT_01", "RSA", "SIGN", "2048")
        c = _make_conf("IMMUT_01", score=0.95, cls_name="CONFIRMED")
        r = _make_risk("IMMUT_01", "HIGH")
        p = _make_pqc(
            "IMMUT_01",
            "RSA",
            "SIGN",
            "MIGRATE_TO_SIGNATURE_PQC",
            "ML-DSA",
            ("SLH-DSA",),
            strat="PURE_PQC",
            prio="HIGH",
            var="2048",
        )
        rt = RuntimeComparisonResult(
            finding_id="IMMUT_01",
            observation_id="obs_immut",
            outcome="CORROBORATED",
            explanation="Validated live traffic.",
            matched_algorithms=("RSA",),
        )

        # Deep snapshots of all 5 objects before execution
        f_snapshot = copy.deepcopy(f)
        c_snapshot = copy.deepcopy(c)
        r_snapshot = copy.deepcopy(r)
        p_snapshot = copy.deepcopy(p)
        rt_snapshot = copy.deepcopy(rt)

        # Execute guidance generation
        guidance = self.pipeline.generate_guidance(f, c, r, p, runtime_status=rt)

        # 1. Assert CryptoFinding was not mutated (including nested evidence_sources list)
        self.assertEqual(f, f_snapshot)
        self.assertEqual(f.id, f_snapshot.id)
        self.assertEqual(f.algorithm, f_snapshot.algorithm)
        self.assertEqual(f.operation, f_snapshot.operation)
        self.assertEqual(f.variant, f_snapshot.variant)
        self.assertEqual(f.evidence_sources, f_snapshot.evidence_sources)

        # 2. Assert ConfidenceResult was not mutated (including supporting_evidence tuple)
        self.assertEqual(c, c_snapshot)
        self.assertEqual(c.finding_id, c_snapshot.finding_id)
        self.assertEqual(c.confidence_score, c_snapshot.confidence_score)
        self.assertEqual(c.classification, c_snapshot.classification)
        self.assertEqual(c.supporting_evidence, c_snapshot.supporting_evidence)

        # 3. Assert RiskAssessment was not mutated (including nested risk_factors)
        self.assertEqual(r, r_snapshot)
        self.assertEqual(r.finding_id, r_snapshot.finding_id)
        self.assertEqual(r.overall_risk_classification, r_snapshot.overall_risk_classification)
        self.assertEqual(r.assessment_state, r_snapshot.assessment_state)
        self.assertEqual(r.contextual_priority_score, r_snapshot.contextual_priority_score)
        self.assertEqual(r.risk_factors, r_snapshot.risk_factors)

        # 4. Assert PQCRecommendation was not mutated (including alternate_candidates tuple)
        self.assertEqual(p, p_snapshot)
        self.assertEqual(p.finding_id, p_snapshot.finding_id)
        self.assertEqual(p.primary_candidate, p_snapshot.primary_candidate)
        self.assertEqual(p.alternate_candidates, p_snapshot.alternate_candidates)
        self.assertEqual(p.migration_priority, p_snapshot.migration_priority)
        self.assertEqual(p.migration_strategy, p_snapshot.migration_strategy)

        # 5. Assert RuntimeComparisonResult was not mutated (including matched_algorithms tuple)
        self.assertEqual(rt, rt_snapshot)
        self.assertEqual(rt.finding_id, rt_snapshot.finding_id)
        self.assertEqual(rt.observation_id, rt_snapshot.observation_id)
        self.assertEqual(rt.outcome, rt_snapshot.outcome)
        self.assertEqual(rt.matched_algorithms, rt_snapshot.matched_algorithms)

    def test_invariants_determinism_and_no_recomputation(self):
        """Verify determinism: identical inputs always produce byte-for-byte identical guidance."""
        f = _make_finding("INV_01", "RSA", "SIGN", "2048")
        c = _make_conf("INV_01")
        r = _make_risk("INV_01", "HIGH")
        p = _make_pqc(
            "INV_01",
            "RSA",
            "SIGN",
            "MIGRATE_TO_SIGNATURE_PQC",
            "ML-DSA",
            ("SLH-DSA",),
            strat="PURE_PQC",
            prio="HIGH",
            var="2048",
        )

        g1 = self.pipeline.generate_guidance(f, c, r, p)
        g2 = self.pipeline.generate_guidance(f, c, r, p)

        self.assertEqual(g1, g2)
        self.assertEqual(g1.to_json(), g2.to_json())
        self.assertEqual(g1.explanation, g2.explanation)


if __name__ == "__main__":
    unittest.main()
