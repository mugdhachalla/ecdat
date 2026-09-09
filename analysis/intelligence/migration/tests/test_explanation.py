"""
Tests for Deterministic Explanation Builder in ECDAT Migration Guidance Engine.

Validates that:
1. Explanations conform strictly to the deterministic 8-section template in exact order.
2. Explanations end with the verbatim advisory non-LLM disclaimer.
3. Identical inputs produce byte-for-byte identical explanations (determinism).
4. Explanations accurately contextualize different guidance types, runtime states,
   and evidential confidence levels.
"""

from dataclasses import dataclass
from typing import Optional, Tuple
import unittest

from analysis.intelligence.migration.explanation import (
    ADVISORY_DISCLAIMER,
    build_explanation,
)
from analysis.intelligence.migration.guidance import DeterministicMigrationStrategy
from analysis.intelligence.migration.models import (
    GuidanceType,
    MigrationPriority,
    MigrationStrategy,
    RuntimeStatus,
)


@dataclass
class MockFinding:
    id: str = "crypto_exp_1"
    algorithm: str = "RSA"
    variant: Optional[str] = "2048"
    operation: str = "SIGN"
    purpose: str = "AUTHENTICATION"
    file: str = "security/signer.py"
    line: int = 100


@dataclass
class MockConfidence:
    finding_id: str = "crypto_exp_1"
    confidence_score: float = 0.95
    classification: str = "CONFIRMED"


@dataclass
class MockRisk:
    finding_id: str = "crypto_exp_1"
    overall_risk_classification: str = "HIGH"
    assessment_state: str = "ASSESSED"
    confidence_score: float = 0.95
    confidence_classification: str = "CONFIRMED"


@dataclass
class MockPQC:
    finding_id: str = "crypto_exp_1"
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


class TestExplanationBuilder(unittest.TestCase):
    """Test 8-section explanation template and advisory disclaimer."""

    def setUp(self):
        self.strategy = DeterministicMigrationStrategy()

    def test_01_all_8_sections_present_in_exact_order(self):
        """Verify presence and strict ordering of all 8 sections."""
        guidance = self.strategy.generate_guidance(
            MockFinding(), MockConfidence(), MockRisk(), MockPQC()
        )
        exp = guidance.explanation

        section_headers = [
            "1. Finding Summary:",
            "2. Current Cryptographic Role:",
            "3. Risk and Migration Priority Context:",
            "4. Recommended Target:",
            "5. Reason for Guidance:",
            "6. Required Engineering Actions:",
            "7. Validation and Completion Criteria:",
            "8. Unknowns and Manual Review:",
        ]

        last_pos = -1
        for header in section_headers:
            pos = exp.find(header)
            self.assertNotEqual(
                pos, -1, f"Missing expected section header '{header}' in explanation."
            )
            self.assertGreater(
                pos,
                last_pos,
                f"Section header '{header}' out of sequence in explanation.",
            )
            last_pos = pos

    def test_02_advisory_disclaimer_at_end(self):
        """Verify explanation ends with exact verbatim non-LLM disclaimer."""
        guidance = self.strategy.generate_guidance(
            MockFinding(), MockConfidence(), MockRisk(), MockPQC()
        )
        exp = guidance.explanation

        expected_disclaimer = (
            "ECDAT provides advisory migration guidance only and does not perform "
            "cryptographic implementation, key generation, signing, encryption, "
            "source modification, or production configuration changes."
        )
        self.assertEqual(ADVISORY_DISCLAIMER, expected_disclaimer)
        self.assertTrue(
            exp.endswith(expected_disclaimer),
            "Explanation does not end with the mandatory advisory disclaimer.",
        )

    def test_03_determinism_identical_runs_match_byte_for_byte(self):
        """Verify that identical inputs produce byte-for-byte identical output strings."""
        g1 = self.strategy.generate_guidance(
            MockFinding(), MockConfidence(), MockRisk(), MockPQC()
        )
        g2 = self.strategy.generate_guidance(
            MockFinding(), MockConfidence(), MockRisk(), MockPQC()
        )
        self.assertEqual(g1.explanation, g2.explanation)

    def test_04_rsa_key_generation_ambiguity_in_explanation(self):
        """Verify RSA KEY_GENERATION role ambiguity is clearly explained."""
        finding = MockFinding(algorithm="RSA", operation="KEY_GENERATION")
        pqc = MockPQC(
            input_algorithm="RSA",
            input_operation="KEY_GENERATION",
            primary_candidate=None,
            alternate_candidates=(),
        )
        guidance = self.strategy.generate_guidance(
            finding, MockConfidence(), MockRisk(), pqc
        )

        self.assertIn("Cryptographic role is ambiguous", guidance.explanation)
        self.assertIn("digital signatures", guidance.explanation)
        self.assertIn("key transport/encryption", guidance.explanation)
        self.assertIn("ML-KEM", guidance.explanation)
        self.assertIn("ML-DSA", guidance.explanation)

    def test_05_low_confidence_explanation_content(self):
        """Verify evidential confidence warning appears in Section 8."""
        finding = MockFinding()
        conf = MockConfidence(confidence_score=0.45, classification="POSSIBLE")
        guidance = self.strategy.generate_guidance(
            finding, conf, MockRisk(), MockPQC()
        )

        self.assertIn("Evidential confidence is POSSIBLE (score: 0.4500)", guidance.explanation)
        self.assertIn("manually verified in source code", guidance.explanation)

    def test_06_runtime_states_in_explanation(self):
        """Verify runtime contexts are reflected in Section 6 or Section 7."""
        finding = MockFinding()

        # CORROBORATED -> in Section 7
        g_corrob = self.strategy.generate_guidance(
            finding, MockConfidence(), MockRisk(), MockPQC(), runtime_status="CORROBORATED"
        )
        self.assertIn("[Runtime Validation]", g_corrob.explanation)
        self.assertIn("Perform runtime handshake and traffic verification", g_corrob.explanation)

        # SHADOW -> in Section 6
        g_shadow = self.strategy.generate_guidance(
            finding, MockConfidence(), MockRisk(), MockPQC(), runtime_status="SHADOW"
        )
        self.assertIn("[Runtime] The cryptography was not observed", g_shadow.explanation)

        # MISMATCH -> in Section 6
        g_mismatch = self.strategy.generate_guidance(
            finding, MockConfidence(), MockRisk(), MockPQC(), runtime_status="MISMATCH"
        )
        self.assertIn("configuration discrepancy", g_mismatch.explanation)

        # RUNTIME_ONLY -> in Section 6
        g_rt = self.strategy.generate_guidance(
            finding, MockConfidence(), MockRisk(), MockPQC(), runtime_status="RUNTIME_ONLY"
        )
        self.assertIn("Observed only at runtime", g_rt.explanation)

    def test_07_symmetric_and_classical_reasons(self):
        """Verify explanation reasons for symmetric and classical remediation."""
        # AES 256 -> NO_ACTION
        f_aes256 = MockFinding(algorithm="AES", variant="256", operation="ENCRYPT")
        pqc_aes256 = MockPQC(
            input_algorithm="AES",
            input_variant="256",
            input_operation="ENCRYPT",
            primary_candidate=None,
            alternate_candidates=(),
            recommended_action="NO_ACTION",
            migration_strategy="NOT_APPLICABLE",
        )
        g_aes256 = self.strategy.generate_guidance(
            f_aes256, MockConfidence(), MockRisk(), pqc_aes256
        )
        self.assertIn("adequate security under current post-quantum guidelines", g_aes256.explanation)

        # AES 128 -> SYMMETRIC_KEY_REVIEW
        f_aes128 = MockFinding(algorithm="AES", variant="128", operation="ENCRYPT")
        pqc_aes128 = MockPQC(
            input_algorithm="AES",
            input_variant="128",
            input_operation="ENCRYPT",
            primary_candidate=None,
            alternate_candidates=(),
            recommended_action="SYMMETRIC_KEY_REVIEW",
            migration_strategy="NOT_APPLICABLE",
        )
        g_aes128 = self.strategy.generate_guidance(
            f_aes128, MockConfidence(), MockRisk(), pqc_aes128
        )
        self.assertIn("Grover's algorithm effectively halves symmetric security margins", g_aes128.explanation)

        # SHA1 -> CLASSICAL_REMEDIATION
        f_sha1 = MockFinding(algorithm="SHA1", operation="HASH")
        pqc_sha1 = MockPQC(
            input_algorithm="SHA1",
            input_operation="HASH",
            primary_candidate=None,
            alternate_candidates=(),
            recommended_action="CLASSICAL_REMEDIATION",
            migration_strategy="NOT_APPLICABLE",
        )
        g_sha1 = self.strategy.generate_guidance(
            f_sha1, MockConfidence(), MockRisk(), pqc_sha1
        )
        self.assertIn("known classical cryptographic weaknesses", g_sha1.explanation)
        self.assertIn("Remediation is required independently of quantum threats", g_sha1.explanation)


if __name__ == "__main__":
    unittest.main()

