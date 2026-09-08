"""
Integration tests for the ECDAT PQC Engine pipeline.

Uses the real CryptoFinding (analysis/normalization/findings.py) and real
RiskAssessment (analysis/intelligence/contracts/risk_contract.py) contract
objects end-to-end, verifying:
- Confidence orthogonality (spec Section 15 / task Section 23).
- Risk priority pass-through (spec Section 13 / task Section 22).
- Uncertain risk assessment state preservation (spec Section 16 / task Section 24).
- Read-only consumption: neither CryptoFinding nor RiskAssessment is mutated.
- Strategy replacement (Dependency Inversion Principle).
- Invalid input handling (empty algorithm/operation).
- Model version enforcement.
- Batch recommendation.
"""

from dataclasses import FrozenInstanceError
from pathlib import Path
import sys
import unittest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from analysis.normalization.findings import CryptoFinding
from analysis.intelligence.contracts.pqc_contract import PQC_MODEL_VERSION, PQCRecommendation
from analysis.intelligence.contracts.risk_contract import RiskAssessment, RiskFactors
from analysis.intelligence.pqc import PQCEngine
from analysis.intelligence.pqc.base import PQCMappingStrategy


class TestPQCPipelineIntegration(unittest.TestCase):
    """End-to-end integration tests using real upstream contract objects."""

    def setUp(self):
        self.engine = PQCEngine()

    def _build_risk_assessment(
        self,
        finding_id: str,
        overall_risk_classification: str,
        confidence_score: float = 0.90,
        confidence_classification: str = "CONFIRMED",
        assessment_state: str = "ASSESSED",
    ) -> RiskAssessment:
        return RiskAssessment(
            finding_id=finding_id,
            cryptographic_severity="HIGH",
            quantum_urgency="MODERATE",
            quantum_exposure_ratio=0.70,
            contextual_priority_score=0.50,
            contextual_priority_classification="HIGH",
            overall_risk_classification=overall_risk_classification,
            confidence_score=confidence_score,
            confidence_classification=confidence_classification,
            assessment_state=assessment_state,
            explanation="Test risk assessment for PQC pipeline integration tests.",
            risk_factors=RiskFactors(),
            unknown_factors=(),
        )

    # --------------------------------------------------------------------------
    # Full real-contract integration
    # --------------------------------------------------------------------------
    def test_01_full_crypto_finding_integration(self):
        finding = CryptoFinding.create(
            asset="auth", algorithm="RSA", operation="SIGN",
            file_path="auth/auth.py", line=29, variant="2048",
        )
        risk = self._build_risk_assessment(finding.id, "HIGH")

        rec = self.engine.recommend(finding, risk)

        self.assertIsInstance(rec, PQCRecommendation)
        self.assertEqual(rec.finding_id, finding.id)
        self.assertEqual(rec.model_version, PQC_MODEL_VERSION)
        self.assertEqual(rec.recommended_action, "MIGRATE_TO_SIGNATURE_PQC")
        self.assertEqual(rec.primary_candidate, "ML-DSA")
        self.assertEqual(rec.alternate_candidates, ("SLH-DSA",))
        self.assertEqual(rec.migration_priority, "HIGH")

    def test_02_engine_properties(self):
        self.assertEqual(self.engine.strategy_name, "OperationDrivenMappingStrategy")
        self.assertEqual(self.engine.model_version, PQC_MODEL_VERSION)

    # --------------------------------------------------------------------------
    # Confidence orthogonality (task Section 23)
    # --------------------------------------------------------------------------
    def test_03_confidence_orthogonality(self):
        """Identical finding + risk classification, differing only in confidence,
        must produce identical action/candidate/strategy/priority."""
        finding = CryptoFinding.create(
            asset="auth", algorithm="RSA", operation="SIGN",
            file_path="auth/auth.py", line=29, variant="2048",
        )
        high_conf = self._build_risk_assessment(finding.id, "HIGH", confidence_score=0.95, confidence_classification="CONFIRMED")
        low_conf = self._build_risk_assessment(finding.id, "HIGH", confidence_score=0.20, confidence_classification="UNKNOWN")

        rec_high = self.engine.recommend(finding, high_conf)
        rec_low = self.engine.recommend(finding, low_conf)

        self.assertEqual(rec_high.recommended_action, rec_low.recommended_action)
        self.assertEqual(rec_high.primary_candidate, rec_low.primary_candidate)
        self.assertEqual(rec_high.alternate_candidates, rec_low.alternate_candidates)
        self.assertEqual(rec_high.migration_strategy, rec_low.migration_strategy)
        self.assertEqual(rec_high.migration_priority, rec_low.migration_priority)

        # Only the echoed confidence fields (and explanation text) differ
        self.assertNotEqual(rec_high.confidence_score, rec_low.confidence_score)
        self.assertNotEqual(rec_high.confidence_classification, rec_low.confidence_classification)

    # --------------------------------------------------------------------------
    # Risk priority pass-through (task Section 22)
    # --------------------------------------------------------------------------
    def test_04_risk_priority_pass_through_all_tiers(self):
        finding = CryptoFinding.create(
            asset="auth", algorithm="ECDSA", operation="SIGN",
            file_path="auth/sign.py", line=10,
        )
        for risk_level in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
            with self.subTest(risk_level=risk_level):
                risk = self._build_risk_assessment(finding.id, risk_level)
                rec = self.engine.recommend(finding, risk)
                self.assertEqual(rec.migration_priority, risk_level)

    def test_05_no_pqc_action_yields_not_applicable_priority_regardless_of_risk(self):
        finding = CryptoFinding.create(
            asset="payments", algorithm="AES", operation="ENCRYPT",
            file_path="payments/payments.py", line=25, variant="256",
        )
        risk = self._build_risk_assessment(finding.id, "CRITICAL")
        rec = self.engine.recommend(finding, risk)
        self.assertEqual(rec.recommended_action, "NO_PQC_MIGRATION_REQUIRED")
        self.assertEqual(rec.migration_priority, "NOT_APPLICABLE")

    # --------------------------------------------------------------------------
    # Uncertain RiskAssessment state (task Section 24)
    # --------------------------------------------------------------------------
    def test_06_uncertain_risk_state_preserved_not_suppressed(self):
        finding = CryptoFinding.create(
            asset="newservice", algorithm="RSA", operation="SIGN",
            file_path="newservice/handler.py", line=1, variant="2048",
        )
        risk = self._build_risk_assessment(finding.id, "HIGH", assessment_state="UNCERTAIN")
        rec = self.engine.recommend(finding, risk)

        self.assertEqual(rec.risk_assessment_state, "UNCERTAIN")
        # The deterministic PQC mapping is unaffected by risk-context uncertainty
        self.assertEqual(rec.recommended_action, "MIGRATE_TO_SIGNATURE_PQC")
        self.assertFalse(rec.requires_manual_review)

    # --------------------------------------------------------------------------
    # Read-only consumption of inputs
    # --------------------------------------------------------------------------
    def test_07_crypto_finding_not_mutated(self):
        finding = CryptoFinding.create(
            asset="auth", algorithm="RSA", operation="SIGN",
            file_path="auth/auth.py", line=29, variant="2048",
        )
        before = dict(vars(finding))
        risk = self._build_risk_assessment(finding.id, "HIGH")
        self.engine.recommend(finding, risk)
        self.assertEqual(dict(vars(finding)), before)

    def test_08_risk_assessment_not_mutated_and_remains_frozen(self):
        finding = CryptoFinding.create(
            asset="auth", algorithm="RSA", operation="SIGN",
            file_path="auth/auth.py", line=29, variant="2048",
        )
        risk = self._build_risk_assessment(finding.id, "HIGH")
        before = risk.to_dict()
        self.engine.recommend(finding, risk)
        self.assertEqual(risk.to_dict(), before)

        with self.assertRaises(FrozenInstanceError):
            risk.overall_risk_classification = "LOW"

    def test_09_pqc_recommendation_output_is_frozen(self):
        finding = CryptoFinding.create(
            asset="auth", algorithm="RSA", operation="SIGN",
            file_path="auth/auth.py", line=29, variant="2048",
        )
        risk = self._build_risk_assessment(finding.id, "HIGH")
        rec = self.engine.recommend(finding, risk)
        with self.assertRaises(FrozenInstanceError):
            rec.recommended_action = "NO_PQC_MIGRATION_REQUIRED"

    # --------------------------------------------------------------------------
    # Strategy replacement (Dependency Inversion Principle)
    # --------------------------------------------------------------------------
    def test_10_strategy_replacement_dip(self):
        class MockStrategy(PQCMappingStrategy):
            @property
            def strategy_name(self) -> str:
                return "MockPQCStrategy"

            @property
            def model_version(self) -> str:
                return PQC_MODEL_VERSION

            def recommend(self, finding, risk_assessment) -> PQCRecommendation:
                return PQCRecommendation(
                    finding_id="mock-finding",
                    input_algorithm="RSA",
                    input_variant=None,
                    input_operation="SIGN",
                    quantum_vulnerability_status="QUANTUM_VULNERABLE",
                    recommended_action="MIGRATE_TO_SIGNATURE_PQC",
                    primary_candidate="ML-DSA",
                    migration_strategy="PURE_PQC",
                    migration_priority="HIGH",
                    risk_assessment_state="ASSESSED",
                    confidence_score=0.99,
                    confidence_classification="CONFIRMED",
                    requires_manual_review=False,
                    explanation="Mock recommendation.",
                )

        mock_engine = PQCEngine(strategy=MockStrategy())
        self.assertEqual(mock_engine.strategy_name, "MockPQCStrategy")
        rec = mock_engine.recommend(finding=None, risk_assessment=None)
        self.assertEqual(rec.finding_id, "mock-finding")

    # --------------------------------------------------------------------------
    # Invalid input handling (task Section 35: invalid input is a Python
    # exception, distinct from the explicit UNKNOWN_ALGORITHM/UNKNOWN_OPERATION
    # recommendation states)
    # --------------------------------------------------------------------------
    def test_11_empty_algorithm_raises_value_error(self):
        from types import SimpleNamespace
        finding = SimpleNamespace(id="f1", algorithm="", operation="SIGN", variant=None, file="x.py")
        risk = self._build_risk_assessment("f1", "HIGH")
        with self.assertRaises(ValueError):
            self.engine.recommend(finding, risk)

    def test_12_empty_operation_raises_value_error(self):
        from types import SimpleNamespace
        finding = SimpleNamespace(id="f1", algorithm="RSA", operation="", variant=None, file="x.py")
        risk = self._build_risk_assessment("f1", "HIGH")
        with self.assertRaises(ValueError):
            self.engine.recommend(finding, risk)

    def test_13_missing_finding_id_raises_value_error(self):
        from types import SimpleNamespace
        finding = SimpleNamespace(algorithm="RSA", operation="SIGN", variant=None, file="x.py")
        risk = SimpleNamespace(
            overall_risk_classification="HIGH", assessment_state="ASSESSED",
            confidence_score=0.9, confidence_classification="CONFIRMED",
        )
        with self.assertRaises(ValueError):
            self.engine.recommend(finding, risk)

    # --------------------------------------------------------------------------
    # Model version enforcement
    # --------------------------------------------------------------------------
    def test_14_model_version_is_always_ecdat_pqc_v1(self):
        finding = CryptoFinding.create(
            asset="auth", algorithm="AES", operation="ENCRYPT",
            file_path="a.py", line=1, variant="256",
        )
        risk = self._build_risk_assessment(finding.id, "LOW")
        rec = self.engine.recommend(finding, risk)
        self.assertEqual(rec.model_version, "ECDAT_PQC_V1")

    # --------------------------------------------------------------------------
    # Batch recommendation
    # --------------------------------------------------------------------------
    def test_15_recommend_batch(self):
        finding_a = CryptoFinding.create(asset="auth", algorithm="RSA", operation="SIGN", file_path="a.py", line=1, variant="2048")
        finding_b = CryptoFinding.create(asset="payments", algorithm="AES", operation="ENCRYPT", file_path="b.py", line=1, variant="256")
        risk_map = {
            finding_a.id: self._build_risk_assessment(finding_a.id, "HIGH"),
            finding_b.id: self._build_risk_assessment(finding_b.id, "LOW"),
        }
        results = self.engine.recommend_batch([finding_a, finding_b], risk_map)
        self.assertEqual(len(results), 2)
        self.assertEqual(results[finding_a.id].recommended_action, "MIGRATE_TO_SIGNATURE_PQC")
        self.assertEqual(results[finding_b.id].recommended_action, "NO_PQC_MIGRATION_REQUIRED")

    def test_16_recommend_batch_skips_findings_without_risk_assessment(self):
        finding_a = CryptoFinding.create(asset="auth", algorithm="RSA", operation="SIGN", file_path="a.py", line=1, variant="2048")
        finding_b = CryptoFinding.create(asset="payments", algorithm="AES", operation="ENCRYPT", file_path="b.py", line=1, variant="256")
        risk_map = {finding_a.id: self._build_risk_assessment(finding_a.id, "HIGH")}
        results = self.engine.recommend_batch([finding_a, finding_b], risk_map)
        self.assertEqual(len(results), 1)
        self.assertIn(finding_a.id, results)
        self.assertNotIn(finding_b.id, results)


if __name__ == "__main__":
    unittest.main()
