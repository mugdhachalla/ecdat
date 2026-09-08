"""
Unit tests for Unknown and Uncertainty Handling in ECDAT Risk Engine.

Authoritative source of truth: docs/risk_model_specification.md (Sections 15, 16)
Model Version: ECDAT_RISK_V1
"""

from types import SimpleNamespace
import unittest

from analysis.intelligence.contracts.evidence_contract import ConfidenceResult
from analysis.intelligence.contracts.risk_contract import (
    BusinessCriticality,
    CryptographicSeverity,
    DataSensitivity,
    ExternalExposure,
    QuantumUrgency,
    RiskAssessmentState,
    RiskContext,
)
from analysis.intelligence.risk.pipeline import RiskEngine


class TestUnknownHandling(unittest.TestCase):
    """Test suite verifying 'Unknown != Low' and explicit uncertainty handling."""

    def setUp(self):
        self.engine = RiskEngine()

    def test_01_fully_known_inputs_yield_assessed_state(self):
        """When all inputs are known and confidence is high, assessment_state must be ASSESSED."""
        finding = SimpleNamespace(id="finding_1", algorithm="RSA", operation="SIGN", file="auth.py", line=10)
        conf = ConfidenceResult(
            finding_id="finding_1",
            confidence_score=0.90,
            classification="CONFIRMED",
            supporting_evidence=("SOURCE_CODE", "CONFIGURATION"),
            explanation="Strong multi-source evidence.",
        )
        context = RiskContext(
            protection_lifetime=5.0,
            migration_time=2.0,
            quantum_planning_horizon=10.0,
            business_criticality=BusinessCriticality.HIGH,
            data_sensitivity=DataSensitivity.HIGH,
            external_exposure=ExternalExposure.EXTERNAL,
        )
        assessment = self.engine.assess(finding, conf, context)

        self.assertEqual(assessment.assessment_state, RiskAssessmentState.ASSESSED.value)
        self.assertEqual(assessment.unknown_factors, ())
        self.assertAlmostEqual(assessment.quantum_exposure_ratio, 0.70, places=2)

    def test_02_unknown_algorithm_yields_uncertain_and_tracks_algorithm_policy(self):
        """Unrecognized algorithm must yield UNKNOWN severity, UNCERTAIN state, and track algorithm_policy."""
        finding = SimpleNamespace(id="finding_2", algorithm="CUSTOM_UNKNOWN_ALGO", operation="ENCRYPT", file="lib.py", line=5)
        conf = ConfidenceResult(
            finding_id="finding_2",
            confidence_score=0.90,
            classification="CONFIRMED",
            supporting_evidence=("SOURCE_CODE",),
            explanation="Valid finding but unknown algo.",
        )
        context = RiskContext(
            business_criticality=BusinessCriticality.HIGH,
            data_sensitivity=DataSensitivity.HIGH,
            external_exposure=ExternalExposure.EXTERNAL,
        )
        assessment = self.engine.assess(finding, conf, context)

        self.assertEqual(assessment.cryptographic_severity, CryptographicSeverity.UNKNOWN.value)
        self.assertEqual(assessment.assessment_state, RiskAssessmentState.UNCERTAIN.value)
        self.assertIn("algorithm_policy", assessment.unknown_factors)

    def test_03_missing_quantum_parameters_yields_unknown_urgency_and_none_qer(self):
        """Quantum-vulnerable primitive with missing X, Y, or Z yields UNKNOWN urgency, None QER, and tracks parameters."""
        finding = SimpleNamespace(id="finding_3", algorithm="RSA", operation="SIGN", file="jwt.py", line=40)
        conf = ConfidenceResult(
            finding_id="finding_3",
            confidence_score=0.85,
            classification="CONFIRMED",
            supporting_evidence=("SOURCE_CODE",),
            explanation="Confirmed RSA.",
        )
        # Missing protection_lifetime and quantum_planning_horizon
        context = RiskContext(
            migration_time=3.0,
            business_criticality=BusinessCriticality.CRITICAL,
            data_sensitivity=DataSensitivity.CRITICAL,
            external_exposure=ExternalExposure.INTERNET_FACING,
        )
        assessment = self.engine.assess(finding, conf, context)

        self.assertEqual(assessment.quantum_urgency, QuantumUrgency.UNKNOWN.value)
        self.assertIsNone(assessment.quantum_exposure_ratio)
        self.assertEqual(assessment.assessment_state, RiskAssessmentState.UNCERTAIN.value)
        self.assertIn("protection_lifetime", assessment.unknown_factors)
        self.assertIn("quantum_planning_horizon", assessment.unknown_factors)

    def test_04_missing_context_factors_tracked_in_unknown_factors(self):
        """Missing contextual factors (BC, DS, EE) are explicitly identified in unknown_factors."""
        finding = SimpleNamespace(id="finding_4", algorithm="AES", operation="ENCRYPT", file="cipher.py", line=20)
        conf = ConfidenceResult(
            finding_id="finding_4",
            confidence_score=0.95,
            classification="CONFIRMED",
            supporting_evidence=("SOURCE_CODE",),
            explanation="AES confirmed.",
        )
        # Context has only business_criticality; data_sensitivity and external_exposure missing
        context = RiskContext(business_criticality=BusinessCriticality.HIGH)
        assessment = self.engine.assess(finding, conf, context)

        self.assertEqual(assessment.assessment_state, RiskAssessmentState.UNCERTAIN.value)
        self.assertIn("data_sensitivity", assessment.unknown_factors)
        self.assertIn("external_exposure", assessment.unknown_factors)
        self.assertNotIn("business_criticality", assessment.unknown_factors)

    def test_05_low_confidence_forces_uncertain_state_without_lowering_risk(self):
        """Low evidential confidence forces assessment_state = UNCERTAIN but preserves potential overall risk."""
        finding = SimpleNamespace(id="finding_5", algorithm="TripleDES", operation="ENCRYPT", file="legacy.py", line=1)
        conf = ConfidenceResult(
            finding_id="finding_5",
            confidence_score=0.28,
            classification="UNKNOWN",
            supporting_evidence=("DEPENDENCY",),
            explanation="Single weak dependency capability.",
        )
        context = RiskContext(
            business_criticality=BusinessCriticality.HIGH,
            data_sensitivity=DataSensitivity.HIGH,
            external_exposure=ExternalExposure.EXTERNAL,
        )
        assessment = self.engine.assess(finding, conf, context)

        self.assertEqual(assessment.confidence_score, 0.28)
        self.assertEqual(assessment.confidence_classification, "UNKNOWN")
        self.assertEqual(assessment.assessment_state, RiskAssessmentState.UNCERTAIN.value)
        # Risk must NOT be demoted to LOW by low confidence; Intrinsic HIGH + Context HIGH -> Overall HIGH
        self.assertEqual(assessment.overall_risk_classification, "HIGH")

    def test_06_confidence_below_point_six_triggers_uncertain(self):
        """Confidence score < 0.60 forces UNCERTAIN even if classification is PROBABLE."""
        finding = SimpleNamespace(id="finding_6", algorithm="AES", operation="ENCRYPT", file="test.py", line=1)
        conf = ConfidenceResult(
            finding_id="finding_6",
            confidence_score=0.55,
            classification="PROBABLE",
            supporting_evidence=("SOURCE_CODE",),
            explanation="Medium confidence.",
        )
        context = RiskContext(
            business_criticality=BusinessCriticality.LOW,
            data_sensitivity=DataSensitivity.LOW,
            external_exposure=ExternalExposure.INTERNAL,
        )
        assessment = self.engine.assess(finding, conf, context)
        self.assertEqual(assessment.assessment_state, RiskAssessmentState.UNCERTAIN.value)


if __name__ == "__main__":
    unittest.main()

