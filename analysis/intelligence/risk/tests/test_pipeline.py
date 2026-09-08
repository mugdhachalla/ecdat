"""
Unit tests for RiskEngine pipeline and orchestration.

Authoritative source of truth: docs/risk_model_specification.md
Model Version: ECDAT_RISK_V1
"""

from types import SimpleNamespace
import unittest

from analysis.intelligence.contracts.evidence_contract import ConfidenceResult
from analysis.intelligence.contracts.risk_contract import (
    RISK_MODEL_VERSION,
    BusinessCriticality,
    DataSensitivity,
    ExternalExposure,
    RiskAssessment,
    RiskAssessmentState,
    RiskContext,
)
from analysis.intelligence.risk.base import RiskAssessmentStrategy
from analysis.intelligence.risk.pipeline import RiskEngine
from analysis.intelligence.risk.strategies.deterministic import DeterministicRiskStrategy


class MockCustomStrategy(RiskAssessmentStrategy):
    """Test stub proving strategy replaceability."""

    @property
    def strategy_name(self) -> str:
        return "MockCustomStrategy"

    @property
    def model_version(self) -> str:
        return RISK_MODEL_VERSION

    def assess(self, finding, confidence_result, context=None):
        return RiskAssessment(
            finding_id=getattr(finding, "id", "mock_id"),
            cryptographic_severity="LOW",
            quantum_urgency="LOW",
            quantum_exposure_ratio=0.00,
            contextual_priority_score=0.10,
            contextual_priority_classification="LOW",
            overall_risk_classification="LOW",
            confidence_score=confidence_result.confidence_score,
            confidence_classification=confidence_result.classification,
            assessment_state=RiskAssessmentState.ASSESSED.value,
            explanation="Mock custom strategy explanation.",
        )


class TestRiskPipeline(unittest.TestCase):
    """Test suite for RiskEngine pipeline coordination and batch operations."""

    def setUp(self):
        self.engine = RiskEngine()

    def test_01_default_strategy_is_deterministic(self):
        """Default strategy must be DeterministicRiskStrategy."""
        self.assertIsInstance(self.engine.strategy, DeterministicRiskStrategy)
        self.assertEqual(self.engine.strategy_name, "DeterministicRiskStrategy")
        self.assertEqual(self.engine.model_version, RISK_MODEL_VERSION)

    def test_02_custom_strategy_injection(self):
        """Custom strategy can be injected into RiskEngine (DIP/OCP)."""
        custom_engine = RiskEngine(strategy=MockCustomStrategy())
        finding = SimpleNamespace(id="f_mock", algorithm="AES")
        conf = ConfidenceResult(
            finding_id="f_mock",
            confidence_score=0.9,
            classification="CONFIRMED",
            supporting_evidence=(),
            explanation="Test",
        )
        res = custom_engine.assess(finding, conf)

        self.assertEqual(custom_engine.strategy_name, "MockCustomStrategy")
        self.assertEqual(res.finding_id, "f_mock")
        self.assertEqual(res.overall_risk_classification, "LOW")

    def test_03_contract_preservation_and_serialization_roundtrip(self):
        """Produced RiskAssessment must correctly roundtrip through JSON serialization."""
        finding = SimpleNamespace(id="f_roundtrip", algorithm="RSA", operation="SIGN", file="main.py", line=10)
        conf = ConfidenceResult(
            finding_id="f_roundtrip",
            confidence_score=0.85,
            classification="CONFIRMED",
            supporting_evidence=("SOURCE_CODE",),
            explanation="Good.",
        )
        ctx = RiskContext(
            protection_lifetime=5.0,
            migration_time=2.0,
            quantum_planning_horizon=10.0,
            business_criticality=BusinessCriticality.HIGH,
            data_sensitivity=DataSensitivity.HIGH,
            external_exposure=ExternalExposure.EXTERNAL,
        )

        assessment = self.engine.assess(finding, conf, ctx)
        self.assertEqual(assessment.finding_id, "f_roundtrip")
        self.assertEqual(assessment.model_version, RISK_MODEL_VERSION)
        self.assertEqual(assessment.confidence_score, 0.85)
        self.assertEqual(assessment.confidence_classification, "CONFIRMED")

        # Roundtrip JSON
        json_str = assessment.to_json()
        recovered = RiskAssessment.from_json(json_str)

        self.assertEqual(recovered.finding_id, assessment.finding_id)
        self.assertEqual(recovered.model_version, assessment.model_version)
        self.assertEqual(recovered.cryptographic_severity, assessment.cryptographic_severity)
        self.assertEqual(recovered.overall_risk_classification, assessment.overall_risk_classification)
        self.assertEqual(recovered.assessment_state, assessment.assessment_state)
        self.assertEqual(recovered.unknown_factors, assessment.unknown_factors)

    def test_04_batch_assessment(self):
        """Batch evaluation correctly processes multiple findings."""
        f1 = SimpleNamespace(id="f1", algorithm="MD5", operation="HASH", file="a.py", line=1)
        f2 = SimpleNamespace(id="f2", algorithm="AES", operation="ENCRYPT", file="b.py", line=2)

        conf_results = {
            "f1": ConfidenceResult("f1", 0.90, "CONFIRMED", ("SOURCE_CODE",), "MD5"),
            "f2": ConfidenceResult("f2", 0.95, "CONFIRMED", ("SOURCE_CODE",), "AES"),
        }
        default_ctx = RiskContext(
            business_criticality=BusinessCriticality.LOW,
            data_sensitivity=DataSensitivity.LOW,
            external_exposure=ExternalExposure.INTERNAL,
        )

        results = self.engine.assess_batch(
            findings=[f1, f2],
            confidence_results=conf_results,
            default_context=default_ctx,
        )

        self.assertEqual(len(results), 2)
        self.assertIn("f1", results)
        self.assertIn("f2", results)
        self.assertEqual(results["f1"].cryptographic_severity, "CRITICAL")
        self.assertEqual(results["f1"].overall_risk_classification, "CRITICAL")
        self.assertEqual(results["f2"].cryptographic_severity, "LOW")
        self.assertEqual(results["f2"].overall_risk_classification, "LOW")


if __name__ == "__main__":
    unittest.main()

