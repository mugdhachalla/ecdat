"""
Integration and regression test suite for ECDAT Risk Engine.

Verifies end-to-end integration from CryptoFinding -> ConfidenceResult -> RiskContext -> RiskAssessment.
"""

from pathlib import Path
import sys
import unittest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from analysis.normalization.findings import CryptoFinding
from analysis.intelligence.contracts.evidence_contract import ConfidenceResult
from analysis.intelligence.contracts.risk_contract import (
    RISK_MODEL_VERSION,
    BusinessCriticality,
    CryptographicSeverity,
    DataSensitivity,
    ExternalExposure,
    OverallRisk,
    RiskAssessmentState,
    RiskContext,
)
from analysis.intelligence.risk import RiskEngine


class TestRiskEngineIntegration(unittest.TestCase):
    """Integration test suite for Risk Engine with upstream Finding and Confidence contracts."""

    def setUp(self):
        self.engine = RiskEngine()

    def test_01_full_crypto_finding_integration(self):
        """End-to-end evaluation using a normalized CryptoFinding dataclass instance."""
        finding = CryptoFinding(
            id="find_rsa_live_01",
            asset="RSA",
            algorithm="RSA",
            variant="2048",
            operation="SIGN",
            purpose="AUTHENTICATION",
            file="auth/jwt_service.py",
            line=124,
            evidence_sources=["SOURCE_CODE", "CONFIGURATION"],
        )
        conf = ConfidenceResult(
            finding_id="find_rsa_live_01",
            confidence_score=0.92,
            classification="CONFIRMED",
            supporting_evidence=("SOURCE_CODE", "CONFIGURATION"),
            explanation="Strong multi-source confirmation of RSA signing.",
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

        self.assertEqual(assessment.finding_id, "find_rsa_live_01")
        self.assertEqual(assessment.model_version, RISK_MODEL_VERSION)
        self.assertEqual(assessment.cryptographic_severity, CryptographicSeverity.HIGH.value)
        self.assertAlmostEqual(assessment.quantum_exposure_ratio, 0.70, places=2)
        self.assertEqual(assessment.overall_risk_classification, OverallRisk.HIGH.value)
        self.assertEqual(assessment.assessment_state, RiskAssessmentState.ASSESSED.value)
        self.assertIn("RSA", assessment.explanation)

    def test_02_pipeline_properties_and_metadata(self):
        """Verify engine properties and versioning binding."""
        self.assertEqual(self.engine.strategy_name, "DeterministicRiskStrategy")
        self.assertEqual(self.engine.model_version, RISK_MODEL_VERSION)


if __name__ == "__main__":
    unittest.main()

