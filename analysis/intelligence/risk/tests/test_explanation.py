"""
Unit tests for Explanation Builder in ECDAT Risk Engine.

Authoritative source of truth: docs/risk_model_specification.md (Section 19)
Model Version: ECDAT_RISK_V1
"""

from types import SimpleNamespace
import unittest

from analysis.intelligence.contracts.evidence_contract import ConfidenceResult
from analysis.intelligence.contracts.risk_contract import (
    BusinessCriticality,
    DataSensitivity,
    ExternalExposure,
    RiskContext,
)
from analysis.intelligence.risk.pipeline import RiskEngine


class TestExplanationBuilder(unittest.TestCase):
    """Test suite verifying the 9-part deterministic structured explanation."""

    def setUp(self):
        self.engine = RiskEngine()

    def test_01_explanation_contains_all_nine_required_components(self):
        """Explanation string must contain all 9 structured audit components."""
        finding = SimpleNamespace(id="finding_exp_1", algorithm="RSA", operation="SIGN", file="src/auth.py", line=42)
        conf = ConfidenceResult(
            finding_id="finding_exp_1",
            confidence_score=0.88,
            classification="CONFIRMED",
            supporting_evidence=("SOURCE_CODE", "CONFIGURATION"),
            explanation="Multiple evidence sources.",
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
        exp = assessment.explanation

        self.assertIn("[Finding Summary]", exp)
        self.assertIn("[Intrinsic Severity]", exp)
        self.assertIn("[Security Status]", exp)
        self.assertIn("[Quantum Calculation]", exp)
        self.assertIn("[Contextual Factors]", exp)
        self.assertIn("[Contextual Priority]", exp)
        self.assertIn("[Final Risk Decision]", exp)
        self.assertIn("[Evidential Confidence]", exp)
        self.assertIn("[Assessment Assurance]", exp)

    def test_02_deterministic_reproducibility(self):
        """Two assessments with identical inputs must produce identical explanations."""
        finding = SimpleNamespace(id="f_det", algorithm="AES", operation="ENCRYPT", file="aes.py", line=10)
        conf = ConfidenceResult(
            finding_id="f_det",
            confidence_score=0.92,
            classification="CONFIRMED",
            supporting_evidence=("SOURCE_CODE",),
            explanation="Valid code.",
        )
        ctx = RiskContext(
            business_criticality=BusinessCriticality.CRITICAL,
            data_sensitivity=DataSensitivity.CRITICAL,
            external_exposure=ExternalExposure.INTERNAL,
        )

        a1 = self.engine.assess(finding, conf, ctx)
        a2 = self.engine.assess(finding, conf, ctx)

        self.assertEqual(a1.explanation, a2.explanation)

    def test_03_classical_vs_quantum_distinction_in_explanation(self):
        """MD5 and RSA explanations must clearly distinguish classical failure from quantum vulnerability."""
        conf = ConfidenceResult(
            finding_id="f_test",
            confidence_score=0.90,
            classification="CONFIRMED",
            supporting_evidence=("SOURCE_CODE",),
            explanation="Test.",
        )
        ctx = RiskContext(
            protection_lifetime=1.0,
            migration_time=1.0,
            quantum_planning_horizon=10.0,
            business_criticality=BusinessCriticality.LOW,
            data_sensitivity=DataSensitivity.LOW,
            external_exposure=ExternalExposure.INTERNAL,
        )

        md5_f = SimpleNamespace(id="f_md5", algorithm="MD5", operation="HASH", file="md5.py", line=1)
        rsa_f = SimpleNamespace(id="f_rsa", algorithm="RSA", operation="SIGN", file="rsa.py", line=1)

        md5_assessment = self.engine.assess(md5_f, conf, ctx)
        rsa_assessment = self.engine.assess(rsa_f, conf, ctx)

        # MD5 explanation must describe classical failure and non-quantum status
        self.assertIn("collision resistance breakdown", md5_assessment.explanation)
        self.assertIn("not quantum-vulnerable", md5_assessment.explanation)

        # RSA explanation must describe quantum vulnerability under Shor's algorithm
        self.assertIn("Shor's algorithm", rsa_assessment.explanation)
        self.assertIn("quantum-vulnerable", rsa_assessment.explanation)


if __name__ == "__main__":
    unittest.main()

