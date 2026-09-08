"""
Golden Test Vectors for ECDAT Risk Engine.

Authoritative source of truth: docs/risk_model_specification.md (Section 18)
Model Version: ECDAT_RISK_V1

These test cases replicate the exact numerical and qualitative benchmarks
defined in the frozen risk model specification. They serve as immutable regression anchors.
"""

from types import SimpleNamespace
import unittest

from analysis.intelligence.contracts.evidence_contract import ConfidenceResult
from analysis.intelligence.contracts.risk_contract import (
    BusinessCriticality,
    ContextualPriority,
    CryptographicSeverity,
    DataSensitivity,
    ExternalExposure,
    OverallRisk,
    QuantumUrgency,
    RiskAssessmentState,
    RiskContext,
)
from analysis.intelligence.risk.pipeline import RiskEngine


class TestGoldenVectors(unittest.TestCase):
    """Regression anchors directly verifying docs/risk_model_specification.md Section 18."""

    def setUp(self):
        self.engine = RiskEngine()

    def test_case_1_rsa_low_context_severity_floor(self):
        """
        Case 1: RSA-2048 with Low Context (The Severity Floor in Action).
        Spec Section 18:
        X=1y, Y=1y, Z=10y => QER = 0.20 => QU=LOW (0.00)
        BC=LOW (0.00), DS=LOW (0.00), EE=INTERNAL (0.00)
        Context Score = 0.00 => LOW
        Intrinsic Severity = HIGH
        Overall Risk = HIGH (Severity Floor prevents dropping to LOW)
        """
        finding = SimpleNamespace(id="case_1_rsa", algorithm="RSA", operation="SIGN", file="auth/token.py", line=55)
        conf = ConfidenceResult("case_1_rsa", 0.95, "CONFIRMED", ("SOURCE_CODE",), "Confirmed RSA.")
        context = RiskContext(
            protection_lifetime=1.0,
            migration_time=1.0,
            quantum_planning_horizon=10.0,
            business_criticality=BusinessCriticality.LOW,
            data_sensitivity=DataSensitivity.LOW,
            external_exposure=ExternalExposure.INTERNAL,
        )

        res = self.engine.assess(finding, conf, context)

        self.assertEqual(res.cryptographic_severity, CryptographicSeverity.HIGH.value)
        self.assertEqual(res.quantum_urgency, QuantumUrgency.LOW.value)
        self.assertAlmostEqual(res.quantum_exposure_ratio, 0.20, places=2)
        self.assertAlmostEqual(res.contextual_priority_score, 0.00, places=4)
        self.assertEqual(res.contextual_priority_classification, ContextualPriority.LOW.value)
        self.assertEqual(res.overall_risk_classification, OverallRisk.HIGH.value)
        self.assertEqual(res.assessment_state, RiskAssessmentState.ASSESSED.value)
        self.assertEqual(res.unknown_factors, ())

    def test_case_2_rsa_internet_facing_critical_context_escalation(self):
        """
        Case 2: RSA-2048 on Internet-Facing Critical Service (Context Escalation).
        Spec Section 18:
        X=10y, Y=3y, Z=10y => QER = 1.30 => QU=CRITICAL (1.00)
        BC=CRITICAL (1.00), DS=CRITICAL (1.00), EE=INTERNET_FACING (1.00)
        Context Score = 1.00 => CRITICAL
        Intrinsic Severity = HIGH
        Matrix Lookup: HIGH + CRITICAL => CRITICAL
        """
        finding = SimpleNamespace(id="case_2_rsa", algorithm="RSA", operation="SIGN", file="auth/login.py", line=120)
        conf = ConfidenceResult("case_2_rsa", 0.98, "CONFIRMED", ("SOURCE_CODE", "CONFIGURATION"), "Confirmed RSA login.")
        context = RiskContext(
            protection_lifetime=10.0,
            migration_time=3.0,
            quantum_planning_horizon=10.0,
            business_criticality=BusinessCriticality.CRITICAL,
            data_sensitivity=DataSensitivity.CRITICAL,
            external_exposure=ExternalExposure.INTERNET_FACING,
        )

        res = self.engine.assess(finding, conf, context)

        self.assertEqual(res.cryptographic_severity, CryptographicSeverity.HIGH.value)
        self.assertEqual(res.quantum_urgency, QuantumUrgency.CRITICAL.value)
        self.assertAlmostEqual(res.quantum_exposure_ratio, 1.30, places=2)
        self.assertAlmostEqual(res.contextual_priority_score, 1.00, places=4)
        self.assertEqual(res.contextual_priority_classification, ContextualPriority.CRITICAL.value)
        self.assertEqual(res.overall_risk_classification, OverallRisk.CRITICAL.value)
        self.assertEqual(res.assessment_state, RiskAssessmentState.ASSESSED.value)

    def test_case_3_aes_in_mission_critical_system(self):
        """
        Case 3: AES-256 in Mission-Critical Core System (No Cryptographic Weakness).
        Spec Section 18:
        Intrinsic Severity = LOW (Grover margin, strong cipher)
        QU = LOW (0.00), QER = 0.00 (Non-quantum-vulnerable)
        BC=CRITICAL (1.00), DS=CRITICAL (1.00), EE=INTERNAL (0.00)
        Context Score = 0.40(0) + 0.25(1) + 0.20(1) + 0.15(0) = 0.45 => MODERATE
        Matrix Lookup: LOW + MODERATE => LOW
        (If EE=INTERNET_FACING (1.00) -> Context Score = 0.60 => HIGH, Matrix: LOW + HIGH => MEDIUM)
        """
        finding = SimpleNamespace(id="case_3_aes", algorithm="AES", operation="ENCRYPT", file="db/ledger.py", line=200)
        conf = ConfidenceResult("case_3_aes", 0.99, "CONFIRMED", ("SOURCE_CODE",), "AES-256 confirmed.")

        # Sub-case A: Internal (Context MODERATE -> Overall LOW)
        context_internal = RiskContext(
            business_criticality=BusinessCriticality.CRITICAL,
            data_sensitivity=DataSensitivity.CRITICAL,
            external_exposure=ExternalExposure.INTERNAL,
        )
        res_internal = self.engine.assess(finding, conf, context_internal)

        self.assertEqual(res_internal.cryptographic_severity, CryptographicSeverity.LOW.value)
        self.assertEqual(res_internal.quantum_urgency, QuantumUrgency.LOW.value)
        self.assertEqual(res_internal.quantum_exposure_ratio, 0.00)
        self.assertAlmostEqual(res_internal.contextual_priority_score, 0.45, places=2)
        self.assertEqual(res_internal.contextual_priority_classification, ContextualPriority.MODERATE.value)
        self.assertEqual(res_internal.overall_risk_classification, OverallRisk.LOW.value)

        # Sub-case B: Internet-Facing (Context HIGH -> Overall MEDIUM)
        context_external = RiskContext(
            business_criticality=BusinessCriticality.CRITICAL,
            data_sensitivity=DataSensitivity.CRITICAL,
            external_exposure=ExternalExposure.INTERNET_FACING,
        )
        res_external = self.engine.assess(finding, conf, context_external)

        self.assertEqual(res_external.cryptographic_severity, CryptographicSeverity.LOW.value)
        self.assertAlmostEqual(res_external.contextual_priority_score, 0.60, places=2)
        self.assertEqual(res_external.contextual_priority_classification, ContextualPriority.HIGH.value)
        self.assertEqual(res_external.overall_risk_classification, OverallRisk.MEDIUM.value)

    def test_case_4_md5_on_legacy_internal_script(self):
        """
        Case 4: MD5 on Legacy Internal Script (Broken Primitive).
        Spec Section 18:
        Intrinsic Severity = CRITICAL (Collision resistance broken)
        QU = LOW (0.00), QER = 0.00 (Not subject to Shor's algorithm)
        BC=LOW (0.00), DS=LOW (0.00), EE=INTERNAL (0.00)
        Context Score = 0.00 => LOW
        Matrix Lookup: CRITICAL + LOW => CRITICAL (Severity floor prevents demoting)
        """
        finding = SimpleNamespace(id="case_4_md5", algorithm="MD5", operation="HASH", file="scripts/check.py", line=15)
        conf = ConfidenceResult("case_4_md5", 0.90, "CONFIRMED", ("SOURCE_CODE",), "MD5 checksum found.")
        context = RiskContext(
            business_criticality=BusinessCriticality.LOW,
            data_sensitivity=DataSensitivity.LOW,
            external_exposure=ExternalExposure.INTERNAL,
        )

        res = self.engine.assess(finding, conf, context)

        self.assertEqual(res.cryptographic_severity, CryptographicSeverity.CRITICAL.value)
        self.assertEqual(res.quantum_urgency, QuantumUrgency.LOW.value)
        self.assertEqual(res.quantum_exposure_ratio, 0.00)
        self.assertAlmostEqual(res.contextual_priority_score, 0.00, places=4)
        self.assertEqual(res.contextual_priority_classification, ContextualPriority.LOW.value)
        self.assertEqual(res.overall_risk_classification, OverallRisk.CRITICAL.value)

    def test_case_5_rsa_with_unknown_business_criticality(self):
        """
        Case 5: RSA-2048 with Unknown Business Criticality (Handling Missing Data).
        Spec Section 18:
        X=5y, Y=2y, Z=10y => QER = 0.70 => QU=MODERATE (0.33)
        BC=UNKNOWN (missing)
        DS=HIGH (0.67)
        EE=EXTERNAL (0.67)
        Provisional Score = (0.40*0.33 + 0.20*0.67 + 0.15*0.67) / 0.75 = 0.3665 / 0.75 = 0.4887 => MODERATE
        Matrix: HIGH + MODERATE => HIGH
        unknown_factors = ["business_criticality"]
        assessment_state = UNCERTAIN
        """
        finding = SimpleNamespace(id="case_5_rsa", algorithm="RSA", operation="SIGN", file="services/new_svc.py", line=80)
        conf = ConfidenceResult("case_5_rsa", 0.85, "CONFIRMED", ("SOURCE_CODE",), "RSA in service.")
        context = RiskContext(
            protection_lifetime=5.0,
            migration_time=2.0,
            quantum_planning_horizon=10.0,
            business_criticality=BusinessCriticality.UNKNOWN,
            data_sensitivity=DataSensitivity.HIGH,
            external_exposure=ExternalExposure.EXTERNAL,
        )

        res = self.engine.assess(finding, conf, context)

        self.assertEqual(res.cryptographic_severity, CryptographicSeverity.HIGH.value)
        self.assertEqual(res.quantum_urgency, QuantumUrgency.MODERATE.value)
        self.assertAlmostEqual(res.quantum_exposure_ratio, 0.70, places=2)
        self.assertAlmostEqual(res.contextual_priority_score, 0.4887, places=3)
        self.assertEqual(res.contextual_priority_classification, ContextualPriority.MODERATE.value)
        self.assertEqual(res.overall_risk_classification, OverallRisk.HIGH.value)
        self.assertEqual(res.assessment_state, RiskAssessmentState.UNCERTAIN.value)
        self.assertEqual(res.unknown_factors, ("business_criticality",))

    def test_case_6_high_potential_risk_with_low_evidential_confidence(self):
        """
        Case 6: High Potential Risk with Low Evidential Confidence.
        Spec Section 18:
        Upstream Confidence: score=0.28, classification=UNKNOWN
        Algorithm: TripleDES => Intrinsic HIGH
        Context: HIGH (e.g. BC=HIGH, DS=HIGH, EE=EXTERNAL)
        Potential Risk: HIGH (from Matrix HIGH + HIGH => HIGH)
        Assessment State: UNCERTAIN
        Must NOT be demoted to LOW by low confidence.
        """
        finding = SimpleNamespace(id="case_6_3des", algorithm="TripleDES", operation="ENCRYPT", file="build/out.jar", line=1)
        conf = ConfidenceResult("case_6_3des", 0.28, "UNKNOWN", ("DEPENDENCY",), "Single weak dependency capability.")
        context = RiskContext(
            business_criticality=BusinessCriticality.HIGH,
            data_sensitivity=DataSensitivity.HIGH,
            external_exposure=ExternalExposure.EXTERNAL,
        )

        res = self.engine.assess(finding, conf, context)

        self.assertEqual(res.cryptographic_severity, CryptographicSeverity.HIGH.value)
        self.assertEqual(res.confidence_score, 0.28)
        self.assertEqual(res.confidence_classification, "UNKNOWN")
        self.assertEqual(res.overall_risk_classification, OverallRisk.HIGH.value)
        self.assertEqual(res.assessment_state, RiskAssessmentState.UNCERTAIN.value)


if __name__ == "__main__":
    unittest.main()

