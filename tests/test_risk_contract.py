"""
Unit tests for ECDAT Risk Engine Contract.

Verifies the data boundary, typing, immutability, structural validation,
and serialization of:
- RiskContext
- RiskFactors
- RiskAssessment
- Associated enums and model versioning

Does NOT test Risk Engine calculations, policy lookups, or matrix logic.
"""

from dataclasses import FrozenInstanceError
import json
from pathlib import Path
import sys
import unittest

# Ensure project root is on sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from analysis.intelligence.contracts.evidence_contract import (
    ConfidenceClassification,
    ALLOWED_CONFIDENCE_CLASSIFICATIONS,
)
from analysis.intelligence.contracts.risk_contract import (
    RISK_MODEL_VERSION,
    CryptographicSeverity,
    ALLOWED_CRYPTOGRAPHIC_SEVERITIES,
    QuantumUrgency,
    ALLOWED_QUANTUM_URGENCIES,
    BusinessCriticality,
    ALLOWED_BUSINESS_CRITICALITIES,
    DataSensitivity,
    ALLOWED_DATA_SENSITIVITIES,
    ExternalExposure,
    ALLOWED_EXTERNAL_EXPOSURES,
    ContextualPriority,
    ALLOWED_CONTEXTUAL_PRIORITIES,
    OverallRisk,
    ALLOWED_OVERALL_RISKS,
    RiskAssessmentState,
    ALLOWED_RISK_ASSESSMENT_STATES,
    RiskContext,
    RiskFactors,
    RiskAssessment,
)


class TestRiskContract(unittest.TestCase):
    """Contract-level tests verifying data boundary structures for ECDAT_RISK_V1."""

    # --------------------------------------------------------------------------
    # 1. Valid RiskContext Construction
    # --------------------------------------------------------------------------
    def test_01_valid_risk_context_construction(self):
        """Test constructing a fully populated RiskContext."""
        ctx = RiskContext(
            protection_lifetime=5.0,
            migration_time=2.0,
            quantum_planning_horizon=10.0,
            business_criticality=BusinessCriticality.HIGH,
            data_sensitivity=DataSensitivity.HIGH,
            external_exposure=ExternalExposure.EXTERNAL,
        )
        self.assertEqual(ctx.protection_lifetime, 5.0)
        self.assertEqual(ctx.migration_time, 2.0)
        self.assertEqual(ctx.quantum_planning_horizon, 10.0)
        self.assertEqual(ctx.business_criticality, "HIGH")
        self.assertEqual(ctx.data_sensitivity, "HIGH")
        self.assertEqual(ctx.external_exposure, "EXTERNAL")

    def test_01b_empty_risk_context_defaults(self):
        """Test that missing RiskContext fields remain None without defaulting to 0 or LOW."""
        ctx = RiskContext()
        self.assertIsNone(ctx.protection_lifetime)
        self.assertIsNone(ctx.migration_time)
        self.assertIsNone(ctx.quantum_planning_horizon)
        self.assertIsNone(ctx.business_criticality)
        self.assertIsNone(ctx.data_sensitivity)
        self.assertIsNone(ctx.external_exposure)

    # --------------------------------------------------------------------------
    # 2. Valid RiskAssessment Construction
    # --------------------------------------------------------------------------
    def test_02_valid_risk_assessment_construction(self):
        """Test constructing a valid RiskAssessment with complete attributes."""
        factors = RiskFactors(
            quantum_urgency="MODERATE",
            business_criticality="HIGH",
            data_sensitivity="HIGH",
            external_exposure="EXTERNAL",
            normalized_quantum_urgency=0.33,
            normalized_business_criticality=0.67,
            normalized_data_sensitivity=0.67,
            normalized_external_exposure=0.67,
        )
        assessment = RiskAssessment(
            finding_id="crypto_1764ba28bb33",
            cryptographic_severity=CryptographicSeverity.HIGH,
            quantum_urgency=QuantumUrgency.MODERATE,
            quantum_exposure_ratio=0.70,
            contextual_priority_score=0.534,
            contextual_priority_classification=ContextualPriority.HIGH,
            overall_risk_classification=OverallRisk.HIGH,
            confidence_score=0.8815,
            confidence_classification=ConfidenceClassification.CONFIRMED,
            assessment_state=RiskAssessmentState.ASSESSED,
            explanation="Deterministic test explanation",
            risk_factors=factors,
            unknown_factors=(),
            model_version=RISK_MODEL_VERSION,
        )
        self.assertEqual(assessment.finding_id, "crypto_1764ba28bb33")
        self.assertEqual(assessment.model_version, "ECDAT_RISK_V1")
        self.assertEqual(assessment.cryptographic_severity, "HIGH")
        self.assertEqual(assessment.quantum_urgency, "MODERATE")
        self.assertAlmostEqual(assessment.quantum_exposure_ratio, 0.70)
        self.assertAlmostEqual(assessment.contextual_priority_score, 0.534)
        self.assertEqual(assessment.contextual_priority_classification, "HIGH")
        self.assertEqual(assessment.overall_risk_classification, "HIGH")
        self.assertAlmostEqual(assessment.confidence_score, 0.8815)
        self.assertEqual(assessment.confidence_classification, "CONFIRMED")
        self.assertEqual(assessment.assessment_state, "ASSESSED")
        self.assertEqual(assessment.unknown_factors, ())
        self.assertIn("Deterministic test explanation", assessment.explanation)

    # --------------------------------------------------------------------------
    # 3. Enum Values (Frozen Categories)
    # --------------------------------------------------------------------------
    def test_03_enum_values(self):
        """Test that all enums expose the exact frozen category sets without unauthorized values."""
        self.assertEqual(
            ALLOWED_CRYPTOGRAPHIC_SEVERITIES,
            {"LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"},
        )
        self.assertEqual(
            ALLOWED_QUANTUM_URGENCIES,
            {"LOW", "MODERATE", "HIGH", "CRITICAL", "UNKNOWN"},
        )
        self.assertEqual(
            ALLOWED_CONTEXTUAL_PRIORITIES,
            {"LOW", "MODERATE", "HIGH", "CRITICAL"},
        )
        self.assertEqual(
            ALLOWED_OVERALL_RISKS,
            {"LOW", "MEDIUM", "HIGH", "CRITICAL"},
        )
        self.assertNotIn("MINIMAL", ALLOWED_OVERALL_RISKS)
        self.assertNotIn("MINIMAL", ALLOWED_CRYPTOGRAPHIC_SEVERITIES)

    # --------------------------------------------------------------------------
    # 4. Finding ID Validation
    # --------------------------------------------------------------------------
    def test_04_finding_id_preservation(self):
        """Test finding_id is properly stripped and preserved."""
        assessment = self._build_valid_assessment(finding_id="  crypto_abc_123  ")
        self.assertEqual(assessment.finding_id, "crypto_abc_123")

    # --------------------------------------------------------------------------
    # 5. Model Version Integrity
    # --------------------------------------------------------------------------
    def test_05_model_version_integrity(self):
        """Test that model_version defaults to ECDAT_RISK_V1 and rejects mismatches."""
        assessment = self._build_valid_assessment()
        self.assertEqual(assessment.model_version, RISK_MODEL_VERSION)
        self.assertEqual(assessment.model_version, "ECDAT_RISK_V1")

        with self.assertRaises(ValueError):
            self._build_valid_assessment(model_version="ECDAT_RISK_V2")

        with self.assertRaises(ValueError):
            self._build_valid_assessment(model_version="")

    # --------------------------------------------------------------------------
    # 6. Confidence Score Range
    # --------------------------------------------------------------------------
    def test_06_confidence_score_range(self):
        """Test confidence_score boundaries in [0.0, 1.0]."""
        self._build_valid_assessment(confidence_score=0.0)
        self._build_valid_assessment(confidence_score=1.0)
        self._build_valid_assessment(confidence_score=0.5)

    # --------------------------------------------------------------------------
    # 7. Contextual Priority Score Range
    # --------------------------------------------------------------------------
    def test_07_contextual_priority_score_range(self):
        """Test contextual_priority_score boundaries in [0.0, 1.0]."""
        self._build_valid_assessment(contextual_priority_score=0.0)
        self._build_valid_assessment(contextual_priority_score=1.0)
        self._build_valid_assessment(contextual_priority_score=0.75)

    # --------------------------------------------------------------------------
    # 8. Quantum Exposure Ratio Semantics: Unknown (None) vs Non-Quantum (0.00)
    # --------------------------------------------------------------------------
    def test_08_quantum_exposure_ratio_allowing_none_when_unknown(self):
        """Test quantum_exposure_ratio correctly accepts None when quantum inputs are unknown."""
        assessment = self._build_valid_assessment(
            quantum_urgency="UNKNOWN",
            quantum_exposure_ratio=None,
            unknown_factors=("protection_lifetime", "migration_time"),
            assessment_state="UNCERTAIN",
        )
        self.assertIsNone(assessment.quantum_exposure_ratio)
        self.assertEqual(assessment.quantum_urgency, "UNKNOWN")
        self.assertEqual(assessment.assessment_state, "UNCERTAIN")

    def test_08b_non_quantum_primitive_qer_zero(self):
        """Test that QER = 0.00 is structurally valid for a non-quantum-vulnerable assessment."""
        assessment = self._build_valid_assessment(
            cryptographic_severity=CryptographicSeverity.LOW,
            quantum_urgency=QuantumUrgency.LOW,
            quantum_exposure_ratio=0.00,
            overall_risk_classification=OverallRisk.LOW,
            assessment_state=RiskAssessmentState.ASSESSED,
        )
        self.assertEqual(assessment.quantum_urgency, "LOW")
        self.assertEqual(assessment.quantum_exposure_ratio, 0.00)
        self.assertEqual(assessment.assessment_state, "ASSESSED")

    # --------------------------------------------------------------------------
    # 9. Unknown Factors Tracking
    # --------------------------------------------------------------------------
    def test_09_unknown_factors_tracking(self):
        """Test explicit identification of missing inputs in unknown_factors."""
        missing = ["business_criticality", "migration_time"]
        assessment = self._build_valid_assessment(
            unknown_factors=missing,
            assessment_state="UNCERTAIN",
        )
        self.assertEqual(assessment.unknown_factors, ("business_criticality", "migration_time"))
        self.assertIsInstance(assessment.unknown_factors, tuple)

    # --------------------------------------------------------------------------
    # 10. Immutability of Domain Objects
    # --------------------------------------------------------------------------
    def test_10_immutability(self):
        """Test that RiskAssessment, RiskContext, and RiskFactors are frozen dataclasses."""
        assessment = self._build_valid_assessment()
        with self.assertRaises(FrozenInstanceError):
            assessment.overall_risk_classification = "CRITICAL"

        ctx = RiskContext(protection_lifetime=5.0)
        with self.assertRaises(FrozenInstanceError):
            ctx.protection_lifetime = 10.0

        factors = RiskFactors(quantum_urgency="HIGH")
        with self.assertRaises(FrozenInstanceError):
            factors.quantum_urgency = "LOW"

    # --------------------------------------------------------------------------
    # 11. Serialization to Dictionary
    # --------------------------------------------------------------------------
    def test_11_to_dict_serialization(self):
        """Test to_dict produces a structured Python dictionary."""
        assessment = self._build_valid_assessment()
        d = assessment.to_dict()
        self.assertEqual(d["finding_id"], "crypto_test_001")
        self.assertEqual(d["model_version"], "ECDAT_RISK_V1")
        self.assertEqual(d["cryptographic_severity"], "HIGH")
        self.assertIsInstance(d["risk_factors"], dict)
        self.assertIsInstance(d["unknown_factors"], list)

    # --------------------------------------------------------------------------
    # 12. JSON Serialization & Round-Trip Compatibility
    # --------------------------------------------------------------------------
    def test_12_json_round_trip_compatibility(self):
        """Test serialization to JSON string and clean deserialization back to RiskAssessment."""
        original = self._build_valid_assessment(
            quantum_exposure_ratio=0.85,
            unknown_factors=("business_criticality",),
            assessment_state="UNCERTAIN",
        )
        json_str = original.to_json(indent=2)
        parsed = json.loads(json_str)
        self.assertIsInstance(parsed, dict)

        recovered = RiskAssessment.from_json(json_str)
        self.assertEqual(recovered.finding_id, original.finding_id)
        self.assertEqual(recovered.model_version, original.model_version)
        self.assertEqual(recovered.cryptographic_severity, original.cryptographic_severity)
        self.assertEqual(recovered.quantum_urgency, original.quantum_urgency)
        self.assertEqual(recovered.quantum_exposure_ratio, original.quantum_exposure_ratio)
        self.assertEqual(recovered.contextual_priority_score, original.contextual_priority_score)
        self.assertEqual(recovered.overall_risk_classification, original.overall_risk_classification)
        self.assertEqual(recovered.confidence_score, original.confidence_score)
        self.assertEqual(recovered.assessment_state, original.assessment_state)
        self.assertEqual(recovered.unknown_factors, original.unknown_factors)
        self.assertEqual(recovered.explanation, original.explanation)

    # --------------------------------------------------------------------------
    # 13. ExternalExposure Values
    # --------------------------------------------------------------------------
    def test_13_external_exposure_values(self):
        """Test ExternalExposure enum members matching the frozen normalization mapping."""
        expected = {"INTERNAL", "LIMITED", "EXTERNAL", "INTERNET_FACING"}
        self.assertEqual(ALLOWED_EXTERNAL_EXPOSURES, expected)
        self.assertEqual(ExternalExposure.INTERNAL.value, "INTERNAL")
        self.assertEqual(ExternalExposure.LIMITED.value, "LIMITED")
        self.assertEqual(ExternalExposure.EXTERNAL.value, "EXTERNAL")
        self.assertEqual(ExternalExposure.INTERNET_FACING.value, "INTERNET_FACING")
        self.assertNotIn("UNKNOWN", ALLOWED_EXTERNAL_EXPOSURES)
        self.assertFalse(hasattr(ExternalExposure, "UNKNOWN"))

    def test_13b_risk_context_missing_external_exposure_as_none(self):
        """Test that RiskContext represents missing external exposure using None and rejects UNKNOWN."""
        ctx = RiskContext(external_exposure=None)
        self.assertIsNone(ctx.external_exposure)

        # Passing UNKNOWN as external_exposure must be rejected (must be None instead)
        with self.assertRaises(ValueError):
            RiskContext(external_exposure="UNKNOWN")

    # --------------------------------------------------------------------------
    # 14. RiskAssessmentState Values
    # --------------------------------------------------------------------------
    def test_14_risk_assessment_state_values(self):
        """Test RiskAssessmentState members (ASSESSED, UNCERTAIN)."""
        self.assertEqual(ALLOWED_RISK_ASSESSMENT_STATES, {"ASSESSED", "UNCERTAIN"})
        self.assertEqual(RiskAssessmentState.ASSESSED.value, "ASSESSED")
        self.assertEqual(RiskAssessmentState.UNCERTAIN.value, "UNCERTAIN")

    # --------------------------------------------------------------------------
    # 15. ConfidenceClassification Compatibility with Existing Contract
    # --------------------------------------------------------------------------
    def test_15_confidence_classification_reuse(self):
        """Test that ConfidenceClassification is directly reused from evidence_contract."""
        self.assertEqual(
            ALLOWED_CONFIDENCE_CLASSIFICATIONS,
            {"CONFIRMED", "PROBABLE", "POSSIBLE", "UNKNOWN"},
        )
        assessment = self._build_valid_assessment(
            confidence_classification=ConfidenceClassification.PROBABLE
        )
        self.assertEqual(assessment.confidence_classification, "PROBABLE")

    # --------------------------------------------------------------------------
    # 16. Empty Finding ID Rejection
    # --------------------------------------------------------------------------
    def test_16_empty_finding_id_rejection(self):
        """Test that empty or whitespace-only finding_id is rejected."""
        with self.assertRaises(ValueError):
            self._build_valid_assessment(finding_id="")
        with self.assertRaises(ValueError):
            self._build_valid_assessment(finding_id="   ")

    # --------------------------------------------------------------------------
    # 17. Invalid Contextual Score Rejection
    # --------------------------------------------------------------------------
    def test_17_invalid_contextual_score_rejection(self):
        """Test that scores outside [0.0, 1.0] are rejected."""
        with self.assertRaises(ValueError):
            self._build_valid_assessment(contextual_priority_score=-0.01)
        with self.assertRaises(ValueError):
            self._build_valid_assessment(contextual_priority_score=1.01)
        with self.assertRaises(TypeError):
            self._build_valid_assessment(contextual_priority_score="invalid")

    # --------------------------------------------------------------------------
    # 18. Invalid Confidence Score Rejection
    # --------------------------------------------------------------------------
    def test_18_invalid_confidence_score_rejection(self):
        """Test that confidence scores outside [0.0, 1.0] are rejected."""
        with self.assertRaises(ValueError):
            self._build_valid_assessment(confidence_score=-0.1)
        with self.assertRaises(ValueError):
            self._build_valid_assessment(confidence_score=1.5)
        with self.assertRaises(TypeError):
            self._build_valid_assessment(confidence_score="high")

    # --------------------------------------------------------------------------
    # 19. Negative QER Rejection
    # --------------------------------------------------------------------------
    def test_19_negative_qer_rejection(self):
        """Test that negative quantum exposure ratio is rejected."""
        with self.assertRaises(ValueError):
            self._build_valid_assessment(quantum_exposure_ratio=-0.5)

    # --------------------------------------------------------------------------
    # 20. Unknown Quantum Urgency with None QER
    # --------------------------------------------------------------------------
    def test_20_unknown_quantum_urgency_with_none_qer(self):
        """Test that quantum_urgency=UNKNOWN safely pairs with quantum_exposure_ratio=None."""
        assessment = self._build_valid_assessment(
            quantum_urgency=QuantumUrgency.UNKNOWN,
            quantum_exposure_ratio=None,
            unknown_factors=("quantum_planning_horizon",),
            assessment_state=RiskAssessmentState.UNCERTAIN,
        )
        self.assertEqual(assessment.quantum_urgency, "UNKNOWN")
        self.assertIsNone(assessment.quantum_exposure_ratio)
        self.assertIn("quantum_planning_horizon", assessment.unknown_factors)
        self.assertEqual(assessment.assessment_state, "UNCERTAIN")

    # --------------------------------------------------------------------------
    # Additional Robustness & Validation Tests
    # --------------------------------------------------------------------------
    def test_21_invalid_cryptographic_severity_rejected(self):
        """Test rejection of non-registered cryptographic severity strings."""
        with self.assertRaises(ValueError):
            self._build_valid_assessment(cryptographic_severity="FATAL")

    def test_22_invalid_quantum_urgency_rejected(self):
        """Test rejection of non-registered quantum urgency strings."""
        with self.assertRaises(ValueError):
            self._build_valid_assessment(quantum_urgency="IMMEDIATE")

    def test_23_invalid_overall_risk_rejected(self):
        """Test rejection of non-registered overall risk (e.g. MINIMAL)."""
        with self.assertRaises(ValueError):
            self._build_valid_assessment(overall_risk_classification="MINIMAL")

    def test_24_empty_explanation_rejected(self):
        """Test that empty or whitespace explanation is rejected."""
        with self.assertRaises(ValueError):
            self._build_valid_assessment(explanation="")
        with self.assertRaises(ValueError):
            self._build_valid_assessment(explanation="   ")

    def test_25_risk_context_round_trip(self):
        """Test RiskContext dictionary and JSON round-trip."""
        ctx = RiskContext(
            protection_lifetime=10.0,
            migration_time=3.0,
            quantum_planning_horizon=15.0,
            business_criticality="CRITICAL",
            data_sensitivity="CRITICAL",
            external_exposure="INTERNET_FACING",
        )
        json_str = ctx.to_json()
        recovered = RiskContext.from_json(json_str)
        self.assertEqual(recovered.protection_lifetime, 10.0)
        self.assertEqual(recovered.migration_time, 3.0)
        self.assertEqual(recovered.quantum_planning_horizon, 15.0)
        self.assertEqual(recovered.business_criticality, "CRITICAL")
        self.assertEqual(recovered.data_sensitivity, "CRITICAL")
        self.assertEqual(recovered.external_exposure, "INTERNET_FACING")

    def test_26_risk_context_negative_validation(self):
        """Test validation rejections on invalid RiskContext values."""
        with self.assertRaises(ValueError):
            RiskContext(protection_lifetime=-1.0)
        with self.assertRaises(ValueError):
            RiskContext(migration_time=-2.0)
        with self.assertRaises(ValueError):
            RiskContext(quantum_planning_horizon=0.0)
        with self.assertRaises(ValueError):
            RiskContext(quantum_planning_horizon=-10.0)
        with self.assertRaises(ValueError):
            RiskContext(business_criticality="EXTREME")
        with self.assertRaises(ValueError):
            RiskContext(external_exposure="PUBLIC")

    def test_27_risk_factors_dict_access(self):
        """Test that RiskFactors provides subscripting and get() access."""
        factors = RiskFactors(
            quantum_urgency="HIGH",
            business_criticality="CRITICAL",
        )
        self.assertEqual(factors["quantum_urgency"], "HIGH")
        self.assertEqual(factors.get("business_criticality"), "CRITICAL")
        self.assertIsNone(factors.get("data_sensitivity"))
        self.assertEqual(factors.get("nonexistent", "default_val"), "default_val")

    # --------------------------------------------------------------------------
    # Helper Builder Method
    # --------------------------------------------------------------------------
    def _build_valid_assessment(self, **kwargs) -> RiskAssessment:
        defaults = {
            "finding_id": "crypto_test_001",
            "cryptographic_severity": "HIGH",
            "quantum_urgency": "MODERATE",
            "quantum_exposure_ratio": 0.70,
            "contextual_priority_score": 0.50,
            "contextual_priority_classification": "HIGH",
            "overall_risk_classification": "HIGH",
            "confidence_score": 0.88,
            "confidence_classification": "CONFIRMED",
            "assessment_state": "ASSESSED",
            "explanation": "Valid test explanation for cryptographic finding.",
            "risk_factors": RiskFactors(),
            "unknown_factors": (),
            "model_version": RISK_MODEL_VERSION,
        }
        defaults.update(kwargs)
        return RiskAssessment(**defaults)


if __name__ == "__main__":
    unittest.main()
