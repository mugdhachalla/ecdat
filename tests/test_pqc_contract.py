"""
Unit tests for ECDAT PQC Decision Engine Contract.

Verifies the data boundary, typing, immutability, structural validation,
and serialization of:
- PQCRecommendation
- Associated enums (QuantumVulnerabilityStatus, PQCRecommendedAction,
  PQCMigrationStrategy, PQCMigrationPriority)
- Reuse of upstream enums (RiskAssessmentState, ConfidenceClassification)

Does NOT test PQC decision logic, quantum vulnerability classification,
operation-to-role mapping, SLH-DSA threshold behavior, or migration strategy
selection -- those belong to the Decision Engine, implemented separately.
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
    RiskAssessmentState,
    ALLOWED_RISK_ASSESSMENT_STATES,
)
from analysis.intelligence.contracts.pqc_contract import (
    PQC_MODEL_VERSION,
    QuantumVulnerabilityStatus,
    ALLOWED_QUANTUM_VULNERABILITY_STATUSES,
    PQCRecommendedAction,
    ALLOWED_PQC_RECOMMENDED_ACTIONS,
    PQCMigrationStrategy,
    ALLOWED_PQC_MIGRATION_STRATEGIES,
    PQCMigrationPriority,
    ALLOWED_PQC_MIGRATION_PRIORITIES,
    PQCRecommendation,
)


class TestPQCContract(unittest.TestCase):
    """Contract-level tests verifying the PQCRecommendation data boundary for ECDAT_PQC_V1."""

    # --------------------------------------------------------------------------
    # 1. Valid Construction
    # --------------------------------------------------------------------------
    def test_01_valid_construction(self):
        """Test constructing a fully populated PQCRecommendation."""
        rec = self._build_valid_recommendation()
        self.assertEqual(rec.finding_id, "crypto_test_001")
        self.assertEqual(rec.model_version, "ECDAT_PQC_V1")
        self.assertEqual(rec.input_algorithm, "RSA")
        self.assertEqual(rec.input_variant, "2048")
        self.assertEqual(rec.input_operation, "SIGN")
        self.assertEqual(rec.quantum_vulnerability_status, "QUANTUM_VULNERABLE")
        self.assertEqual(rec.recommended_action, "MIGRATE_TO_SIGNATURE_PQC")
        self.assertEqual(rec.primary_candidate, "ML-DSA")
        self.assertEqual(rec.alternate_candidates, ("SLH-DSA",))
        self.assertEqual(rec.migration_strategy, "PURE_PQC")
        self.assertEqual(rec.migration_priority, "HIGH")
        self.assertEqual(rec.risk_assessment_state, "ASSESSED")
        self.assertAlmostEqual(rec.confidence_score, 0.8815)
        self.assertEqual(rec.confidence_classification, "CONFIRMED")
        self.assertFalse(rec.requires_manual_review)
        self.assertEqual(rec.policy_references, ("FIPS 204", "FIPS 186-5", "NIST IR 8547"))
        self.assertEqual(rec.unknown_factors, ())
        self.assertIn("Deterministic test explanation", rec.explanation)

    # --------------------------------------------------------------------------
    # 2. Every Enum Value (Frozen Categories)
    # --------------------------------------------------------------------------
    def test_02_enum_values(self):
        """Test that all PQC enums expose the exact frozen category sets, no extras."""
        self.assertEqual(
            ALLOWED_QUANTUM_VULNERABILITY_STATUSES,
            {"QUANTUM_VULNERABLE", "NOT_QUANTUM_VULNERABLE", "CLASSICAL_WEAKNESS_ONLY", "UNKNOWN"},
        )
        self.assertEqual(
            ALLOWED_PQC_RECOMMENDED_ACTIONS,
            {
                "MIGRATE_TO_KEY_ESTABLISHMENT_PQC",
                "MIGRATE_TO_SIGNATURE_PQC",
                "ROLE_AMBIGUOUS_MULTIPLE_CANDIDATES",
                "NO_PQC_MIGRATION_REQUIRED",
                "SYMMETRIC_KEY_LENGTH_REVIEW",
                "NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY",
                "UNKNOWN_ALGORITHM",
                "UNKNOWN_OPERATION",
                "UNSUPPORTED_COMBINATION",
            },
        )
        self.assertEqual(
            ALLOWED_PQC_MIGRATION_STRATEGIES,
            {"PURE_PQC", "HYBRID_TRANSITIONAL", "NOT_APPLICABLE"},
        )
        self.assertEqual(
            ALLOWED_PQC_MIGRATION_PRIORITIES,
            {"LOW", "MEDIUM", "HIGH", "CRITICAL", "NOT_APPLICABLE"},
        )

    # --------------------------------------------------------------------------
    # 3. Invalid Enum Values Rejected
    # --------------------------------------------------------------------------
    def test_03_invalid_quantum_vulnerability_status_rejected(self):
        with self.assertRaises(ValueError):
            self._build_valid_recommendation(quantum_vulnerability_status="MAYBE_VULNERABLE")

    def test_03b_invalid_recommended_action_rejected(self):
        with self.assertRaises(ValueError):
            self._build_valid_recommendation(recommended_action="JUST_DO_SOMETHING")

    def test_03c_invalid_migration_strategy_rejected(self):
        with self.assertRaises(ValueError):
            self._build_valid_recommendation(migration_strategy="PARTIAL_PQC")

    def test_03d_invalid_migration_priority_rejected(self):
        with self.assertRaises(ValueError):
            self._build_valid_recommendation(migration_priority="URGENT")

    def test_03e_invalid_risk_assessment_state_rejected(self):
        with self.assertRaises(ValueError):
            self._build_valid_recommendation(risk_assessment_state="PENDING")

    def test_03f_invalid_confidence_classification_rejected(self):
        with self.assertRaises(ValueError):
            self._build_valid_recommendation(confidence_classification="CERTAIN")

    # --------------------------------------------------------------------------
    # 4. Empty finding_id Rejection
    # --------------------------------------------------------------------------
    def test_04_empty_finding_id_rejection(self):
        with self.assertRaises(ValueError):
            self._build_valid_recommendation(finding_id="")
        with self.assertRaises(ValueError):
            self._build_valid_recommendation(finding_id="   ")

    # --------------------------------------------------------------------------
    # 5. Empty algorithm Rejection
    # --------------------------------------------------------------------------
    def test_05_empty_algorithm_rejection(self):
        with self.assertRaises(ValueError):
            self._build_valid_recommendation(input_algorithm="")
        with self.assertRaises(ValueError):
            self._build_valid_recommendation(input_algorithm="   ")

    # --------------------------------------------------------------------------
    # 6. Empty operation Rejection
    # --------------------------------------------------------------------------
    def test_06_empty_operation_rejection(self):
        with self.assertRaises(ValueError):
            self._build_valid_recommendation(input_operation="")
        with self.assertRaises(ValueError):
            self._build_valid_recommendation(input_operation="   ")

    # --------------------------------------------------------------------------
    # 7. Invalid Model Version Rejection
    # --------------------------------------------------------------------------
    def test_07_invalid_model_version_rejection(self):
        with self.assertRaises(ValueError):
            self._build_valid_recommendation(model_version="ECDAT_PQC_V2")
        with self.assertRaises(ValueError):
            self._build_valid_recommendation(model_version="")

    def test_07b_model_version_defaults_correctly(self):
        rec = self._build_valid_recommendation()
        self.assertEqual(rec.model_version, PQC_MODEL_VERSION)
        self.assertEqual(rec.model_version, "ECDAT_PQC_V1")

    # --------------------------------------------------------------------------
    # 8 & 9. Confidence Score Bounds Rejection
    # --------------------------------------------------------------------------
    def test_08_confidence_below_zero_rejection(self):
        with self.assertRaises(ValueError):
            self._build_valid_recommendation(confidence_score=-0.01)

    def test_09_confidence_above_one_rejection(self):
        with self.assertRaises(ValueError):
            self._build_valid_recommendation(confidence_score=1.01)

    def test_09b_confidence_score_boundary_values_accepted(self):
        self._build_valid_recommendation(confidence_score=0.0)
        self._build_valid_recommendation(confidence_score=1.0)

    def test_09c_confidence_score_non_numeric_rejected(self):
        with self.assertRaises(TypeError):
            self._build_valid_recommendation(confidence_score="high")

    # --------------------------------------------------------------------------
    # 10. Frozen Dataclass Behavior
    # --------------------------------------------------------------------------
    def test_10_immutability(self):
        rec = self._build_valid_recommendation()
        with self.assertRaises(FrozenInstanceError):
            rec.recommended_action = "NO_PQC_MIGRATION_REQUIRED"
        with self.assertRaises(FrozenInstanceError):
            rec.finding_id = "mutated"
        with self.assertRaises(FrozenInstanceError):
            rec.confidence_score = 0.1

    # --------------------------------------------------------------------------
    # 11. to_dict Round Trip
    # --------------------------------------------------------------------------
    def test_11_to_dict_round_trip(self):
        rec = self._build_valid_recommendation()
        d = rec.to_dict()
        self.assertEqual(d["finding_id"], "crypto_test_001")
        self.assertEqual(d["model_version"], "ECDAT_PQC_V1")
        self.assertIsInstance(d["alternate_candidates"], list)
        self.assertIsInstance(d["policy_references"], list)
        self.assertIsInstance(d["unknown_factors"], list)

        restored = PQCRecommendation.from_dict(d)
        self.assertEqual(restored, rec)

    # --------------------------------------------------------------------------
    # 12. to_json Round Trip
    # --------------------------------------------------------------------------
    def test_12_to_json_round_trip(self):
        rec = self._build_valid_recommendation(
            unknown_factors=("input_operation",),
        )
        json_str = rec.to_json(indent=2)
        self.assertIsInstance(json_str, str)
        parsed = json.loads(json_str)
        self.assertEqual(parsed["finding_id"], rec.finding_id)

        restored = PQCRecommendation.from_json(json_str)
        self.assertEqual(restored, rec)

    # --------------------------------------------------------------------------
    # 13. Tuple Conversion During Deserialization
    # --------------------------------------------------------------------------
    def test_13_tuple_conversion_during_deserialization(self):
        data = self._valid_dict()
        data["alternate_candidates"] = ["SLH-DSA"]
        data["policy_references"] = ["FIPS 204", "NIST IR 8547"]
        data["unknown_factors"] = ["input_operation"]

        rec = PQCRecommendation.from_dict(data)
        self.assertIsInstance(rec.alternate_candidates, tuple)
        self.assertIsInstance(rec.policy_references, tuple)
        self.assertIsInstance(rec.unknown_factors, tuple)
        self.assertEqual(rec.alternate_candidates, ("SLH-DSA",))

    # --------------------------------------------------------------------------
    # 14. Invalid JSON Rejection
    # --------------------------------------------------------------------------
    def test_14_invalid_json_rejection(self):
        with self.assertRaises(json.JSONDecodeError):
            PQCRecommendation.from_json("{ not valid json")

    # --------------------------------------------------------------------------
    # 15. Invalid Dictionary Rejection
    # --------------------------------------------------------------------------
    def test_15_invalid_dictionary_missing_required_key_rejection(self):
        data = self._valid_dict()
        del data["input_algorithm"]
        with self.assertRaises(KeyError):
            PQCRecommendation.from_dict(data)

    def test_15b_invalid_dictionary_bad_enum_value_rejection(self):
        data = self._valid_dict()
        data["recommended_action"] = "DO_SOMETHING_UNDEFINED"
        with self.assertRaises(ValueError):
            PQCRecommendation.from_dict(data)

    # --------------------------------------------------------------------------
    # 16. Optional Variant Handling
    # --------------------------------------------------------------------------
    def test_16_optional_variant_handling(self):
        rec_with_variant = self._build_valid_recommendation(input_variant="2048")
        self.assertEqual(rec_with_variant.input_variant, "2048")

        rec_without_variant = self._build_valid_recommendation(input_variant=None)
        self.assertIsNone(rec_without_variant.input_variant)

        # Missing key in dict form also yields None, not an error
        data = self._valid_dict()
        del data["input_variant"]
        rec_from_missing = PQCRecommendation.from_dict(data)
        self.assertIsNone(rec_from_missing.input_variant)

    # --------------------------------------------------------------------------
    # 17. Empty Candidate List Handling
    # --------------------------------------------------------------------------
    def test_17_empty_candidate_list_handling(self):
        rec = self._build_valid_recommendation(
            recommended_action="NO_PQC_MIGRATION_REQUIRED",
            primary_candidate=None,
            alternate_candidates=(),
            migration_strategy="NOT_APPLICABLE",
            migration_priority="NOT_APPLICABLE",
        )
        self.assertIsNone(rec.primary_candidate)
        self.assertEqual(rec.alternate_candidates, ())

    # --------------------------------------------------------------------------
    # 18. Manual Review Field
    # --------------------------------------------------------------------------
    def test_18_manual_review_field_boolean_enforced(self):
        rec_true = self._build_valid_recommendation(requires_manual_review=True)
        self.assertTrue(rec_true.requires_manual_review)
        rec_false = self._build_valid_recommendation(requires_manual_review=False)
        self.assertFalse(rec_false.requires_manual_review)

        with self.assertRaises(TypeError):
            self._build_valid_recommendation(requires_manual_review="yes")
        with self.assertRaises(TypeError):
            self._build_valid_recommendation(requires_manual_review=1)

    # --------------------------------------------------------------------------
    # 19. Unknown Factors
    # --------------------------------------------------------------------------
    def test_19_unknown_factors_tracking(self):
        rec = self._build_valid_recommendation(
            unknown_factors=("input_operation", "input_algorithm"),
        )
        self.assertEqual(rec.unknown_factors, ("input_operation", "input_algorithm"))
        self.assertIsInstance(rec.unknown_factors, tuple)

    # --------------------------------------------------------------------------
    # 20. Policy References
    # --------------------------------------------------------------------------
    def test_20_policy_references(self):
        rec = self._build_valid_recommendation(
            policy_references=("FIPS 203", "NIST SP 800-56B Rev. 2", "NIST IR 8547"),
        )
        self.assertEqual(
            rec.policy_references,
            ("FIPS 203", "NIST SP 800-56B Rev. 2", "NIST IR 8547"),
        )

        with self.assertRaises(TypeError):
            self._build_valid_recommendation(policy_references=("FIPS 204", ""))
        with self.assertRaises(TypeError):
            self._build_valid_recommendation(policy_references=(123,))

    # --------------------------------------------------------------------------
    # 21. RiskAssessmentState Reuse (not redefined)
    # --------------------------------------------------------------------------
    def test_21_risk_assessment_state_reuse(self):
        """Confirm the PQC contract reuses the exact RiskAssessmentState enum, not a copy."""
        self.assertEqual(ALLOWED_RISK_ASSESSMENT_STATES, {"ASSESSED", "UNCERTAIN"})
        rec = self._build_valid_recommendation(
            risk_assessment_state=RiskAssessmentState.UNCERTAIN
        )
        self.assertEqual(rec.risk_assessment_state, "UNCERTAIN")

    # --------------------------------------------------------------------------
    # 22. ConfidenceClassification Reuse (not redefined)
    # --------------------------------------------------------------------------
    def test_22_confidence_classification_reuse(self):
        """Confirm the PQC contract reuses the exact ConfidenceClassification enum, not a copy."""
        self.assertEqual(
            ALLOWED_CONFIDENCE_CLASSIFICATIONS,
            {"CONFIRMED", "PROBABLE", "POSSIBLE", "UNKNOWN"},
        )
        rec = self._build_valid_recommendation(
            confidence_classification=ConfidenceClassification.POSSIBLE
        )
        self.assertEqual(rec.confidence_classification, "POSSIBLE")

    # --------------------------------------------------------------------------
    # 23. Golden Case Shape Representability
    #
    # The Decision Engine does not exist yet -- these tests do not exercise any
    # decision logic. They only prove the contract can structurally represent
    # every distinct output shape described in docs/pqc_golden_test_cases.json,
    # by hand-constructing each shape directly.
    # --------------------------------------------------------------------------
    def test_23a_signature_migration_with_alternate_shape(self):
        """RSA SIGN, HIGH priority -> ML-DSA + SLH-DSA alternate."""
        rec = PQCRecommendation(
            finding_id="pqc_gc_001", input_algorithm="RSA", input_variant="2048",
            input_operation="SIGN", quantum_vulnerability_status="QUANTUM_VULNERABLE",
            recommended_action="MIGRATE_TO_SIGNATURE_PQC", primary_candidate="ML-DSA",
            migration_strategy="PURE_PQC", migration_priority="HIGH",
            risk_assessment_state="ASSESSED", confidence_score=0.8815,
            confidence_classification="CONFIRMED", requires_manual_review=False,
            explanation="x", alternate_candidates=("SLH-DSA",),
            policy_references=("FIPS 204", "FIPS 186-5", "NIST IR 8547"),
        )
        self.assertEqual(rec.recommended_action, "MIGRATE_TO_SIGNATURE_PQC")

    def test_23b_key_establishment_hybrid_shape(self):
        """ECDH KEY_AGREEMENT -> ML-KEM, hybrid transitional."""
        rec = PQCRecommendation(
            finding_id="pqc_gc_004", input_algorithm="ECDH", input_variant="P-256",
            input_operation="KEY_AGREEMENT", quantum_vulnerability_status="QUANTUM_VULNERABLE",
            recommended_action="MIGRATE_TO_KEY_ESTABLISHMENT_PQC", primary_candidate="ML-KEM",
            migration_strategy="HYBRID_TRANSITIONAL", migration_priority="MEDIUM",
            risk_assessment_state="ASSESSED", confidence_score=0.80,
            confidence_classification="PROBABLE", requires_manual_review=False,
            explanation="x", policy_references=("FIPS 203", "NIST IR 8547"),
        )
        self.assertEqual(rec.migration_strategy, "HYBRID_TRANSITIONAL")

    def test_23c_role_ambiguous_shape(self):
        """RSA KEY_GENERATION -> ambiguous, both candidates as alternates, no primary."""
        rec = PQCRecommendation(
            finding_id="pqc_gc_013", input_algorithm="RSA", input_variant="2048",
            input_operation="KEY_GENERATION", quantum_vulnerability_status="QUANTUM_VULNERABLE",
            recommended_action="ROLE_AMBIGUOUS_MULTIPLE_CANDIDATES", primary_candidate=None,
            migration_strategy="NOT_APPLICABLE", migration_priority="MEDIUM",
            risk_assessment_state="ASSESSED", confidence_score=0.70,
            confidence_classification="PROBABLE", requires_manual_review=True,
            explanation="x", alternate_candidates=("ML-KEM", "ML-DSA"),
            policy_references=("FIPS 203", "FIPS 204", "NIST IR 8547"),
        )
        self.assertIsNone(rec.primary_candidate)
        self.assertTrue(rec.requires_manual_review)

    def test_23d_ecdsa_keygen_unambiguous_shape(self):
        """ECDSA KEY_GENERATION -> unambiguous, resolves directly to signature PQC."""
        rec = PQCRecommendation(
            finding_id="pqc_gc_014", input_algorithm="ECDSA", input_variant="P-256",
            input_operation="KEY_GENERATION", quantum_vulnerability_status="QUANTUM_VULNERABLE",
            recommended_action="MIGRATE_TO_SIGNATURE_PQC", primary_candidate="ML-DSA",
            migration_strategy="PURE_PQC", migration_priority="MEDIUM",
            risk_assessment_state="ASSESSED", confidence_score=0.70,
            confidence_classification="PROBABLE", requires_manual_review=False,
            explanation="x", policy_references=("FIPS 204", "NIST IR 8547"),
        )
        self.assertFalse(rec.requires_manual_review)

    def test_23e_aes_256_no_migration_shape(self):
        rec = PQCRecommendation(
            finding_id="pqc_gc_006", input_algorithm="AES", input_variant="256",
            input_operation="ENCRYPT", quantum_vulnerability_status="NOT_QUANTUM_VULNERABLE",
            recommended_action="NO_PQC_MIGRATION_REQUIRED", primary_candidate=None,
            migration_strategy="NOT_APPLICABLE", migration_priority="NOT_APPLICABLE",
            risk_assessment_state="ASSESSED", confidence_score=0.90,
            confidence_classification="CONFIRMED", requires_manual_review=False,
            explanation="x", policy_references=("NIST PQC FAQ",),
        )
        self.assertEqual(rec.migration_priority, "NOT_APPLICABLE")

    def test_23f_aes_128_key_length_review_shape(self):
        rec = PQCRecommendation(
            finding_id="pqc_gc_007", input_algorithm="AES", input_variant="128",
            input_operation="ENCRYPT", quantum_vulnerability_status="NOT_QUANTUM_VULNERABLE",
            recommended_action="SYMMETRIC_KEY_LENGTH_REVIEW", primary_candidate=None,
            migration_strategy="NOT_APPLICABLE", migration_priority="NOT_APPLICABLE",
            risk_assessment_state="ASSESSED", confidence_score=0.85,
            confidence_classification="CONFIRMED", requires_manual_review=False,
            explanation="x", policy_references=("NIST PQC FAQ",),
        )
        self.assertEqual(rec.recommended_action, "SYMMETRIC_KEY_LENGTH_REVIEW")

    def test_23g_classical_weakness_only_shapes(self):
        """SHA1, MD5, DES, TripleDES all share the same output shape."""
        for algo, op in (("SHA1", "HASH"), ("MD5", "HASH"), ("DES", "ENCRYPT"), ("TripleDES", "ENCRYPT")):
            rec = PQCRecommendation(
                finding_id=f"pqc_gc_{algo}", input_algorithm=algo, input_variant=None,
                input_operation=op, quantum_vulnerability_status="CLASSICAL_WEAKNESS_ONLY",
                recommended_action="NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY", primary_candidate=None,
                migration_strategy="NOT_APPLICABLE", migration_priority="NOT_APPLICABLE",
                risk_assessment_state="ASSESSED", confidence_score=0.90,
                confidence_classification="CONFIRMED", requires_manual_review=False,
                explanation="x",
            )
            self.assertEqual(rec.quantum_vulnerability_status, "CLASSICAL_WEAKNESS_ONLY")

    def test_23h_sha256_no_migration_shape(self):
        rec = PQCRecommendation(
            finding_id="pqc_gc_008", input_algorithm="SHA256", input_variant=None,
            input_operation="HASH", quantum_vulnerability_status="NOT_QUANTUM_VULNERABLE",
            recommended_action="NO_PQC_MIGRATION_REQUIRED", primary_candidate=None,
            migration_strategy="NOT_APPLICABLE", migration_priority="NOT_APPLICABLE",
            risk_assessment_state="ASSESSED", confidence_score=0.78,
            confidence_classification="PROBABLE", requires_manual_review=False,
            explanation="x", policy_references=("NIST PQC FAQ",),
        )
        self.assertEqual(rec.recommended_action, "NO_PQC_MIGRATION_REQUIRED")

    def test_23i_unknown_algorithm_shape(self):
        rec = PQCRecommendation(
            finding_id="pqc_gc_015", input_algorithm="Blowfish", input_variant=None,
            input_operation="ENCRYPT", quantum_vulnerability_status="UNKNOWN",
            recommended_action="UNKNOWN_ALGORITHM", primary_candidate=None,
            migration_strategy="NOT_APPLICABLE", migration_priority="MEDIUM",
            risk_assessment_state="UNCERTAIN", confidence_score=0.50,
            confidence_classification="POSSIBLE", requires_manual_review=True,
            explanation="x",
        )
        self.assertEqual(rec.recommended_action, "UNKNOWN_ALGORITHM")
        self.assertTrue(rec.requires_manual_review)

    def test_23j_unknown_operation_shape(self):
        rec = PQCRecommendation(
            finding_id="pqc_gc_016", input_algorithm="RSA", input_variant="2048",
            input_operation="UNKNOWN", quantum_vulnerability_status="QUANTUM_VULNERABLE",
            recommended_action="UNKNOWN_OPERATION", primary_candidate=None,
            migration_strategy="NOT_APPLICABLE", migration_priority="HIGH",
            risk_assessment_state="ASSESSED", confidence_score=0.60,
            confidence_classification="POSSIBLE", requires_manual_review=True,
            explanation="x",
        )
        self.assertEqual(rec.recommended_action, "UNKNOWN_OPERATION")

    def test_23k_unsupported_combination_shape(self):
        rec = PQCRecommendation(
            finding_id="pqc_gc_017", input_algorithm="ECDH", input_variant="P-256",
            input_operation="SIGN", quantum_vulnerability_status="QUANTUM_VULNERABLE",
            recommended_action="UNSUPPORTED_COMBINATION", primary_candidate=None,
            migration_strategy="NOT_APPLICABLE", migration_priority="MEDIUM",
            risk_assessment_state="ASSESSED", confidence_score=0.65,
            confidence_classification="POSSIBLE", requires_manual_review=True,
            explanation="x",
        )
        self.assertEqual(rec.recommended_action, "UNSUPPORTED_COMBINATION")

    def test_23l_uncertain_risk_assessment_state_shape(self):
        """RSA SIGN with RiskAssessment.assessment_state = UNCERTAIN, still a full recommendation."""
        rec = PQCRecommendation(
            finding_id="pqc_gc_018", input_algorithm="RSA", input_variant="2048",
            input_operation="SIGN", quantum_vulnerability_status="QUANTUM_VULNERABLE",
            recommended_action="MIGRATE_TO_SIGNATURE_PQC", primary_candidate="ML-DSA",
            migration_strategy="PURE_PQC", migration_priority="HIGH",
            risk_assessment_state="UNCERTAIN", confidence_score=0.88,
            confidence_classification="CONFIRMED", requires_manual_review=False,
            explanation="x", alternate_candidates=("SLH-DSA",),
            policy_references=("FIPS 204", "FIPS 186-5", "NIST IR 8547"),
        )
        self.assertEqual(rec.risk_assessment_state, "UNCERTAIN")
        self.assertFalse(rec.requires_manual_review)

    # --------------------------------------------------------------------------
    # Helper Builder Methods
    # --------------------------------------------------------------------------
    def _build_valid_recommendation(self, **kwargs) -> PQCRecommendation:
        defaults = {
            "finding_id": "crypto_test_001",
            "input_algorithm": "RSA",
            "input_variant": "2048",
            "input_operation": "SIGN",
            "quantum_vulnerability_status": "QUANTUM_VULNERABLE",
            "recommended_action": "MIGRATE_TO_SIGNATURE_PQC",
            "primary_candidate": "ML-DSA",
            "migration_strategy": "PURE_PQC",
            "migration_priority": "HIGH",
            "risk_assessment_state": "ASSESSED",
            "confidence_score": 0.8815,
            "confidence_classification": "CONFIRMED",
            "requires_manual_review": False,
            "explanation": "Deterministic test explanation for a cryptographic finding.",
            "alternate_candidates": ("SLH-DSA",),
            "policy_references": ("FIPS 204", "FIPS 186-5", "NIST IR 8547"),
            "unknown_factors": (),
            "model_version": PQC_MODEL_VERSION,
        }
        defaults.update(kwargs)
        return PQCRecommendation(**defaults)

    def _valid_dict(self) -> dict:
        return self._build_valid_recommendation().to_dict()


if __name__ == "__main__":
    unittest.main()
