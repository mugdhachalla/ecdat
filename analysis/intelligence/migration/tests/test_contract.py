"""
Unit tests for MigrationGuidance contract and domain models.
"""

from dataclasses import FrozenInstanceError
import json
import unittest

from analysis.intelligence.migration.models import (
    ALLOWED_GUIDANCE_TYPES,
    ALLOWED_MIGRATION_PRIORITIES,
    ALLOWED_MIGRATION_STRATEGIES,
    ALLOWED_RUNTIME_STATUSES,
    MIGRATION_MODEL_VERSION,
    GuidanceType,
    MigrationGuidance,
    MigrationPriority,
    MigrationStrategy,
    RuntimeStatus,
)


def _valid_guidance(**overrides) -> MigrationGuidance:
    params = {
        "finding_id": "crypto_finding_001",
        "model_version": MIGRATION_MODEL_VERSION,
        "current_algorithm": "RSA",
        "current_variant": "2048",
        "current_operation": "SIGN",
        "current_purpose": "AUTHENTICATION",
        "current_location": "app/auth.py:42",
        "guidance_type": GuidanceType.DIRECT_PQC_MIGRATION.value,
        "recommended_target": "ML-DSA",
        "alternate_targets": ("SLH-DSA",),
        "migration_strategy": MigrationStrategy.DIRECT_REPLACEMENT.value,
        "migration_priority": MigrationPriority.HIGH.value,
        "recommended_actions": ("Action 1", "Action 2"),
        "pre_migration_checks": ("Check 1",),
        "compatibility_considerations": ("Compat 1",),
        "validation_steps": ("Val 1",),
        "runtime_status": RuntimeStatus.CORROBORATED.value,
        "manual_review_required": False,
        "confidence_score": 0.85,
        "confidence_classification": "PROBABLE",
        "risk_assessment_state": "ASSESSED",
        "unknown_factors": (),
        "policy_references": ("FIPS 204 (ML-DSA)",),
        "explanation": "Valid test explanation text.",
    }
    params.update(overrides)
    return MigrationGuidance(**params)


class TestMigrationGuidanceContract(unittest.TestCase):
    """Test instantiation, validation, immutability, and serialization of MigrationGuidance."""

    def test_01_valid_instantiation(self):
        g = _valid_guidance()
        self.assertEqual(g.finding_id, "crypto_finding_001")
        self.assertEqual(g.model_version, MIGRATION_MODEL_VERSION)
        self.assertEqual(g.current_algorithm, "RSA")
        self.assertEqual(g.current_variant, "2048")
        self.assertEqual(g.current_operation, "SIGN")
        self.assertEqual(g.guidance_type, "DIRECT_PQC_MIGRATION")
        self.assertEqual(g.recommended_target, "ML-DSA")
        self.assertEqual(g.alternate_targets, ("SLH-DSA",))
        self.assertEqual(g.migration_strategy, "DIRECT_REPLACEMENT")
        self.assertEqual(g.migration_priority, "HIGH")
        self.assertEqual(g.runtime_status, "CORROBORATED")
        self.assertFalse(g.manual_review_required)
        self.assertEqual(g.confidence_score, 0.85)

    def test_02_empty_finding_id_rejected(self):
        with self.assertRaises(ValueError):
            _valid_guidance(finding_id="")
        with self.assertRaises(ValueError):
            _valid_guidance(finding_id="   ")

    def test_03_invalid_model_version_rejected(self):
        with self.assertRaises(ValueError):
            _valid_guidance(model_version="ECDAT_MIGRATION_V0")

    def test_04_empty_algorithm_or_operation_rejected(self):
        with self.assertRaises(ValueError):
            _valid_guidance(current_algorithm="")
        with self.assertRaises(ValueError):
            _valid_guidance(current_operation="")

    def test_05_invalid_guidance_type_rejected(self):
        with self.assertRaises(ValueError):
            _valid_guidance(guidance_type="INVALID_TYPE")

    def test_06_invalid_migration_strategy_rejected(self):
        with self.assertRaises(ValueError):
            _valid_guidance(migration_strategy="INVALID_STRATEGY")

    def test_07_invalid_migration_priority_rejected(self):
        with self.assertRaises(ValueError):
            _valid_guidance(migration_priority="INVALID_PRIORITY")

    def test_08_invalid_runtime_status_rejected(self):
        with self.assertRaises(ValueError):
            _valid_guidance(runtime_status="NOT_A_STATUS")

    def test_09_invalid_confidence_score_rejected(self):
        with self.assertRaises(ValueError):
            _valid_guidance(confidence_score=-0.1)
        with self.assertRaises(ValueError):
            _valid_guidance(confidence_score=1.1)

    def test_10_invalid_confidence_classification_rejected(self):
        with self.assertRaises(ValueError):
            _valid_guidance(confidence_classification="INVALID_CLASS")

    def test_11_invalid_risk_assessment_state_rejected(self):
        with self.assertRaises(ValueError):
            _valid_guidance(risk_assessment_state="INVALID_STATE")

    def test_12_empty_explanation_rejected(self):
        with self.assertRaises(ValueError):
            _valid_guidance(explanation="")

    def test_13_non_bool_manual_review_rejected(self):
        with self.assertRaises(TypeError):
            _valid_guidance(manual_review_required="true")

    def test_14_immutability(self):
        g = _valid_guidance()
        with self.assertRaises((FrozenInstanceError, AttributeError)):
            g.guidance_type = "HYBRID_TRANSITION"
        with self.assertRaises((FrozenInstanceError, AttributeError)):
            g.finding_id = "mutated_id"

    def test_15_collections_are_tuples(self):
        g = _valid_guidance(
            alternate_targets=["ML-DSA"],
            recommended_actions=["Action 1"],
            pre_migration_checks=["Check 1"],
            compatibility_considerations=["Compat 1"],
            validation_steps=["Val 1"],
            unknown_factors=["factor_1"],
            policy_references=["ref_1"],
        )
        self.assertIsInstance(g.alternate_targets, tuple)
        self.assertIsInstance(g.recommended_actions, tuple)
        self.assertIsInstance(g.pre_migration_checks, tuple)
        self.assertIsInstance(g.compatibility_considerations, tuple)
        self.assertIsInstance(g.validation_steps, tuple)
        self.assertIsInstance(g.unknown_factors, tuple)
        self.assertIsInstance(g.policy_references, tuple)

    def test_16_serialization_round_trip(self):
        original = _valid_guidance()
        as_dict = original.to_dict()
        recovered_from_dict = MigrationGuidance.from_dict(as_dict)
        self.assertEqual(recovered_from_dict, original)

        as_json = original.to_json()
        recovered_from_json = MigrationGuidance.from_json(as_json)
        self.assertEqual(recovered_from_json, original)

    def test_17_slots_behavior(self):
        """Verify __slots__ exists and instances do not have __dict__."""
        self.assertTrue(hasattr(MigrationGuidance, "__slots__"))
        g = _valid_guidance()
        self.assertFalse(hasattr(g, "__dict__"))
        with self.assertRaises((AttributeError, TypeError, FrozenInstanceError)):
            g.undeclared_arbitrary_attribute = "forbidden"

    def test_18_malformed_from_dict_missing_required_keys(self):
        """Verify from_dict raises KeyError when required keys are missing."""
        valid_dict = _valid_guidance().to_dict()
        for required_key in (
            "finding_id",
            "current_algorithm",
            "current_operation",
            "guidance_type",
            "explanation",
        ):
            bad_dict = dict(valid_dict)
            del bad_dict[required_key]
            with self.assertRaises(KeyError):
                MigrationGuidance.from_dict(bad_dict)

    def test_19_malformed_from_dict_invalid_enum_values(self):
        """Verify from_dict rejects invalid enum values."""
        valid_dict = _valid_guidance().to_dict()

        for key, bad_val in [
            ("guidance_type", "BOGUS_TYPE"),
            ("migration_strategy", "BOGUS_STRATEGY"),
            ("migration_priority", "BOGUS_PRIORITY"),
            ("runtime_status", "BOGUS_STATUS"),
        ]:
            bad_dict = dict(valid_dict)
            bad_dict[key] = bad_val
            with self.assertRaises(ValueError):
                MigrationGuidance.from_dict(bad_dict)

    def test_20_malformed_from_dict_invalid_field_types(self):
        """Verify from_dict rejects invalid types or out-of-range values."""
        valid_dict = _valid_guidance().to_dict()

        # Non-numeric confidence score
        bad_dict = dict(valid_dict)
        bad_dict["confidence_score"] = "invalid_number"
        with self.assertRaises(ValueError):
            MigrationGuidance.from_dict(bad_dict)

        # Out-of-range confidence score
        bad_dict["confidence_score"] = 5.0
        with self.assertRaises(ValueError):
            MigrationGuidance.from_dict(bad_dict)

    def test_21_malformed_from_json_invalid_syntax(self):
        """Verify from_json rejects syntactically malformed JSON strings."""
        with self.assertRaises(json.JSONDecodeError):
            MigrationGuidance.from_json("invalid json string {")

    def test_22_independent_json_deserialization_fixture(self):
        """Verify deserialization from an independently authored JSON string fixture."""
        independent_json = json.dumps({
            "finding_id": "independent_001",
            "model_version": "ECDAT_MIGRATION_V1",
            "current_algorithm": "RSA",
            "current_variant": "2048",
            "current_operation": "SIGN",
            "current_purpose": "AUTHENTICATION",
            "current_location": "auth.py:10",
            "guidance_type": "DIRECT_PQC_MIGRATION",
            "recommended_target": "ML-DSA",
            "alternate_targets": ["SLH-DSA"],
            "migration_strategy": "DIRECT_REPLACEMENT",
            "migration_priority": "HIGH",
            "recommended_actions": ["Migrate to ML-DSA"],
            "pre_migration_checks": ["Check key size"],
            "compatibility_considerations": ["Validate signature size"],
            "validation_steps": ["Verify signatures"],
            "runtime_status": "NOT_AVAILABLE",
            "manual_review_required": False,
            "confidence_score": 0.9,
            "confidence_classification": "CONFIRMED",
            "risk_assessment_state": "ASSESSED",
            "unknown_factors": [],
            "policy_references": ["FIPS 204"],
            "explanation": "Independent fixture explanation.",
        })
        obj = MigrationGuidance.from_json(independent_json)
        self.assertEqual(obj.finding_id, "independent_001")
        self.assertEqual(obj.recommended_target, "ML-DSA")
        self.assertEqual(obj.alternate_targets, ("SLH-DSA",))
        self.assertFalse(obj.manual_review_required)


class TestMigrationEnums(unittest.TestCase):
    """Test canonical allowed values of migration enums."""

    def test_01_guidance_types(self):
        expected = {
            "DIRECT_PQC_MIGRATION",
            "HYBRID_TRANSITION",
            "SYMMETRIC_KEY_REVIEW",
            "CLASSICAL_REMEDIATION",
            "MANUAL_REVIEW",
            "NO_ACTION",
            "UNSUPPORTED",
        }
        self.assertEqual(ALLOWED_GUIDANCE_TYPES, expected)

    def test_02_runtime_statuses(self):
        expected = {
            "NOT_AVAILABLE",
            "CORROBORATED",
            "SHADOW",
            "RUNTIME_ONLY",
            "MISMATCH",
            "UNKNOWN",
        }
        self.assertEqual(ALLOWED_RUNTIME_STATUSES, expected)

    def test_03_migration_strategies(self):
        expected = {"DIRECT_REPLACEMENT", "HYBRID", "NOT_APPLICABLE"}
        self.assertEqual(ALLOWED_MIGRATION_STRATEGIES, expected)

    def test_04_migration_priorities(self):
        expected = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "NOT_APPLICABLE"}
        self.assertEqual(ALLOWED_MIGRATION_PRIORITIES, expected)


if __name__ == "__main__":
    unittest.main()

