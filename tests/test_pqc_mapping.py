"""
Unit tests for ECDAT PQC decision matrix orchestration (mapping.py).

Verifies:
- AES key-length adequacy boundary (128/192/256 and unspecified variant).
- SHA256/MD5/SHA1/DES/TripleDES/unknown-algorithm dispatch.
- The SLH-DSA Alternate Surfacing Rule boundary (LOW/MEDIUM vs HIGH/CRITICAL).
- Risk priority pass-through, including the exact rule verified against
  docs/pqc_golden_test_cases.json: only NO_PQC_MIGRATION_REQUIRED,
  SYMMETRIC_KEY_LENGTH_REVIEW, and NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY
  yield migration_priority = NOT_APPLICABLE; every other action (including
  the unknown/unsupported/ambiguous states) still passes through the
  upstream overall_risk_classification.
"""

from pathlib import Path
import sys
import unittest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from analysis.intelligence.pqc.configuration import PQCConfiguration
from analysis.intelligence.pqc.mapping import (
    apply_slh_dsa_overlay,
    resolve_base_action,
    resolve_migration_priority,
)
from analysis.intelligence.pqc.models import RoleMappingResult


class TestAESKeyLengthBoundary(unittest.TestCase):
    """AES must never be automatically classified as quantum vulnerable (spec Section 11.1)."""

    def setUp(self):
        self.config = PQCConfiguration.default()

    def test_01_aes_256_no_migration_required(self):
        result = resolve_base_action("AES", "256", "ENCRYPT", self.config)
        self.assertEqual(result.recommended_action, "NO_PQC_MIGRATION_REQUIRED")

    def test_02_aes_128_symmetric_key_length_review(self):
        result = resolve_base_action("AES", "128", "ENCRYPT", self.config)
        self.assertEqual(result.recommended_action, "SYMMETRIC_KEY_LENGTH_REVIEW")

    def test_03_aes_192_symmetric_key_length_review(self):
        """192 < 256 -> still below the adequacy threshold."""
        result = resolve_base_action("AES", "192", "ENCRYPT", self.config)
        self.assertEqual(result.recommended_action, "SYMMETRIC_KEY_LENGTH_REVIEW")

    def test_04_aes_unspecified_variant_symmetric_key_length_review(self):
        result = resolve_base_action("AES", None, "ENCRYPT", self.config)
        self.assertEqual(result.recommended_action, "SYMMETRIC_KEY_LENGTH_REVIEW")

    def test_05_aes_non_numeric_variant_treated_as_inadequate(self):
        result = resolve_base_action("AES", "not-a-number", "ENCRYPT", self.config)
        self.assertEqual(result.recommended_action, "SYMMETRIC_KEY_LENGTH_REVIEW")

    def test_06_aes_384_above_threshold_no_migration_required(self):
        result = resolve_base_action("AES", "384", "ENCRYPT", self.config)
        self.assertEqual(result.recommended_action, "NO_PQC_MIGRATION_REQUIRED")

    def test_07_aes_quantum_status_never_vulnerable_regardless_of_variant(self):
        for variant in ("128", "192", "256", None):
            with self.subTest(variant=variant):
                result = resolve_base_action("AES", variant, "ENCRYPT", self.config)
                # AES never reaches QUANTUM_VULNERABLE candidate selection --
                # primary_candidate must remain None in every case.
                self.assertIsNone(result.primary_candidate)


class TestHashAndLegacySymmetricDispatch(unittest.TestCase):
    """Classical weaknesses and non-quantum-vulnerable hashes must never become PQC migrations."""

    def setUp(self):
        self.config = PQCConfiguration.default()

    def test_08_sha256_no_migration_required(self):
        result = resolve_base_action("SHA256", None, "HASH", self.config)
        self.assertEqual(result.recommended_action, "NO_PQC_MIGRATION_REQUIRED")
        self.assertEqual(result.policy_references, ("NIST PQC FAQ",))

    def test_09_sha1_classical_weakness_only(self):
        result = resolve_base_action("SHA1", None, "HASH", self.config)
        self.assertEqual(result.recommended_action, "NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY")
        self.assertEqual(result.policy_references, ("NIST SP 800-131A Rev. 2",))

    def test_10_md5_classical_weakness_only(self):
        result = resolve_base_action("MD5", None, "HASH", self.config)
        self.assertEqual(result.recommended_action, "NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY")
        self.assertEqual(result.policy_references, ("NIST SP 800-131A Rev. 2",))

    def test_11_tripledes_classical_weakness_only(self):
        result = resolve_base_action("TripleDES", "168", "ENCRYPT", self.config)
        self.assertEqual(result.recommended_action, "NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY")
        self.assertEqual(result.policy_references, ("NIST SP 800-131A Rev. 2",))

    def test_12_des_classical_weakness_only_no_citation(self):
        """Single DES intentionally has no policy citation (spec Section 9, row 18)."""
        result = resolve_base_action("DES", "56", "ENCRYPT", self.config)
        self.assertEqual(result.recommended_action, "NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY")
        self.assertEqual(result.policy_references, ())

    def test_13_none_of_these_require_manual_review(self):
        for algo, op in (("SHA256", "HASH"), ("SHA1", "HASH"), ("MD5", "HASH"),
                         ("DES", "ENCRYPT"), ("TripleDES", "ENCRYPT")):
            with self.subTest(algorithm=algo):
                result = resolve_base_action(algo, None, op, self.config)
                self.assertFalse(result.requires_manual_review)


class TestUnknownAlgorithm(unittest.TestCase):
    def setUp(self):
        self.config = PQCConfiguration.default()

    def test_14_unrecognized_algorithm(self):
        result = resolve_base_action("Blowfish", None, "ENCRYPT", self.config)
        self.assertEqual(result.recommended_action, "UNKNOWN_ALGORITHM")
        self.assertIsNone(result.primary_candidate)
        self.assertTrue(result.requires_manual_review)
        self.assertEqual(result.unknown_factors, ("input_algorithm",))


class TestSLHDSAAlternateThreshold(unittest.TestCase):
    """Verifies the finalized SLH-DSA Alternate Surfacing Rule (spec Section 10.2)."""

    def setUp(self):
        self.config = PQCConfiguration.default()

    def _signature_result(self):
        return RoleMappingResult(
            recommended_action="MIGRATE_TO_SIGNATURE_PQC",
            primary_candidate="ML-DSA",
            alternate_candidates=(),
            migration_strategy="PURE_PQC",
            policy_references=("FIPS 204", "NIST IR 8547"),
            requires_manual_review=False,
            unknown_factors=(),
        )

    def test_15_low_priority_no_alternate(self):
        result = apply_slh_dsa_overlay(self._signature_result(), "LOW", self.config)
        self.assertEqual(result.alternate_candidates, ())

    def test_16_medium_priority_no_alternate(self):
        result = apply_slh_dsa_overlay(self._signature_result(), "MEDIUM", self.config)
        self.assertEqual(result.alternate_candidates, ())

    def test_17_high_priority_adds_slh_dsa(self):
        result = apply_slh_dsa_overlay(self._signature_result(), "HIGH", self.config)
        self.assertEqual(result.alternate_candidates, ("SLH-DSA",))

    def test_18_critical_priority_adds_slh_dsa(self):
        result = apply_slh_dsa_overlay(self._signature_result(), "CRITICAL", self.config)
        self.assertEqual(result.alternate_candidates, ("SLH-DSA",))

    def test_19_primary_candidate_always_ml_dsa_regardless_of_priority(self):
        for priority in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
            with self.subTest(priority=priority):
                result = apply_slh_dsa_overlay(self._signature_result(), priority, self.config)
                self.assertEqual(result.primary_candidate, "ML-DSA")

    def test_20_overlay_never_applies_to_non_signature_actions(self):
        """The overlay must be a no-op for any action other than MIGRATE_TO_SIGNATURE_PQC."""
        key_est_result = RoleMappingResult(
            recommended_action="MIGRATE_TO_KEY_ESTABLISHMENT_PQC",
            primary_candidate="ML-KEM",
            alternate_candidates=(),
            migration_strategy="HYBRID_TRANSITIONAL",
            policy_references=("FIPS 203",),
            requires_manual_review=False,
            unknown_factors=(),
        )
        result = apply_slh_dsa_overlay(key_est_result, "CRITICAL", self.config)
        self.assertEqual(result.alternate_candidates, ())
        self.assertEqual(result.primary_candidate, "ML-KEM")


class TestRiskPriorityPassThrough(unittest.TestCase):
    """Verifies migration_priority is a literal pass-through, never recomputed (spec Section 13)."""

    def test_21_pqc_applicable_actions_pass_through_all_four_tiers(self):
        applicable_actions = (
            "MIGRATE_TO_SIGNATURE_PQC",
            "MIGRATE_TO_KEY_ESTABLISHMENT_PQC",
            "ROLE_AMBIGUOUS_MULTIPLE_CANDIDATES",
        )
        for action in applicable_actions:
            for priority in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
                with self.subTest(action=action, priority=priority):
                    self.assertEqual(resolve_migration_priority(action, priority), priority)

    def test_22_no_pqc_actions_always_not_applicable(self):
        no_pqc_actions = (
            "NO_PQC_MIGRATION_REQUIRED",
            "SYMMETRIC_KEY_LENGTH_REVIEW",
            "NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY",
        )
        for action in no_pqc_actions:
            for risk_level in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
                with self.subTest(action=action, risk_level=risk_level):
                    self.assertEqual(resolve_migration_priority(action, risk_level), "NOT_APPLICABLE")

    def test_23_unknown_and_unsupported_states_still_pass_through_risk(self):
        """
        Verified against docs/pqc_golden_test_cases.json (pqc_gc_015, pqc_gc_016,
        pqc_gc_017): UNKNOWN_ALGORITHM, UNKNOWN_OPERATION, and
        UNSUPPORTED_COMBINATION are NOT in the NOT_APPLICABLE set -- the
        underlying risk classification is still surfaced even though the
        PQC-specific recommendation itself is unresolved.
        """
        unresolved_actions = ("UNKNOWN_ALGORITHM", "UNKNOWN_OPERATION", "UNSUPPORTED_COMBINATION")
        for action in unresolved_actions:
            with self.subTest(action=action):
                self.assertEqual(resolve_migration_priority(action, "HIGH"), "HIGH")

    def test_24_invalid_risk_classification_rejected(self):
        with self.assertRaises(ValueError):
            resolve_migration_priority("MIGRATE_TO_SIGNATURE_PQC", "EXTREME")

    def test_25_case_insensitivity(self):
        self.assertEqual(resolve_migration_priority("MIGRATE_TO_SIGNATURE_PQC", "high"), "HIGH")


if __name__ == "__main__":
    unittest.main()
