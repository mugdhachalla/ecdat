"""
Unit tests for ECDAT PQC operation-driven role mapping.

Verifies docs/pqc_decision_engine_specification.md Section 8 (operation-aware
mapping methodology) and Section 9 (the decision matrix) directly against
analysis/intelligence/pqc/policies/pqc_policy.py's OPERATION_ROLE_MATRIX,
with matrix-exhaustiveness coverage: every operation in Discovery's
CANONICAL_OPERATIONS set is explicitly tested for every quantum-vulnerable
algorithm family (RSA, ECDSA, ECDH, DH), so no combination can silently
fall through to an unsafe default.
"""

from pathlib import Path
import sys
import unittest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from analysis.normalization.findings import CANONICAL_OPERATIONS
from analysis.intelligence.pqc.policies.pqc_policy import resolve_role_mapping


class TestOperationDrivenRoleMapping(unittest.TestCase):
    """Exhaustive coverage of the (algorithm, operation) decision matrix."""

    # --------------------------------------------------------------------------
    # RSA: dual-role algorithm -- operation determines signature vs. key
    # establishment vs. ambiguous vs. unsupported vs. unknown.
    # --------------------------------------------------------------------------
    def test_01_rsa_sign_and_verify_are_signature_migration(self):
        for op in ("SIGN", "VERIFY"):
            with self.subTest(operation=op):
                result = resolve_role_mapping("RSA", op)
                self.assertEqual(result.recommended_action, "MIGRATE_TO_SIGNATURE_PQC")
                self.assertEqual(result.primary_candidate, "ML-DSA")
                self.assertEqual(result.migration_strategy, "PURE_PQC")
                self.assertFalse(result.requires_manual_review)

    def test_02_rsa_encrypt_decrypt_key_agreement_are_key_establishment(self):
        for op in ("ENCRYPT", "DECRYPT", "KEY_AGREEMENT"):
            with self.subTest(operation=op):
                result = resolve_role_mapping("RSA", op)
                self.assertEqual(result.recommended_action, "MIGRATE_TO_KEY_ESTABLISHMENT_PQC")
                self.assertEqual(result.primary_candidate, "ML-KEM")
                self.assertEqual(result.migration_strategy, "HYBRID_TRANSITIONAL")
                self.assertFalse(result.requires_manual_review)

    def test_03_rsa_key_generation_is_role_ambiguous(self):
        result = resolve_role_mapping("RSA", "KEY_GENERATION")
        self.assertEqual(result.recommended_action, "ROLE_AMBIGUOUS_MULTIPLE_CANDIDATES")
        self.assertIsNone(result.primary_candidate)
        self.assertEqual(set(result.alternate_candidates), {"ML-KEM", "ML-DSA"})
        self.assertTrue(result.requires_manual_review)

    def test_04_rsa_hash_is_unsupported(self):
        """RSA has no hashing role -- structurally impossible combination."""
        result = resolve_role_mapping("RSA", "HASH")
        self.assertEqual(result.recommended_action, "UNSUPPORTED_COMBINATION")
        self.assertTrue(result.requires_manual_review)

    def test_05_rsa_unknown_operation(self):
        result = resolve_role_mapping("RSA", "UNKNOWN")
        self.assertEqual(result.recommended_action, "UNKNOWN_OPERATION")
        self.assertIsNone(result.primary_candidate)
        self.assertTrue(result.requires_manual_review)

    # --------------------------------------------------------------------------
    # ECDSA: single-role (signature-only) algorithm.
    # --------------------------------------------------------------------------
    def test_06_ecdsa_sign_verify_key_generation_are_signature_migration(self):
        """KEY_GENERATION is unambiguous for ECDSA -- contrast with RSA (test_03)."""
        for op in ("SIGN", "VERIFY", "KEY_GENERATION"):
            with self.subTest(operation=op):
                result = resolve_role_mapping("ECDSA", op)
                self.assertEqual(result.recommended_action, "MIGRATE_TO_SIGNATURE_PQC")
                self.assertEqual(result.primary_candidate, "ML-DSA")
                self.assertFalse(result.requires_manual_review)

    def test_07_ecdsa_encrypt_decrypt_key_agreement_hash_are_unsupported(self):
        for op in ("ENCRYPT", "DECRYPT", "KEY_AGREEMENT", "HASH"):
            with self.subTest(operation=op):
                result = resolve_role_mapping("ECDSA", op)
                self.assertEqual(result.recommended_action, "UNSUPPORTED_COMBINATION")
                self.assertTrue(result.requires_manual_review)

    def test_08_ecdsa_unknown_operation(self):
        result = resolve_role_mapping("ECDSA", "UNKNOWN")
        self.assertEqual(result.recommended_action, "UNKNOWN_OPERATION")

    # --------------------------------------------------------------------------
    # ECDH: single-role (key-establishment-only) algorithm.
    # --------------------------------------------------------------------------
    def test_09_ecdh_key_agreement_encrypt_decrypt_keygen_are_key_establishment(self):
        for op in ("KEY_AGREEMENT", "ENCRYPT", "DECRYPT", "KEY_GENERATION"):
            with self.subTest(operation=op):
                result = resolve_role_mapping("ECDH", op)
                self.assertEqual(result.recommended_action, "MIGRATE_TO_KEY_ESTABLISHMENT_PQC")
                self.assertEqual(result.primary_candidate, "ML-KEM")
                self.assertFalse(result.requires_manual_review)

    def test_10_ecdh_sign_verify_hash_are_unsupported(self):
        for op in ("SIGN", "VERIFY", "HASH"):
            with self.subTest(operation=op):
                result = resolve_role_mapping("ECDH", op)
                self.assertEqual(result.recommended_action, "UNSUPPORTED_COMBINATION")
                self.assertTrue(result.requires_manual_review)

    def test_11_ecdh_unknown_operation(self):
        result = resolve_role_mapping("ECDH", "UNKNOWN")
        self.assertEqual(result.recommended_action, "UNKNOWN_OPERATION")

    # --------------------------------------------------------------------------
    # DH (forward-compatibility only): identical role-resolution reasoning
    # as ECDH, since discrete-log hardness is broken by Shor's algorithm
    # regardless of group representation.
    # --------------------------------------------------------------------------
    def test_12_dh_key_agreement_and_key_generation_are_key_establishment(self):
        for op in ("KEY_AGREEMENT", "KEY_GENERATION"):
            with self.subTest(operation=op):
                result = resolve_role_mapping("DH", op)
                self.assertEqual(result.recommended_action, "MIGRATE_TO_KEY_ESTABLISHMENT_PQC")
                self.assertEqual(result.primary_candidate, "ML-KEM")
                self.assertEqual(result.migration_strategy, "HYBRID_TRANSITIONAL")

    def test_13_dh_sign_verify_encrypt_decrypt_hash_are_unsupported(self):
        """Classic DH has no signing or encrypt/decrypt construction."""
        for op in ("SIGN", "VERIFY", "ENCRYPT", "DECRYPT", "HASH"):
            with self.subTest(operation=op):
                result = resolve_role_mapping("DH", op)
                self.assertEqual(result.recommended_action, "UNSUPPORTED_COMBINATION")

    def test_14_dh_unknown_operation(self):
        result = resolve_role_mapping("DH", "UNKNOWN")
        self.assertEqual(result.recommended_action, "UNKNOWN_OPERATION")

    # --------------------------------------------------------------------------
    # Matrix exhaustiveness: every (algorithm, operation) pair for every
    # quantum-vulnerable algorithm family must resolve to a real,
    # non-null recommended_action -- no silent fallthrough.
    # --------------------------------------------------------------------------
    def test_15_matrix_exhaustiveness_no_silent_fallthrough(self):
        valid_actions = {
            "MIGRATE_TO_KEY_ESTABLISHMENT_PQC",
            "MIGRATE_TO_SIGNATURE_PQC",
            "ROLE_AMBIGUOUS_MULTIPLE_CANDIDATES",
            "UNKNOWN_OPERATION",
            "UNSUPPORTED_COMBINATION",
        }
        for algorithm in ("RSA", "ECDSA", "ECDH", "DH"):
            for operation in CANONICAL_OPERATIONS:
                with self.subTest(algorithm=algorithm, operation=operation):
                    result = resolve_role_mapping(algorithm, operation)
                    self.assertIn(result.recommended_action, valid_actions)

    def test_16_unrecognized_operation_string_never_guessed(self):
        """An operation string outside CANONICAL_OPERATIONS must not be silently mapped."""
        result = resolve_role_mapping("RSA", "SOME_FUTURE_OPERATION")
        self.assertEqual(result.recommended_action, "UNKNOWN_OPERATION")
        self.assertIsNone(result.primary_candidate)


if __name__ == "__main__":
    unittest.main()
