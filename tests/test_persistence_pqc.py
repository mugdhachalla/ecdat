"""
Unit tests for ECDAT persistence: PQCRecommendation <-> `recommendations` table.

Verifies storage only -- no PQC decision (ML-KEM vs ML-DSA, SLH-DSA
threshold, migration strategy) is ever recalculated by this persistence layer.
"""

from pathlib import Path
import sys
import unittest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from analysis.normalization.findings import CryptoFinding
from analysis.intelligence.contracts.pqc_contract import PQCRecommendation
from analysis.intelligence.persistence.database import create_database
from analysis.intelligence.persistence.repositories import save_repository
from analysis.intelligence.persistence.assets import save_asset
from analysis.intelligence.persistence.findings import save_finding
from analysis.intelligence.persistence.pqc import (
    get_latest_pqc_recommendation,
    list_pqc_recommendations_for_finding,
    save_pqc_recommendation,
)


class TestPQCRecommendationPersistence(unittest.TestCase):
    def setUp(self):
        self.conn = create_database(":memory:")
        repo_id = save_repository(self.conn, "demo", "/repos/demo")
        asset_id = save_asset(self.conn, repo_id, "auth/auth.py")
        self.finding = CryptoFinding.create(
            asset="auth", algorithm="RSA", operation="SIGN",
            file_path="auth/auth.py", line=29, variant="2048",
        )
        save_finding(self.conn, self.finding, asset_id)

    def _build_recommendation(self, **overrides) -> PQCRecommendation:
        defaults = dict(
            finding_id=self.finding.id,
            input_algorithm="RSA",
            input_variant="2048",
            input_operation="SIGN",
            quantum_vulnerability_status="QUANTUM_VULNERABLE",
            recommended_action="MIGRATE_TO_SIGNATURE_PQC",
            primary_candidate="ML-DSA",
            migration_strategy="PURE_PQC",
            migration_priority="HIGH",
            risk_assessment_state="ASSESSED",
            confidence_score=0.8815,
            confidence_classification="CONFIRMED",
            requires_manual_review=False,
            explanation="Deterministic test explanation.",
            alternate_candidates=("SLH-DSA",),
            policy_references=("FIPS 204", "FIPS 186-5", "NIST IR 8547"),
            unknown_factors=(),
        )
        defaults.update(overrides)
        return PQCRecommendation(**defaults)

    def test_01_save_and_get_latest_recommendation(self):
        rec = self._build_recommendation()
        save_pqc_recommendation(self.conn, rec)
        retrieved = get_latest_pqc_recommendation(self.conn, self.finding.id)
        self.assertEqual(retrieved, rec)

    def test_02_model_version_preserved(self):
        rec = self._build_recommendation()
        save_pqc_recommendation(self.conn, rec)
        retrieved = get_latest_pqc_recommendation(self.conn, self.finding.id)
        self.assertEqual(retrieved.model_version, "ECDAT_PQC_V1")

    def test_03_alternate_candidates_list_roundtrip_order_preserved(self):
        rec = self._build_recommendation(alternate_candidates=("ML-KEM", "ML-DSA"))
        save_pqc_recommendation(self.conn, rec)
        retrieved = get_latest_pqc_recommendation(self.conn, self.finding.id)
        self.assertEqual(retrieved.alternate_candidates, ("ML-KEM", "ML-DSA"))

    def test_04_policy_references_roundtrip(self):
        rec = self._build_recommendation()
        save_pqc_recommendation(self.conn, rec)
        retrieved = get_latest_pqc_recommendation(self.conn, self.finding.id)
        self.assertEqual(retrieved.policy_references, ("FIPS 204", "FIPS 186-5", "NIST IR 8547"))

    def test_05_empty_alternate_candidates_and_none_primary_roundtrip(self):
        rec = self._build_recommendation(
            recommended_action="UNKNOWN_ALGORITHM", primary_candidate=None,
            alternate_candidates=(), migration_strategy="NOT_APPLICABLE",
            migration_priority="MEDIUM", requires_manual_review=True,
            unknown_factors=("input_algorithm",),
        )
        save_pqc_recommendation(self.conn, rec)
        retrieved = get_latest_pqc_recommendation(self.conn, self.finding.id)
        self.assertIsNone(retrieved.primary_candidate)
        self.assertEqual(retrieved.alternate_candidates, ())
        self.assertTrue(retrieved.requires_manual_review)

    def test_06_requires_manual_review_boolean_roundtrip(self):
        rec_true = self._build_recommendation(requires_manual_review=True, finding_id=self.finding.id)
        save_pqc_recommendation(self.conn, rec_true)
        retrieved = get_latest_pqc_recommendation(self.conn, self.finding.id)
        self.assertIs(retrieved.requires_manual_review, True)

    def test_07_multiple_historical_recommendations_preserved(self):
        rec_v1 = self._build_recommendation(migration_priority="LOW", alternate_candidates=())
        rec_v2 = self._build_recommendation(migration_priority="HIGH", alternate_candidates=("SLH-DSA",))
        save_pqc_recommendation(self.conn, rec_v1)
        save_pqc_recommendation(self.conn, rec_v2)

        history = list_pqc_recommendations_for_finding(self.conn, self.finding.id)
        self.assertEqual(len(history), 2)
        self.assertEqual([h.migration_priority for h in history], ["LOW", "HIGH"])

    def test_08_get_latest_returns_most_recent(self):
        save_pqc_recommendation(self.conn, self._build_recommendation(migration_priority="LOW"))
        save_pqc_recommendation(self.conn, self._build_recommendation(migration_priority="CRITICAL"))
        latest = get_latest_pqc_recommendation(self.conn, self.finding.id)
        self.assertEqual(latest.migration_priority, "CRITICAL")

    def test_09_get_latest_for_unknown_finding_returns_none(self):
        self.assertIsNone(get_latest_pqc_recommendation(self.conn, "crypto_doesnotexist"))

    def test_10_no_pqc_decision_logic_in_persistence_layer(self):
        """The persistence layer must not contain any candidate-selection decision logic."""
        import inspect
        from analysis.intelligence.persistence import pqc as pqc_module
        source = inspect.getsource(pqc_module)
        self.assertNotIn('input_algorithm == "RSA"', source)
        self.assertNotIn('if recommendation.input_algorithm', source)
        self.assertNotIn('recommended_action = "MIGRATE', source)

    def test_11_recommendation_object_not_mutated_by_persistence(self):
        rec = self._build_recommendation()
        before = rec.to_dict()
        save_pqc_recommendation(self.conn, rec)
        self.assertEqual(rec.to_dict(), before)

    def test_12_recommendation_with_unknown_finding_id_rejected(self):
        import sqlite3
        rec = self._build_recommendation(finding_id="crypto_doesnotexist")
        with self.assertRaises(sqlite3.IntegrityError):
            save_pqc_recommendation(self.conn, rec)

    def test_13_non_empty_unknown_factors_full_equality_roundtrip(self):
        """
        Database audit item 3: test_05 checks primary_candidate,
        alternate_candidates, and requires_manual_review individually but
        never re-checks unknown_factors itself. This test asserts full
        dataclass equality for a non-empty unknown_factors case specifically.
        """
        rec = self._build_recommendation(
            recommended_action="UNKNOWN_ALGORITHM", primary_candidate=None,
            alternate_candidates=(), migration_strategy="NOT_APPLICABLE",
            migration_priority="MEDIUM", requires_manual_review=True,
            unknown_factors=("input_algorithm",),
        )
        save_pqc_recommendation(self.conn, rec)
        retrieved = get_latest_pqc_recommendation(self.conn, self.finding.id)
        self.assertEqual(retrieved, rec)
        self.assertEqual(retrieved.to_dict(), rec.to_dict())
        # Explicit spot-check in addition to full equality, for a clearer
        # failure message if this ever regresses.
        self.assertEqual(retrieved.unknown_factors, ("input_algorithm",))

    def test_14_invalid_enum_value_in_database_raises_on_reconstruction(self):
        """
        Database audit item 4: PQCRecommendation.__post_init__ already
        validates enum membership (verified live during the audit); this
        test protects that defense-in-depth behavior with an automated
        assertion so a future refactor cannot silently weaken it without a
        test noticing.
        """
        self.conn.execute(
            """
            INSERT INTO recommendations (
                finding_id, model_version, input_algorithm, input_variant, input_operation,
                quantum_vulnerability_status, recommended_action, primary_candidate,
                alternate_candidates, migration_strategy, migration_priority,
                risk_assessment_state, confidence_score, confidence_classification,
                requires_manual_review, policy_references, unknown_factors, explanation, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                self.finding.id, "ECDAT_PQC_V1", "RSA", "2048", "SIGN", "QUANTUM_VULNERABLE",
                "NOT_A_REAL_ACTION", "ML-DSA", "[]", "PURE_PQC", "HIGH", "ASSESSED", 0.9,
                "CONFIRMED", 0, "[]", "[]", "x", "now",
            ),
        )
        self.conn.commit()

        with self.assertRaises(ValueError):
            get_latest_pqc_recommendation(self.conn, self.finding.id)


if __name__ == "__main__":
    unittest.main()
