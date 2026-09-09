"""
Unit tests for ECDAT persistence: RiskAssessment <-> `risk_assessments` table.

Verifies storage only -- no risk value is ever recalculated by this
persistence layer.
"""

from pathlib import Path
import sys
import unittest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from analysis.normalization.findings import CryptoFinding
from analysis.intelligence.contracts.risk_contract import RiskAssessment, RiskFactors
from analysis.intelligence.persistence.database import create_database
from analysis.intelligence.persistence.repositories import save_repository
from analysis.intelligence.persistence.assets import save_asset
from analysis.intelligence.persistence.findings import save_finding
from analysis.intelligence.persistence.risk import (
    get_latest_risk_assessment,
    list_risk_assessments_for_finding,
    save_risk_assessment,
)


class TestRiskAssessmentPersistence(unittest.TestCase):
    def setUp(self):
        self.conn = create_database(":memory:")
        repo_id = save_repository(self.conn, "demo", "/repos/demo")
        asset_id = save_asset(self.conn, repo_id, "auth/auth.py")
        self.finding = CryptoFinding.create(
            asset="auth", algorithm="RSA", operation="SIGN",
            file_path="auth/auth.py", line=29, variant="2048",
        )
        save_finding(self.conn, self.finding, asset_id)

    def _build_assessment(self, **overrides) -> RiskAssessment:
        defaults = dict(
            finding_id=self.finding.id,
            cryptographic_severity="HIGH",
            quantum_urgency="MODERATE",
            quantum_exposure_ratio=0.70,
            contextual_priority_score=0.534,
            contextual_priority_classification="HIGH",
            overall_risk_classification="HIGH",
            confidence_score=0.8815,
            confidence_classification="CONFIRMED",
            assessment_state="ASSESSED",
            explanation="Deterministic test explanation.",
            risk_factors=RiskFactors(
                quantum_urgency="MODERATE", business_criticality="HIGH",
                data_sensitivity="HIGH", external_exposure="EXTERNAL",
                normalized_quantum_urgency=0.33, normalized_business_criticality=0.67,
                normalized_data_sensitivity=0.67, normalized_external_exposure=0.67,
            ),
            unknown_factors=(),
        )
        defaults.update(overrides)
        return RiskAssessment(**defaults)

    def test_01_save_and_get_latest_risk_assessment(self):
        assessment = self._build_assessment()
        save_risk_assessment(self.conn, assessment)
        retrieved = get_latest_risk_assessment(self.conn, self.finding.id)
        self.assertEqual(retrieved, assessment)

    def test_02_model_version_preserved(self):
        assessment = self._build_assessment()
        save_risk_assessment(self.conn, assessment)
        retrieved = get_latest_risk_assessment(self.conn, self.finding.id)
        self.assertEqual(retrieved.model_version, "ECDAT_RISK_V1")

    def test_03_risk_factors_json_roundtrip(self):
        assessment = self._build_assessment()
        save_risk_assessment(self.conn, assessment)
        retrieved = get_latest_risk_assessment(self.conn, self.finding.id)
        self.assertEqual(retrieved.risk_factors.to_dict(), assessment.risk_factors.to_dict())

    def test_04_unknown_factors_roundtrip(self):
        assessment = self._build_assessment(
            assessment_state="UNCERTAIN", unknown_factors=("business_criticality", "migration_time"),
        )
        save_risk_assessment(self.conn, assessment)
        retrieved = get_latest_risk_assessment(self.conn, self.finding.id)
        self.assertEqual(retrieved.unknown_factors, ("business_criticality", "migration_time"))

    def test_05_quantum_exposure_ratio_none_preserved(self):
        """Unknown != 0.0 -- a None QER must round-trip as None, never coerced to zero."""
        assessment = self._build_assessment(
            quantum_urgency="UNKNOWN", quantum_exposure_ratio=None, assessment_state="UNCERTAIN",
            unknown_factors=("protection_lifetime",),
        )
        save_risk_assessment(self.conn, assessment)
        retrieved = get_latest_risk_assessment(self.conn, self.finding.id)
        self.assertIsNone(retrieved.quantum_exposure_ratio)

    def test_06_multiple_historical_assessments_preserved(self):
        """Every save is a new historical row -- no overwrite of prior risk history."""
        assessment_v1 = self._build_assessment(overall_risk_classification="MEDIUM")
        assessment_v2 = self._build_assessment(overall_risk_classification="HIGH")
        assessment_v3 = self._build_assessment(overall_risk_classification="CRITICAL")
        save_risk_assessment(self.conn, assessment_v1)
        save_risk_assessment(self.conn, assessment_v2)
        save_risk_assessment(self.conn, assessment_v3)

        history = list_risk_assessments_for_finding(self.conn, self.finding.id)
        self.assertEqual(len(history), 3)
        self.assertEqual(
            [h.overall_risk_classification for h in history],
            ["MEDIUM", "HIGH", "CRITICAL"],
        )

    def test_07_get_latest_returns_most_recent(self):
        save_risk_assessment(self.conn, self._build_assessment(overall_risk_classification="LOW"))
        save_risk_assessment(self.conn, self._build_assessment(overall_risk_classification="CRITICAL"))
        latest = get_latest_risk_assessment(self.conn, self.finding.id)
        self.assertEqual(latest.overall_risk_classification, "CRITICAL")

    def test_08_get_latest_for_unknown_finding_returns_none(self):
        self.assertIsNone(get_latest_risk_assessment(self.conn, "crypto_doesnotexist"))

    def test_09_no_risk_math_in_persistence_layer(self):
        """The persistence layer must not contain any severity/priority decision logic."""
        import inspect
        from analysis.intelligence.persistence import risk as risk_module
        source = inspect.getsource(risk_module)
        # No conditional branching on risk classification values anywhere in this module.
        self.assertNotIn("if assessment.overall_risk_classification", source)
        self.assertNotIn('== "HIGH"', source)
        self.assertNotIn('== "CRITICAL"', source)

    def test_10_confidence_orthogonal_fields_stored_verbatim(self):
        assessment = self._build_assessment(confidence_score=0.05, confidence_classification="UNKNOWN")
        save_risk_assessment(self.conn, assessment)
        retrieved = get_latest_risk_assessment(self.conn, self.finding.id)
        # Low confidence must not have altered the persisted overall_risk_classification.
        self.assertEqual(retrieved.overall_risk_classification, "HIGH")
        self.assertEqual(retrieved.confidence_score, 0.05)

    def test_11_risk_assessment_object_not_mutated_by_persistence(self):
        assessment = self._build_assessment()
        before = assessment.to_dict()
        save_risk_assessment(self.conn, assessment)
        self.assertEqual(assessment.to_dict(), before)

    def test_12_risk_assessment_with_unknown_finding_id_rejected(self):
        import sqlite3
        assessment = self._build_assessment(finding_id="crypto_doesnotexist")
        with self.assertRaises(sqlite3.IntegrityError):
            save_risk_assessment(self.conn, assessment)

    def test_13_uncertain_state_with_unknown_factors_full_equality_roundtrip(self):
        """
        Database audit item 2: test_04 only re-checks unknown_factors in
        isolation, so it could not detect e.g. assessment_state being
        silently coerced from UNCERTAIN back to ASSESSED. This test asserts
        full dataclass equality for the UNCERTAIN + non-empty unknown_factors
        case specifically.
        """
        assessment = self._build_assessment(
            assessment_state="UNCERTAIN",
            unknown_factors=("business_criticality", "migration_time"),
        )
        save_risk_assessment(self.conn, assessment)
        retrieved = get_latest_risk_assessment(self.conn, self.finding.id)
        self.assertEqual(retrieved, assessment)
        self.assertEqual(retrieved.to_dict(), assessment.to_dict())
        # Explicit spot-checks in addition to full equality, for a clearer
        # failure message if this ever regresses.
        self.assertEqual(retrieved.assessment_state, "UNCERTAIN")
        self.assertEqual(retrieved.unknown_factors, ("business_criticality", "migration_time"))

    def test_14_invalid_enum_value_in_database_raises_on_reconstruction(self):
        """
        Database audit item 4: RiskAssessment.__post_init__ already validates
        enum membership (verified live during the audit); this test protects
        that defense-in-depth behavior with an automated assertion so a
        future refactor cannot silently weaken it without a test noticing.
        """
        self.conn.execute(
            """
            INSERT INTO risk_assessments (
                finding_id, model_version, cryptographic_severity, quantum_urgency,
                quantum_exposure_ratio, contextual_priority_score, contextual_priority_classification,
                overall_risk_classification, confidence_score, confidence_classification,
                assessment_state, risk_factors, unknown_factors, explanation, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                self.finding.id, "ECDAT_RISK_V1", "HIGH", "MODERATE", 0.7, 0.5, "HIGH",
                "NOT_A_REAL_RISK_LEVEL", 0.9, "CONFIRMED", "ASSESSED", "{}", "[]", "x", "now",
            ),
        )
        self.conn.commit()

        with self.assertRaises(ValueError):
            get_latest_risk_assessment(self.conn, self.finding.id)


if __name__ == "__main__":
    unittest.main()
