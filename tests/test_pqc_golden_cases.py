"""
Golden Case Test Suite for ECDAT PQC Decision Engine.

Authoritative ground truth: docs/pqc_golden_test_cases.json
Model Version: ECDAT_PQC_V1

Loads every case from the finalized golden test cases file and executes it
against the actual PQCEngine implementation. This file is the executable
behavioral reference for the finalized PQC decision matrix -- it must never
be weakened to make the implementation pass; a failing case indicates an
implementation defect, not an incorrect test.

Each case supplies a synthetic CryptoFinding-shaped input and a synthetic
RiskAssessment-shaped input as plain dictionaries. Since neither dictionary
includes an explicit id/finding_id (the JSON schema does not require one --
see docs/pqc_decision_engine_specification.md Section 17), this test harness
assigns each case's case_id as both the finding's id and the risk
assessment's finding_id, exactly as analysis/intelligence/risk/tests/
test_golden_vectors.py assigns explicit ids onto its own SimpleNamespace
findings for the same reason.
"""

import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from analysis.intelligence.pqc import PQCEngine

GOLDEN_CASES_PATH = PROJECT_ROOT / "docs" / "pqc_golden_test_cases.json"

# Fields verified against expected_output for every golden case (task Section 30).
VERIFIED_FIELDS = (
    "quantum_vulnerability_status",
    "recommended_action",
    "primary_candidate",
    "alternate_candidates",
    "migration_strategy",
    "migration_priority",
    "risk_assessment_state",
    "confidence_score",
    "confidence_classification",
    "requires_manual_review",
    "policy_references",
)


def _load_golden_cases():
    with open(GOLDEN_CASES_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)
    return data["cases"]


def _make_test(case):
    def test(self):
        finding = SimpleNamespace(id=case["case_id"], **case["input"]["finding"])
        risk_assessment = SimpleNamespace(finding_id=case["case_id"], **case["input"]["risk_assessment"])

        recommendation = self.engine.recommend(finding, risk_assessment)
        actual = recommendation.to_dict()
        expected = case["expected_output"]

        for field in VERIFIED_FIELDS:
            actual_value = actual[field]
            expected_value = expected[field]
            # Tuple fields serialize to lists in to_dict(); compare as lists.
            if isinstance(actual_value, tuple):
                actual_value = list(actual_value)
            self.assertEqual(
                actual_value, expected_value,
                f"{case['case_id']}: field '{field}' mismatch -- "
                f"got {actual_value!r}, expected {expected_value!r}. "
                f"Case: {case['description']}"
            )

    test.__doc__ = f"{case['case_id']}: {case['description']}"
    return test


class TestPQCGoldenCases(unittest.TestCase):
    """Executes every finalized golden case from docs/pqc_golden_test_cases.json."""

    def setUp(self):
        self.engine = PQCEngine()

    def test_00_golden_case_file_loads_and_has_expected_count(self):
        cases = _load_golden_cases()
        self.assertEqual(len(cases), 18, "Expected exactly 18 finalized golden test cases.")


# Dynamically attach one test method per golden case, named after its case_id,
# so a failure clearly identifies which specific case regressed.
for _case in _load_golden_cases():
    _test_name = f"test_{_case['case_id']}"
    setattr(TestPQCGoldenCases, _test_name, _make_test(_case))


if __name__ == "__main__":
    unittest.main()
