"""
Unit tests for ECDAT PQC deterministic explanation generation.

Verifies docs/pqc_decision_engine_specification.md Section 14: explanations
must be deterministic, reproducible, and contain all ten required
components. No LLM is used anywhere in this module.
"""

from pathlib import Path
import sys
import unittest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from analysis.intelligence.pqc.explanation import build_explanation


class TestDeterministicExplanation(unittest.TestCase):

    def _signature_explanation(self, **overrides):
        kwargs = dict(
            algorithm="RSA",
            variant="2048",
            operation="SIGN",
            file="auth/auth.py",
            quantum_vulnerability_status="QUANTUM_VULNERABLE",
            recommended_action="MIGRATE_TO_SIGNATURE_PQC",
            primary_candidate="ML-DSA",
            alternate_candidates=("SLH-DSA",),
            migration_strategy="PURE_PQC",
            migration_priority="HIGH",
            confidence_score=0.8815,
            confidence_classification="CONFIRMED",
            risk_assessment_state="ASSESSED",
            requires_manual_review=False,
            unknown_factors=(),
        )
        kwargs.update(overrides)
        return build_explanation(**kwargs)

    # --------------------------------------------------------------------------
    # Determinism
    # --------------------------------------------------------------------------
    def test_01_deterministic_repeatable_output(self):
        expl1 = self._signature_explanation()
        expl2 = self._signature_explanation()
        self.assertEqual(expl1, expl2)

    # --------------------------------------------------------------------------
    # 1. Finding summary
    # --------------------------------------------------------------------------
    def test_02_contains_finding_summary(self):
        expl = self._signature_explanation()
        self.assertIn("RSA", expl)
        self.assertIn("2048", expl)
        self.assertIn("SIGN", expl)
        self.assertIn("auth/auth.py", expl)

    # --------------------------------------------------------------------------
    # 2. Quantum vulnerability rationale
    # --------------------------------------------------------------------------
    def test_03_quantum_vulnerable_rationale(self):
        expl = self._signature_explanation()
        self.assertIn("quantum-vulnerable", expl)
        self.assertIn("Shor", expl)

    def test_03b_not_quantum_vulnerable_rationale(self):
        expl = self._signature_explanation(
            algorithm="AES", quantum_vulnerability_status="NOT_QUANTUM_VULNERABLE",
            recommended_action="NO_PQC_MIGRATION_REQUIRED", primary_candidate=None,
            alternate_candidates=(), migration_strategy="NOT_APPLICABLE",
            migration_priority="NOT_APPLICABLE",
        )
        self.assertIn("not quantum-vulnerable", expl)
        self.assertIn("Grover", expl)

    def test_03c_classical_weakness_rationale(self):
        expl = self._signature_explanation(
            algorithm="MD5", operation="HASH", quantum_vulnerability_status="CLASSICAL_WEAKNESS_ONLY",
            recommended_action="NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY", primary_candidate=None,
            alternate_candidates=(), migration_strategy="NOT_APPLICABLE",
            migration_priority="NOT_APPLICABLE",
        )
        self.assertIn("classical", expl.lower())
        self.assertIn("not a post-quantum migration concern", expl)

    # --------------------------------------------------------------------------
    # 3. Operation-based reasoning
    # --------------------------------------------------------------------------
    def test_04_operation_based_reasoning_present(self):
        expl = self._signature_explanation()
        self.assertIn("operation", expl.lower())
        self.assertIn("not on the algorithm name alone", expl)

    def test_04b_role_ambiguous_reasoning(self):
        expl = self._signature_explanation(
            operation="KEY_GENERATION", recommended_action="ROLE_AMBIGUOUS_MULTIPLE_CANDIDATES",
            primary_candidate=None, alternate_candidates=("ML-KEM", "ML-DSA"),
            migration_strategy="NOT_APPLICABLE",
        )
        self.assertIn("ambiguous", expl.lower())

    # --------------------------------------------------------------------------
    # 4. Recommended PQC mechanism
    # --------------------------------------------------------------------------
    def test_05_primary_and_alternate_candidates_named(self):
        expl = self._signature_explanation()
        self.assertIn("ML-DSA", expl)
        self.assertIn("SLH-DSA", expl)

    # --------------------------------------------------------------------------
    # 5. Migration strategy
    # --------------------------------------------------------------------------
    def test_06_migration_strategy_named(self):
        expl = self._signature_explanation()
        self.assertIn("pure PQC", expl)

        expl_hybrid = self._signature_explanation(
            recommended_action="MIGRATE_TO_KEY_ESTABLISHMENT_PQC", primary_candidate="ML-KEM",
            alternate_candidates=(), migration_strategy="HYBRID_TRANSITIONAL",
        )
        self.assertIn("hybrid transitional", expl_hybrid)

    # --------------------------------------------------------------------------
    # 6. Migration priority, attributed to Risk
    # --------------------------------------------------------------------------
    def test_07_migration_priority_attributed_to_risk_engine(self):
        expl = self._signature_explanation()
        self.assertIn("HIGH", expl)
        self.assertIn("Risk Engine", expl)

    # --------------------------------------------------------------------------
    # 7. Confidence context
    # --------------------------------------------------------------------------
    def test_08_confidence_context_present(self):
        expl = self._signature_explanation()
        self.assertIn("CONFIRMED", expl)
        self.assertIn("0.8815", expl)
        self.assertIn("does not influence this recommendation", expl)

    # --------------------------------------------------------------------------
    # 8. Unknown factors
    # --------------------------------------------------------------------------
    def test_09_unknown_factors_disclosed_when_present(self):
        expl = self._signature_explanation(unknown_factors=("input_operation",))
        self.assertIn("input_operation", expl)

    def test_09b_no_unknown_factors_section_when_absent(self):
        expl = self._signature_explanation(unknown_factors=())
        self.assertNotIn("Unresolved input factors", expl)

    # --------------------------------------------------------------------------
    # 9. Manual review requirement
    # --------------------------------------------------------------------------
    def test_10_manual_review_disclosed_when_true(self):
        expl = self._signature_explanation(requires_manual_review=True)
        self.assertIn("Manual review is required", expl)

    def test_10b_no_manual_review_text_when_false(self):
        expl = self._signature_explanation(requires_manual_review=False)
        self.assertNotIn("Manual review is required", expl)

    # --------------------------------------------------------------------------
    # 10. Recommendation-only disclaimer
    # --------------------------------------------------------------------------
    def test_11_recommendation_only_disclaimer_always_present(self):
        for status, action in (
            ("QUANTUM_VULNERABLE", "MIGRATE_TO_SIGNATURE_PQC"),
            ("NOT_QUANTUM_VULNERABLE", "NO_PQC_MIGRATION_REQUIRED"),
            ("CLASSICAL_WEAKNESS_ONLY", "NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY"),
            ("UNKNOWN", "UNKNOWN_ALGORITHM"),
        ):
            with self.subTest(status=status):
                expl = self._signature_explanation(
                    quantum_vulnerability_status=status, recommended_action=action,
                    primary_candidate=None, alternate_candidates=(),
                    migration_strategy="NOT_APPLICABLE", migration_priority="NOT_APPLICABLE",
                )
                self.assertIn("recommendation only", expl)
                self.assertIn("does not implement", expl)

    # --------------------------------------------------------------------------
    # Uncertain risk assessment state
    # --------------------------------------------------------------------------
    def test_12_uncertain_risk_state_disclosed(self):
        expl = self._signature_explanation(risk_assessment_state="UNCERTAIN")
        self.assertIn("UNCERTAIN", expl)
        self.assertIn("still produced", expl)


if __name__ == "__main__":
    unittest.main()
