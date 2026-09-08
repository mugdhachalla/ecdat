"""
Unit tests for Final Risk Decision Evaluator and 4x4 Severity Floor Matrix.

Authoritative source of truth: docs/risk_model_specification.md (Section 13)
Model Version: ECDAT_RISK_V1
"""

import unittest

from analysis.intelligence.contracts.risk_contract import (
    ContextualPriority,
    CryptographicSeverity,
    OverallRisk,
    RiskFactors,
)
from analysis.intelligence.risk.decision import DecisionEvaluator
from analysis.intelligence.risk.models import EvaluatedContext, EvaluatedDecision, EvaluatedSeverity


class TestDecisionEvaluator(unittest.TestCase):
    """Exhaustive test suite for 4x4 Severity Floor Matrix."""

    def setUp(self):
        self.evaluator = DecisionEvaluator()

    def _eval(self, sev: CryptographicSeverity, ctx: ContextualPriority) -> EvaluatedDecision:
        sev_res = EvaluatedSeverity(
            severity=sev,
            policy_record=None,
            is_known=(sev != CryptographicSeverity.UNKNOWN),
            rationale="test",
        )
        ctx_res = EvaluatedContext(
            score=0.5,
            classification=ctx,
            risk_factors=RiskFactors(),
            missing_factors=(),
            rationale="test",
        )
        return self.evaluator.evaluate(sev_res, ctx_res)

    # 1. Row 1: Intrinsic LOW
    def test_01_row_low(self):
        """Intrinsic LOW row tests."""
        self.assertEqual(self._eval(CryptographicSeverity.LOW, ContextualPriority.LOW).overall_risk, OverallRisk.LOW)
        self.assertEqual(self._eval(CryptographicSeverity.LOW, ContextualPriority.MODERATE).overall_risk, OverallRisk.LOW)
        self.assertEqual(self._eval(CryptographicSeverity.LOW, ContextualPriority.HIGH).overall_risk, OverallRisk.MEDIUM)
        self.assertEqual(self._eval(CryptographicSeverity.LOW, ContextualPriority.CRITICAL).overall_risk, OverallRisk.HIGH)

    # 2. Row 2: Intrinsic MEDIUM
    def test_02_row_medium(self):
        """Intrinsic MEDIUM row tests."""
        self.assertEqual(self._eval(CryptographicSeverity.MEDIUM, ContextualPriority.LOW).overall_risk, OverallRisk.MEDIUM)
        self.assertEqual(self._eval(CryptographicSeverity.MEDIUM, ContextualPriority.MODERATE).overall_risk, OverallRisk.MEDIUM)
        self.assertEqual(self._eval(CryptographicSeverity.MEDIUM, ContextualPriority.HIGH).overall_risk, OverallRisk.HIGH)
        self.assertEqual(self._eval(CryptographicSeverity.MEDIUM, ContextualPriority.CRITICAL).overall_risk, OverallRisk.HIGH)

    # 3. Row 3: Intrinsic HIGH
    def test_03_row_high(self):
        """Intrinsic HIGH row tests (Severity floor prevents dropping to LOW or MEDIUM)."""
        self.assertEqual(self._eval(CryptographicSeverity.HIGH, ContextualPriority.LOW).overall_risk, OverallRisk.HIGH)
        self.assertEqual(self._eval(CryptographicSeverity.HIGH, ContextualPriority.MODERATE).overall_risk, OverallRisk.HIGH)
        self.assertEqual(self._eval(CryptographicSeverity.HIGH, ContextualPriority.HIGH).overall_risk, OverallRisk.HIGH)
        self.assertEqual(self._eval(CryptographicSeverity.HIGH, ContextualPriority.CRITICAL).overall_risk, OverallRisk.CRITICAL)

    # 4. Row 4: Intrinsic CRITICAL
    def test_04_row_critical(self):
        """Intrinsic CRITICAL row tests (Severity floor guarantees CRITICAL across all contexts)."""
        for ctx in (ContextualPriority.LOW, ContextualPriority.MODERATE, ContextualPriority.HIGH, ContextualPriority.CRITICAL):
            res = self._eval(CryptographicSeverity.CRITICAL, ctx)
            self.assertEqual(res.overall_risk, OverallRisk.CRITICAL, f"Failed for context {ctx}")
            self.assertTrue(res.severity_floor_applied)

    # 5. UNKNOWN Intrinsic Severity (PENDING MODEL DECISION)
    def test_05_unknown_intrinsic_severity_provisional(self):
        """
        Tests the provisional contextual priority fallback for UNKNOWN intrinsic severity.
        NOTE: This is an unresolved model ambiguity awaiting formal team decision.
        This test specifically asserts the provisional behavior implemented in decision.py.
        """
        self.assertEqual(self._eval(CryptographicSeverity.UNKNOWN, ContextualPriority.LOW).overall_risk, OverallRisk.LOW)
        self.assertEqual(self._eval(CryptographicSeverity.UNKNOWN, ContextualPriority.MODERATE).overall_risk, OverallRisk.MEDIUM)
        self.assertEqual(self._eval(CryptographicSeverity.UNKNOWN, ContextualPriority.HIGH).overall_risk, OverallRisk.HIGH)
        self.assertEqual(self._eval(CryptographicSeverity.UNKNOWN, ContextualPriority.CRITICAL).overall_risk, OverallRisk.CRITICAL)


if __name__ == "__main__":
    unittest.main()
