"""
Unit tests for Contextual Priority Policy and Evaluator.

Authoritative source of truth: docs/risk_model_specification.md (Sections 11, 12)
Model Version: ECDAT_RISK_V1
"""

import unittest

from analysis.intelligence.contracts.risk_contract import (
    BusinessCriticality,
    ContextualPriority,
    DataSensitivity,
    ExternalExposure,
    QuantumUrgency,
    RiskContext,
)
from analysis.intelligence.risk.contextual import ContextualEvaluator
from analysis.intelligence.risk.models import EvaluatedQuantum
from analysis.intelligence.risk.policies.context_policy import ContextPolicy


class TestContextualEvaluator(unittest.TestCase):
    """Test suite for Contextual Priority evaluation, normalization, and renormalization."""

    def setUp(self):
        self.evaluator = ContextualEvaluator()

    def _make_quantum(self, urgency: QuantumUrgency) -> EvaluatedQuantum:
        return EvaluatedQuantum(
            quantum_urgency=urgency,
            quantum_exposure_ratio=0.50 if urgency != QuantumUrgency.UNKNOWN else None,
            is_quantum_vulnerable=True,
            missing_parameters=() if urgency != QuantumUrgency.UNKNOWN else ("protection_lifetime",),
            rationale="test",
        )

    def test_01_all_factors_known_low(self):
        """All factors LOW evaluates to score 0.00 and LOW priority."""
        q = self._make_quantum(QuantumUrgency.LOW)
        ctx = RiskContext(
            business_criticality=BusinessCriticality.LOW,
            data_sensitivity=DataSensitivity.LOW,
            external_exposure=ExternalExposure.INTERNAL,
        )
        res = self.evaluator.evaluate(q, ctx)

        self.assertEqual(res.classification, ContextualPriority.LOW)
        self.assertEqual(res.classification_value, "LOW")
        self.assertAlmostEqual(res.score, 0.00, places=4)
        self.assertEqual(res.missing_factors, ())
        self.assertEqual(res.risk_factors.normalized_quantum_urgency, 0.00)
        self.assertEqual(res.risk_factors.normalized_business_criticality, 0.00)
        self.assertEqual(res.risk_factors.normalized_data_sensitivity, 0.00)
        self.assertEqual(res.risk_factors.normalized_external_exposure, 0.00)

    def test_02_all_factors_known_critical(self):
        """All factors CRITICAL evaluates to score 1.00 and CRITICAL priority."""
        q = self._make_quantum(QuantumUrgency.CRITICAL)
        ctx = RiskContext(
            business_criticality=BusinessCriticality.CRITICAL,
            data_sensitivity=DataSensitivity.CRITICAL,
            external_exposure=ExternalExposure.INTERNET_FACING,
        )
        res = self.evaluator.evaluate(q, ctx)

        self.assertEqual(res.classification, ContextualPriority.CRITICAL)
        self.assertAlmostEqual(res.score, 1.00, places=4)
        self.assertEqual(res.missing_factors, ())

    def test_03_all_factors_known_moderate(self):
        """All factors MODERATE evaluates to score 0.33 and MODERATE priority."""
        q = self._make_quantum(QuantumUrgency.MODERATE)
        ctx = RiskContext(
            business_criticality=BusinessCriticality.MODERATE,
            data_sensitivity=DataSensitivity.MODERATE,
            external_exposure=ExternalExposure.LIMITED,
        )
        res = self.evaluator.evaluate(q, ctx)

        self.assertEqual(res.classification, ContextualPriority.MODERATE)
        self.assertAlmostEqual(res.score, 0.33, places=4)

    def test_04_all_factors_known_high(self):
        """All factors HIGH evaluates to score 0.67 and HIGH priority."""
        q = self._make_quantum(QuantumUrgency.HIGH)
        ctx = RiskContext(
            business_criticality=BusinessCriticality.HIGH,
            data_sensitivity=DataSensitivity.HIGH,
            external_exposure=ExternalExposure.EXTERNAL,
        )
        res = self.evaluator.evaluate(q, ctx)

        self.assertEqual(res.classification, ContextualPriority.HIGH)
        self.assertAlmostEqual(res.score, 0.67, places=4)

    def test_05_boundary_classifications(self):
        """Verify boundary intervals [0.0, 0.25) -> LOW, [0.25, 0.50) -> MODERATE, etc."""
        policy = ContextPolicy()
        self.assertEqual(policy.classify_score(0.00), ContextualPriority.LOW)
        self.assertEqual(policy.classify_score(0.2499), ContextualPriority.LOW)
        self.assertEqual(policy.classify_score(0.2500), ContextualPriority.MODERATE)
        self.assertEqual(policy.classify_score(0.4999), ContextualPriority.MODERATE)
        self.assertEqual(policy.classify_score(0.5000), ContextualPriority.HIGH)
        self.assertEqual(policy.classify_score(0.7499), ContextualPriority.HIGH)
        self.assertEqual(policy.classify_score(0.7500), ContextualPriority.CRITICAL)
        self.assertEqual(policy.classify_score(1.0000), ContextualPriority.CRITICAL)

    def test_06_renormalization_missing_business_criticality(self):
        """Case 5 from specification: Missing BC renormalizes over 0.75 weight to 0.4887 (MODERATE)."""
        # QU = MODERATE (0.33) -> weight 0.40
        # BC = UNKNOWN -> weight 0.25 (missing)
        # DS = HIGH (0.67) -> weight 0.20
        # EE = EXTERNAL (0.67) -> weight 0.15
        q = self._make_quantum(QuantumUrgency.MODERATE)
        ctx = RiskContext(
            business_criticality=BusinessCriticality.UNKNOWN,
            data_sensitivity=DataSensitivity.HIGH,
            external_exposure=ExternalExposure.EXTERNAL,
        )
        res = self.evaluator.evaluate(q, ctx)

        # Expected score: (0.40*0.33 + 0.20*0.67 + 0.15*0.67) / 0.75 = 0.3665 / 0.75 = 0.488667
        self.assertEqual(res.classification, ContextualPriority.MODERATE)
        self.assertAlmostEqual(res.score, 0.4887, places=3)
        self.assertEqual(res.missing_factors, ("business_criticality",))
        self.assertIsNone(res.risk_factors.normalized_business_criticality)

    def test_07_all_context_factors_missing(self):
        """Completely missing context yields score 0.00, LOW classification, and records all missing."""
        q = self._make_quantum(QuantumUrgency.UNKNOWN)
        ctx = RiskContext()  # Everything None
        res = self.evaluator.evaluate(q, ctx)

        self.assertEqual(res.classification, ContextualPriority.LOW)
        self.assertEqual(res.score, 0.00)
        self.assertEqual(
            set(res.missing_factors),
            {"quantum_urgency", "business_criticality", "data_sensitivity", "external_exposure"},
        )

    def test_08_invalid_weights_sum_rejection(self):
        """Weights not summing to 1.0 must be rejected."""
        with self.assertRaises(ValueError):
            ContextPolicy(weight_qu=0.5, weight_bc=0.5, weight_ds=0.5, weight_ee=0.5)


if __name__ == "__main__":
    unittest.main()

