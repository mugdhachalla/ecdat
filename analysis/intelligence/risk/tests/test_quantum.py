"""
Unit tests for Quantum Urgency and Continuous Exposure Ratio (QER).

Authoritative source of truth: docs/risk_model_specification.md (Section 10)
Model Version: ECDAT_RISK_V1
"""

import unittest

from analysis.intelligence.contracts.risk_contract import (
    CryptographicSeverity,
    QuantumUrgency,
    RiskContext,
)
from analysis.intelligence.risk.models import EvaluatedSeverity
from analysis.intelligence.risk.policies.quantum_policy import QuantumPolicy
from analysis.intelligence.risk.policies.severity_policy import CryptographicPolicyRecord
from analysis.intelligence.risk.quantum import QuantumEvaluator


class TestQuantumEvaluator(unittest.TestCase):
    """Test suite for Quantum Urgency and QER calculation."""

    def setUp(self):
        self.evaluator = QuantumEvaluator()
        self.quantum_vuln_severity = EvaluatedSeverity(
            severity=CryptographicSeverity.HIGH,
            policy_record=CryptographicPolicyRecord(
                algorithm="RSA",
                classical_status="Acceptable",
                quantum_status="Vulnerable",
                is_quantum_vulnerable=True,
                intrinsic_severity=CryptographicSeverity.HIGH,
                rationale="Shor's algorithm",
                policy_reference="NIST IR 8547",
            ),
            is_known=True,
            rationale="RSA policy",
        )
        self.non_quantum_severity = EvaluatedSeverity(
            severity=CryptographicSeverity.LOW,
            policy_record=CryptographicPolicyRecord(
                algorithm="AES",
                classical_status="Strong",
                quantum_status="Secure (Grover Margin)",
                is_quantum_vulnerable=False,
                intrinsic_severity=CryptographicSeverity.LOW,
                rationale="Grover margin",
                policy_reference="NIST PQC FAQ",
            ),
            is_known=True,
            rationale="AES policy",
        )

    def test_01_non_quantum_primitive_yields_low_and_zero_qer(self):
        """Non-quantum vulnerable primitive must yield LOW urgency and 0.00 QER."""
        context = RiskContext(protection_lifetime=10.0, migration_time=5.0, quantum_planning_horizon=10.0)
        res = self.evaluator.evaluate(self.non_quantum_severity, context)

        self.assertEqual(res.quantum_urgency, QuantumUrgency.LOW)
        self.assertEqual(res.quantum_exposure_ratio, 0.00)
        self.assertFalse(res.is_quantum_vulnerable)
        self.assertEqual(res.missing_parameters, ())

    def test_02_qer_below_low_threshold(self):
        """QER < 0.50 yields LOW quantum urgency."""
        # X = 2, Y = 2, Z = 10 -> QER = 0.40 -> LOW
        context = RiskContext(protection_lifetime=2.0, migration_time=2.0, quantum_planning_horizon=10.0)
        res = self.evaluator.evaluate(self.quantum_vuln_severity, context)

        self.assertEqual(res.quantum_urgency, QuantumUrgency.LOW)
        self.assertAlmostEqual(res.quantum_exposure_ratio, 0.40, places=4)
        self.assertTrue(res.is_quantum_vulnerable)
        self.assertEqual(res.missing_parameters, ())

    def test_03_qer_at_moderate_boundary(self):
        """QER in [0.50, 0.75) yields MODERATE quantum urgency."""
        # QER = 0.50
        context_50 = RiskContext(protection_lifetime=2.5, migration_time=2.5, quantum_planning_horizon=10.0)
        res_50 = self.evaluator.evaluate(self.quantum_vuln_severity, context_50)
        self.assertEqual(res_50.quantum_urgency, QuantumUrgency.MODERATE)
        self.assertAlmostEqual(res_50.quantum_exposure_ratio, 0.50, places=4)

        # QER = 0.70 (spec calibration benchmark)
        context_70 = RiskContext(protection_lifetime=5.0, migration_time=2.0, quantum_planning_horizon=10.0)
        res_70 = self.evaluator.evaluate(self.quantum_vuln_severity, context_70)
        self.assertEqual(res_70.quantum_urgency, QuantumUrgency.MODERATE)
        self.assertAlmostEqual(res_70.quantum_exposure_ratio, 0.70, places=4)

    def test_04_qer_at_high_boundary(self):
        """QER in [0.75, 1.00) yields HIGH quantum urgency."""
        # QER = 0.75
        context_75 = RiskContext(protection_lifetime=4.5, migration_time=3.0, quantum_planning_horizon=10.0)
        res_75 = self.evaluator.evaluate(self.quantum_vuln_severity, context_75)
        self.assertEqual(res_75.quantum_urgency, QuantumUrgency.HIGH)
        self.assertAlmostEqual(res_75.quantum_exposure_ratio, 0.75, places=4)

        # QER = 0.90 (spec benchmark)
        context_90 = RiskContext(protection_lifetime=6.0, migration_time=3.0, quantum_planning_horizon=10.0)
        res_90 = self.evaluator.evaluate(self.quantum_vuln_severity, context_90)
        self.assertEqual(res_90.quantum_urgency, QuantumUrgency.HIGH)
        self.assertAlmostEqual(res_90.quantum_exposure_ratio, 0.90, places=4)

    def test_05_qer_at_critical_boundary_and_above(self):
        """QER >= 1.00 yields CRITICAL quantum urgency."""
        # QER = 1.00
        context_100 = RiskContext(protection_lifetime=7.0, migration_time=3.0, quantum_planning_horizon=10.0)
        res_100 = self.evaluator.evaluate(self.quantum_vuln_severity, context_100)
        self.assertEqual(res_100.quantum_urgency, QuantumUrgency.CRITICAL)
        self.assertAlmostEqual(res_100.quantum_exposure_ratio, 1.00, places=4)

        # QER = 1.30 (Case 2 from spec)
        context_130 = RiskContext(protection_lifetime=10.0, migration_time=3.0, quantum_planning_horizon=10.0)
        res_130 = self.evaluator.evaluate(self.quantum_vuln_severity, context_130)
        self.assertEqual(res_130.quantum_urgency, QuantumUrgency.CRITICAL)
        self.assertAlmostEqual(res_130.quantum_exposure_ratio, 1.30, places=4)

    def test_06_missing_parameters_for_quantum_primitive_yields_unknown(self):
        """Missing X, Y, or Z for a quantum-vulnerable primitive yields UNKNOWN and None QER."""
        # Missing X
        ctx_no_x = RiskContext(protection_lifetime=None, migration_time=2.0, quantum_planning_horizon=10.0)
        res_no_x = self.evaluator.evaluate(self.quantum_vuln_severity, ctx_no_x)
        self.assertEqual(res_no_x.quantum_urgency, QuantumUrgency.UNKNOWN)
        self.assertIsNone(res_no_x.quantum_exposure_ratio)
        self.assertIn("protection_lifetime", res_no_x.missing_parameters)

        # Missing Y
        ctx_no_y = RiskContext(protection_lifetime=5.0, migration_time=None, quantum_planning_horizon=10.0)
        res_no_y = self.evaluator.evaluate(self.quantum_vuln_severity, ctx_no_y)
        self.assertEqual(res_no_y.quantum_urgency, QuantumUrgency.UNKNOWN)
        self.assertIsNone(res_no_y.quantum_exposure_ratio)
        self.assertIn("migration_time", res_no_y.missing_parameters)

        # Missing Z
        ctx_no_z = RiskContext(protection_lifetime=5.0, migration_time=2.0, quantum_planning_horizon=None)
        res_no_z = self.evaluator.evaluate(self.quantum_vuln_severity, ctx_no_z)
        self.assertEqual(res_no_z.quantum_urgency, QuantumUrgency.UNKNOWN)
        self.assertIsNone(res_no_z.quantum_exposure_ratio)
        self.assertIn("quantum_planning_horizon", res_no_z.missing_parameters)

        # All missing
        ctx_none = RiskContext()
        res_none = self.evaluator.evaluate(self.quantum_vuln_severity, ctx_none)
        self.assertEqual(res_none.quantum_urgency, QuantumUrgency.UNKNOWN)
        self.assertIsNone(res_none.quantum_exposure_ratio)
        self.assertEqual(
            set(res_none.missing_parameters),
            {"protection_lifetime", "migration_time", "quantum_planning_horizon"},
        )

    def test_07_zero_protection_lifetime_and_migration_time(self):
        """Zero values for X and Y are valid and evaluate to 0.00 (LOW)."""
        ctx_zero = RiskContext(protection_lifetime=0.0, migration_time=0.0, quantum_planning_horizon=10.0)
        res = self.evaluator.evaluate(self.quantum_vuln_severity, ctx_zero)
        self.assertEqual(res.quantum_urgency, QuantumUrgency.LOW)
        self.assertEqual(res.quantum_exposure_ratio, 0.00)

    def test_08_extreme_lifetimes(self):
        """Extreme values (X=100y, Y=10y, Z=5y) evaluate to 22.0 (CRITICAL)."""
        ctx_extreme = RiskContext(protection_lifetime=100.0, migration_time=10.0, quantum_planning_horizon=5.0)
        res = self.evaluator.evaluate(self.quantum_vuln_severity, ctx_extreme)
        self.assertEqual(res.quantum_urgency, QuantumUrgency.CRITICAL)
        self.assertAlmostEqual(res.quantum_exposure_ratio, 22.0, places=2)

    def test_09_policy_defensive_zero_division(self):
        """Direct policy invocation with non-positive Z must raise ValueError."""
        policy = QuantumPolicy()
        with self.assertRaises(ValueError):
            policy.evaluate(is_quantum_vulnerable=True, protection_lifetime=1.0, migration_time=1.0, quantum_planning_horizon=0.0)


if __name__ == "__main__":
    unittest.main()

