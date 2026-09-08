"""
Unit tests for Intrinsic Cryptographic Severity Policy and Evaluator.

Authoritative source of truth: docs/risk_model_specification.md (Section 9)
Model Version: ECDAT_RISK_V1
"""

from types import SimpleNamespace
import unittest

from analysis.intelligence.contracts.risk_contract import CryptographicSeverity
from analysis.intelligence.risk.policies.severity_policy import (
    CryptographicPolicyRecord,
    SeverityPolicyRegistry,
)
from analysis.intelligence.risk.severity import SeverityEvaluator


class TestSeverityEvaluator(unittest.TestCase):
    """Test suite for Intrinsic Cryptographic Severity evaluation."""

    def setUp(self):
        self.evaluator = SeverityEvaluator()

    def test_01_md5_intrinsic_severity_critical(self):
        """MD5 must be evaluated as CRITICAL due to broken collision resistance."""
        finding = SimpleNamespace(algorithm="MD5", operation="HASH", file="auth.py", line=10)
        res = self.evaluator.evaluate(finding)

        self.assertEqual(res.severity, CryptographicSeverity.CRITICAL)
        self.assertEqual(res.severity_value, "CRITICAL")
        self.assertTrue(res.is_known)
        self.assertFalse(res.policy_record.is_quantum_vulnerable)
        self.assertEqual(res.policy_record.classical_status, "Broken")
        self.assertIn("NIST SP 800-131A", res.policy_record.policy_reference)

    def test_02_sha1_intrinsic_severity_high(self):
        """SHA1 must be evaluated as HIGH due to collision attacks."""
        finding = SimpleNamespace(algorithm="SHA1", operation="SIGN", file="cert.py", line=22)
        res = self.evaluator.evaluate(finding)

        self.assertEqual(res.severity, CryptographicSeverity.HIGH)
        self.assertTrue(res.is_known)
        self.assertFalse(res.policy_record.is_quantum_vulnerable)

    def test_03_triple_des_intrinsic_severity_high(self):
        """TripleDES must be evaluated as HIGH due to Sweet32 vulnerability."""
        finding = SimpleNamespace(algorithm="TripleDES", operation="ENCRYPT", file="legacy.py", line=45)
        res = self.evaluator.evaluate(finding)

        self.assertEqual(res.severity, CryptographicSeverity.HIGH)
        self.assertTrue(res.is_known)
        self.assertFalse(res.policy_record.is_quantum_vulnerable)

    def test_04_des_intrinsic_severity_critical(self):
        """Single DES must be evaluated as CRITICAL due to 56-bit key brute force."""
        finding = SimpleNamespace(algorithm="DES", operation="ENCRYPT", file="old.py", line=12)
        res = self.evaluator.evaluate(finding)

        self.assertEqual(res.severity, CryptographicSeverity.CRITICAL)
        self.assertTrue(res.is_known)
        self.assertFalse(res.policy_record.is_quantum_vulnerable)

    def test_05_rsa_intrinsic_severity_high_quantum_vulnerable(self):
        """RSA must be evaluated as HIGH and quantum vulnerable."""
        finding = SimpleNamespace(algorithm="RSA", operation="SIGN", file="jwt.py", line=88)
        res = self.evaluator.evaluate(finding)

        self.assertEqual(res.severity, CryptographicSeverity.HIGH)
        self.assertTrue(res.is_known)
        self.assertTrue(res.policy_record.is_quantum_vulnerable)
        self.assertEqual(res.policy_record.quantum_status, "Vulnerable")
        self.assertIn("Shor", res.policy_record.rationale)

    def test_06_ecdsa_intrinsic_severity_high_quantum_vulnerable(self):
        """ECDSA must be evaluated as HIGH and quantum vulnerable."""
        finding = SimpleNamespace(algorithm="ECDSA", operation="SIGN", file="tls.py", line=15)
        res = self.evaluator.evaluate(finding)

        self.assertEqual(res.severity, CryptographicSeverity.HIGH)
        self.assertTrue(res.is_known)
        self.assertTrue(res.policy_record.is_quantum_vulnerable)

    def test_07_ecdh_intrinsic_severity_high_quantum_vulnerable(self):
        """ECDH must be evaluated as HIGH and quantum vulnerable."""
        finding = SimpleNamespace(algorithm="ECDH", operation="KEY_EXCHANGE", file="kex.py", line=30)
        res = self.evaluator.evaluate(finding)

        self.assertEqual(res.severity, CryptographicSeverity.HIGH)
        self.assertTrue(res.is_known)
        self.assertTrue(res.policy_record.is_quantum_vulnerable)

    def test_08_aes_intrinsic_severity_low(self):
        """AES must be evaluated as LOW (quantum secure Grover margin)."""
        finding = SimpleNamespace(algorithm="AES", operation="ENCRYPT", file="crypto.py", line=5)
        res = self.evaluator.evaluate(finding)

        self.assertEqual(res.severity, CryptographicSeverity.LOW)
        self.assertTrue(res.is_known)
        self.assertFalse(res.policy_record.is_quantum_vulnerable)
        self.assertIn("Grover", res.policy_record.quantum_status)

    def test_09_sha256_intrinsic_severity_low(self):
        """SHA256 must be evaluated as LOW (quantum secure preimage margin)."""
        finding = SimpleNamespace(algorithm="SHA256", operation="HASH", file="hash.py", line=18)
        res = self.evaluator.evaluate(finding)

        self.assertEqual(res.severity, CryptographicSeverity.LOW)
        self.assertTrue(res.is_known)
        self.assertFalse(res.policy_record.is_quantum_vulnerable)

    def test_10_unknown_algorithm_evaluated_as_unknown(self):
        """Unrecognized algorithm must yield UNKNOWN, never default to LOW."""
        finding = SimpleNamespace(algorithm="CUSTOM_CIPHER_XYZ", operation="ENCRYPT", file="foo.py", line=1)
        res = self.evaluator.evaluate(finding)

        self.assertEqual(res.severity, CryptographicSeverity.UNKNOWN)
        self.assertEqual(res.severity_value, "UNKNOWN")
        self.assertFalse(res.is_known)
        self.assertIsNone(res.policy_record)
        self.assertIn("CUSTOM_CIPHER_XYZ", res.rationale)

    def test_11_case_insensitivity_and_whitespace(self):
        """Lookup must be robust to whitespace and case differences."""
        finding = SimpleNamespace(algorithm="  rsa  ", operation="sign", file="test.py", line=1)
        res = self.evaluator.evaluate(finding)

        self.assertEqual(res.severity, CryptographicSeverity.HIGH)
        self.assertTrue(res.is_known)

    def test_12_empty_or_none_algorithm(self):
        """Missing or empty algorithm name must evaluate as UNKNOWN."""
        finding = SimpleNamespace(algorithm="", operation="UNKNOWN", file="test.py", line=1)
        res = self.evaluator.evaluate(finding)
        self.assertEqual(res.severity, CryptographicSeverity.UNKNOWN)
        self.assertFalse(res.is_known)

    def test_13_custom_policy_registration(self):
        """Custom policy registry should support registering medium or new algorithms."""
        custom_reg = SeverityPolicyRegistry()
        custom_reg.register(
            CryptographicPolicyRecord(
                algorithm="BLOWFISH",
                classical_status="Legacy",
                quantum_status="Broken (Short Block)",
                is_quantum_vulnerable=False,
                intrinsic_severity=CryptographicSeverity.MEDIUM,
                rationale="Legacy 64-bit block cipher.",
                policy_reference="RFC 2144",
            )
        )
        custom_evaluator = SeverityEvaluator(registry=custom_reg)
        finding = SimpleNamespace(algorithm="BLOWFISH", operation="ENCRYPT", file="legacy.py", line=1)
        res = custom_evaluator.evaluate(finding)

        self.assertEqual(res.severity, CryptographicSeverity.MEDIUM)
        self.assertEqual(res.severity_value, "MEDIUM")
        self.assertTrue(res.is_known)


if __name__ == "__main__":
    unittest.main()

