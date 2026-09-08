"""
Tests for certificate parsers. No network -- parses the committed fixture
certificate's DER bytes directly.
"""

import hashlib
from pathlib import Path
import ssl
import unittest

from analysis.intelligence.runtime.observers.cert_parser import StdlibCertificateParser

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def _load_der(pem_path: Path) -> bytes:
    return ssl.PEM_cert_to_DER_cert(pem_path.read_text())


class TestStdlibCertificateParser(unittest.TestCase):
    """Must never guess key_type/key_size/signature_algorithm -- only stdlib-derivable fields."""

    @classmethod
    def setUpClass(cls):
        cls.der = _load_der(FIXTURES_DIR / "server.crt")

    def test_fingerprint_matches_independent_sha256(self):
        parsed = StdlibCertificateParser().parse(self.der, {})
        self.assertEqual(parsed.fingerprint, hashlib.sha256(self.der).hexdigest())

    def test_empty_cert_dict_marks_certificate_key_type_and_signature_unavailable(self):
        parsed = StdlibCertificateParser().parse(self.der, {})
        self.assertIn("CERTIFICATE", parsed.unavailable_fields)
        self.assertIn("KEY_TYPE", parsed.unavailable_fields)
        self.assertIn("SIGNATURE_ALGORITHM", parsed.unavailable_fields)
        self.assertIsNone(parsed.subject)
        self.assertIsNone(parsed.key_type)

    def test_populated_cert_dict_extracts_subject_issuer_and_dates(self):
        cert_dict = {
            "subject": ((("commonName", "127.0.0.1"),),),
            "issuer": ((("commonName", "127.0.0.1"),),),
            "notBefore": "Jan  1 00:00:00 2026 GMT",
            "notAfter": "Jan  1 00:00:00 2036 GMT",
        }
        parsed = StdlibCertificateParser().parse(self.der, cert_dict)
        self.assertEqual(parsed.subject, "commonName=127.0.0.1")
        self.assertEqual(parsed.issuer, "commonName=127.0.0.1")
        self.assertTrue(parsed.not_before.startswith("2026-01-01"))
        self.assertTrue(parsed.not_after.startswith("2036-01-01"))
        self.assertNotIn("CERTIFICATE", parsed.unavailable_fields)
        # key_type/signature_algorithm remain unavailable regardless -- stdlib
        # never determines these, cert_dict or not.
        self.assertIn("KEY_TYPE", parsed.unavailable_fields)
        self.assertIn("SIGNATURE_ALGORITHM", parsed.unavailable_fields)

    def test_no_der_bytes_produces_no_fingerprint(self):
        parsed = StdlibCertificateParser().parse(None, {})
        self.assertIsNone(parsed.fingerprint)


class TestCryptographyBackedCertificateParser(unittest.TestCase):
    """Only runs if the optional `cryptography` package is installed."""

    @classmethod
    def setUpClass(cls):
        try:
            import cryptography  # noqa: F401
        except ImportError:
            raise unittest.SkipTest("cryptography package not installed")
        cls.der = _load_der(FIXTURES_DIR / "server.crt")

    def test_fills_key_type_and_key_size_for_rsa_fixture(self):
        from analysis.intelligence.runtime.observers.cert_parser import CryptographyBackedCertificateParser
        parsed = CryptographyBackedCertificateParser().parse(self.der, {})
        self.assertEqual(parsed.key_type, "RSA")
        self.assertEqual(parsed.key_size, 2048)
        self.assertIsNotNone(parsed.signature_algorithm)
        self.assertEqual(parsed.unavailable_fields, ())

    def test_fills_key_type_ec_for_v2_fixture(self):
        from analysis.intelligence.runtime.observers.cert_parser import CryptographyBackedCertificateParser
        ec_der = _load_der(FIXTURES_DIR / "server_v2.crt")
        parsed = CryptographyBackedCertificateParser().parse(ec_der, {})
        self.assertEqual(parsed.key_type, "EC")

    def test_fingerprint_matches_stdlib_parser(self):
        from analysis.intelligence.runtime.observers.cert_parser import CryptographyBackedCertificateParser
        stdlib_parsed = StdlibCertificateParser().parse(self.der, {})
        crypto_parsed = CryptographyBackedCertificateParser().parse(self.der, {})
        self.assertEqual(stdlib_parsed.fingerprint, crypto_parsed.fingerprint)


if __name__ == "__main__":
    unittest.main()
