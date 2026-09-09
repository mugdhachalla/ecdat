"""
Tests for StdlibSSLTLSObserver: real TLS handshakes against an in-process
server (no Docker required), plus the unreachable-endpoint failure path.
"""

import ssl
import unittest

from analysis.intelligence.contracts.runtime_contract import UNAVAILABLE_ALL
from analysis.intelligence.runtime.observers.cert_parser import CertificateParserStrategy, ParsedCertificate
from analysis.intelligence.runtime.observers.tls_observer import StdlibSSLTLSObserver
from analysis.intelligence.runtime.tests.server_helper import InProcessTLSServer


class TestStdlibSSLTLSObserverRealHandshake(unittest.TestCase):
    """A real TLS 1.2 handshake against a real, in-process server."""

    @classmethod
    def setUpClass(cls):
        cls.server = InProcessTLSServer(
            min_version=ssl.TLSVersion.TLSv1_2,
            max_version=ssl.TLSVersion.TLSv1_2,
        )

    @classmethod
    def tearDownClass(cls):
        cls.server.close()

    def test_handshake_reports_negotiated_tls_version(self):
        obs = StdlibSSLTLSObserver().observe(self.server.endpoint, timeout=3.0)
        self.assertEqual(obs.tls_version, "TLSv1.2")

    def test_handshake_reports_a_cipher_suite(self):
        obs = StdlibSSLTLSObserver().observe(self.server.endpoint, timeout=3.0)
        self.assertIsNotNone(obs.cipher_suite)

    def test_derived_algorithms_include_rsa_and_aes(self):
        obs = StdlibSSLTLSObserver().observe(self.server.endpoint, timeout=3.0)
        self.assertIn("RSA", obs.derived_algorithms)
        self.assertIn("AES", obs.derived_algorithms)

    def test_key_type_and_signature_algorithm_are_marked_unavailable(self):
        # Default context uses CERT_NONE -- stdlib cannot determine these.
        obs = StdlibSSLTLSObserver().observe(self.server.endpoint, timeout=3.0)
        self.assertIn("KEY_TYPE", obs.unavailable_fields)
        self.assertIn("SIGNATURE_ALGORITHM", obs.unavailable_fields)
        self.assertIsNone(obs.key_type)
        self.assertIsNone(obs.signature_algorithm)

    def test_certificate_fingerprint_is_computed(self):
        obs = StdlibSSLTLSObserver().observe(self.server.endpoint, timeout=3.0)
        self.assertIsNotNone(obs.certificate_fingerprint)
        self.assertEqual(len(obs.certificate_fingerprint), 64)  # sha256 hex digest length

    def test_deterministic_id_is_self_consistent(self):
        obs = StdlibSSLTLSObserver().observe(self.server.endpoint, timeout=3.0)
        self.assertTrue(obs.verify_id())

    def test_observer_name_is_reported(self):
        observer = StdlibSSLTLSObserver()
        self.assertEqual(observer.observer_name, "stdlib_ssl_tls_observer")
        obs = observer.observe(self.server.endpoint, timeout=3.0)
        self.assertEqual(obs.observer_name, "stdlib_ssl_tls_observer")


class TestStdlibSSLTLSObserverUnreachableEndpoint(unittest.TestCase):
    """One dead endpoint must degrade gracefully, never raise."""

    def test_unreachable_endpoint_returns_fully_unavailable_observation(self):
        observer = StdlibSSLTLSObserver()
        # Port 1 is a privileged port almost never bound to in test environments.
        obs = observer.observe("127.0.0.1:1", timeout=1.0)
        self.assertIsNone(obs.tls_version)
        self.assertIsNone(obs.cipher_suite)
        self.assertEqual(obs.unavailable_fields, (UNAVAILABLE_ALL,))
        self.assertEqual(obs.derived_algorithms, ())
        self.assertTrue(obs.verify_id())


class _FixedCertificateParser(CertificateParserStrategy):
    """Test double proving StdlibSSLTLSObserver actually uses an injected parser."""

    def parse(self, der_bytes, cert_dict):
        return ParsedCertificate(
            subject="CN=injected", issuer="CN=injected", fingerprint="fixed_fingerprint",
            not_before=None, not_after=None, key_type="RSA", key_size=2048,
            signature_algorithm="fixed_sig_algo", unavailable_fields=(),
        )


class TestStdlibSSLTLSObserverDependencyInjection(unittest.TestCase):
    """The observer must delegate certificate parsing to its injected strategy."""

    @classmethod
    def setUpClass(cls):
        cls.server = InProcessTLSServer()

    @classmethod
    def tearDownClass(cls):
        cls.server.close()

    def test_injected_cert_parser_is_used(self):
        observer = StdlibSSLTLSObserver(cert_parser=_FixedCertificateParser())
        obs = observer.observe(self.server.endpoint, timeout=3.0)
        self.assertEqual(obs.certificate_fingerprint, "fixed_fingerprint")
        self.assertEqual(obs.key_type, "RSA")
        self.assertEqual(obs.signature_algorithm, "fixed_sig_algo")

    def test_injected_clock_is_used(self):
        observer = StdlibSSLTLSObserver(clock=lambda: "2026-01-01T00:00:00+00:00")
        obs = observer.observe(self.server.endpoint, timeout=3.0)
        self.assertEqual(obs.observed_at, "2026-01-01T00:00:00+00:00")


class TestStdlibSSLTLSObserverMalformedEndpoints(unittest.TestCase):
    """Malformed endpoints must degrade gracefully to unavailable observations, never raise."""

    def setUp(self):
        self.observer = StdlibSSLTLSObserver(clock=lambda: "2026-01-01T00:00:00+00:00")

    def _assert_unavailable(self, obs, expected_endpoint=None):
        if expected_endpoint:
            self.assertEqual(obs.endpoint, expected_endpoint)
        self.assertIsNone(obs.tls_version)
        self.assertIsNone(obs.cipher_suite)
        self.assertEqual(obs.unavailable_fields, (UNAVAILABLE_ALL,))
        self.assertEqual(obs.derived_algorithms, ())
        self.assertTrue(obs.verify_id())

    def test_endpoint_missing_port(self):
        obs = self.observer.observe("example.com")
        self._assert_unavailable(obs, "example.com")

    def test_endpoint_non_numeric_port(self):
        obs = self.observer.observe("example.com:abc")
        self._assert_unavailable(obs, "example.com:abc")

    def test_endpoint_empty_host(self):
        obs = self.observer.observe(":443")
        self._assert_unavailable(obs, ":443")

    def test_endpoint_empty_string(self):
        obs = self.observer.observe("")
        self._assert_unavailable(obs)

    def test_endpoint_port_zero(self):
        obs = self.observer.observe("example.com:0")
        self._assert_unavailable(obs, "example.com:0")

    def test_endpoint_port_out_of_range(self):
        obs = self.observer.observe("example.com:70000")
        self._assert_unavailable(obs, "example.com:70000")

    def test_endpoint_negative_port(self):
        obs = self.observer.observe("example.com:-1")
        self._assert_unavailable(obs, "example.com:-1")


if __name__ == "__main__":
    unittest.main()
