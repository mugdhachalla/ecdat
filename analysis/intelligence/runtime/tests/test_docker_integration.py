"""
Integration tests against the real runtime_lab Docker Compose services.

Skipped by default -- these require Docker and the lab to already be
running. To exercise them:

    ./runtime_lab/certs/generate_certs.sh
    docker compose -f runtime_lab/docker-compose.yml up -d --build
    ECDAT_RUNTIME_DOCKER=1 python3 -m pytest analysis/intelligence/runtime/tests/test_docker_integration.py -v
    docker compose -f runtime_lab/docker-compose.yml down

Does NOT test observer/comparison/drift logic in depth -- see the other
files in this package for that. This only proves the lab itself produces
what the rest of the suite already assumes.
"""

import os
import unittest

from analysis.intelligence.runtime.observers.tls_observer import StdlibSSLTLSObserver

TLS12_ENDPOINT = "localhost:8443"
TLS13_ENDPOINT = "localhost:8444"


@unittest.skipUnless(
    os.environ.get("ECDAT_RUNTIME_DOCKER") == "1",
    "Set ECDAT_RUNTIME_DOCKER=1 and run "
    "`docker compose -f runtime_lab/docker-compose.yml up -d --build` first.",
)
class TestDockerRuntimeLab(unittest.TestCase):

    def test_tls12_service_negotiates_tls12_with_rsa_cipher(self):
        obs = StdlibSSLTLSObserver().observe(TLS12_ENDPOINT, timeout=5.0)
        self.assertEqual(obs.tls_version, "TLSv1.2")
        self.assertEqual(obs.cipher_suite, "ECDHE-RSA-AES256-GCM-SHA384")
        self.assertIn("RSA", obs.derived_algorithms)

    def test_tls13_service_negotiates_tls13(self):
        obs = StdlibSSLTLSObserver().observe(TLS13_ENDPOINT, timeout=5.0)
        self.assertEqual(obs.tls_version, "TLSv1.3")
        self.assertIn("AES", obs.derived_algorithms)

    def test_the_two_services_present_different_certificates(self):
        obs_12 = StdlibSSLTLSObserver().observe(TLS12_ENDPOINT, timeout=5.0)
        obs_13 = StdlibSSLTLSObserver().observe(TLS13_ENDPOINT, timeout=5.0)
        self.assertNotEqual(obs_12.certificate_fingerprint, obs_13.certificate_fingerprint)


if __name__ == "__main__":
    unittest.main()
