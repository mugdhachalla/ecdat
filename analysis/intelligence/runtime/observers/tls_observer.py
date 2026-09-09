"""
Real TLS handshake observer using only the stdlib ssl/socket modules.

Connects to one endpoint, performs a genuine TLS handshake, and extracts
handshake + certificate metadata. Never reads or sends application-layer
bytes -- only the handshake itself -- so decrypted traffic is never in play.
"""

from datetime import datetime, timezone
import socket
import ssl
from typing import Callable, Optional

from analysis.intelligence.contracts.runtime_contract import RuntimeObservation, UNAVAILABLE_ALL
from analysis.intelligence.runtime.base import RuntimeObserverStrategy
from analysis.intelligence.runtime.observers.cert_parser import CertificateParserStrategy, StdlibCertificateParser
from analysis.intelligence.runtime.policies.algorithm_projection import project_algorithms


def default_iso_clock() -> str:
    """Default clock injected into observers/pipelines; tests supply a fixed one instead."""
    return datetime.now(timezone.utc).isoformat()


class StdlibSSLTLSObserver(RuntimeObserverStrategy):
    """Default observer: one real TLS handshake per call, via stdlib ssl/socket only."""

    def __init__(
        self,
        cert_parser: Optional[CertificateParserStrategy] = None,
        clock: Callable[[], str] = default_iso_clock,
        ssl_context_factory: Optional[Callable[[], ssl.SSLContext]] = None,
    ):
        self._cert_parser = cert_parser or StdlibCertificateParser()
        self._clock = clock
        self._ssl_context_factory = ssl_context_factory or self._default_context

    @property
    def observer_name(self) -> str:
        return "stdlib_ssl_tls_observer"

    @staticmethod
    def _default_context() -> ssl.SSLContext:
        # Lab/demo endpoints use self-signed certs, so CERT_NONE keeps the
        # handshake usable without a CA bundle. This leaves getpeercert()'s
        # dict form empty -- StdlibCertificateParser marks those fields
        # unavailable rather than guessing. A caller targeting a CA-verified
        # endpoint can inject an ssl_context_factory using CERT_REQUIRED +
        # load_verify_locations() instead, to get a populated dict.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def observe(self, endpoint: str, timeout: float = 5.0) -> RuntimeObservation:
        observed_at = self._clock()
        safe_endpoint = endpoint if (endpoint and str(endpoint).strip()) else "malformed_endpoint"

        def _unavailable() -> RuntimeObservation:
            return RuntimeObservation.create(
                endpoint=safe_endpoint,
                tls_version=None,
                cipher_suite=None,
                cert_fields={},
                derived_algorithms=(),
                unavailable_fields=(UNAVAILABLE_ALL,),
                observed_at=observed_at,
                observer_name=self.observer_name,
            )

        try:
            if not endpoint or not str(endpoint).strip() or ":" not in endpoint:
                return _unavailable()
            host, port_str = endpoint.rsplit(":", 1)
            host = host.strip()
            if not host:
                return _unavailable()
            port = int(port_str)
            if not (1 <= port <= 65535):
                return _unavailable()

            ctx = self._ssl_context_factory()
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    tls_version = ssock.version()
                    cipher = ssock.cipher()  # (name, protocol, secret_bits) or None
                    der = ssock.getpeercert(binary_form=True)
                    cert_dict = ssock.getpeercert() or {}
        except (OSError, ssl.SSLError, ValueError):
            # One unreachable or malformed endpoint must not raise -- record a fully
            # unavailable observation instead so a caller observing several
            # endpoints in one pass isn't aborted by a single failure.
            return _unavailable()

        cipher_name = cipher[0] if cipher else None
        try:
            parsed_cert = self._cert_parser.parse(der, cert_dict)
        except Exception:
            return _unavailable()

        return RuntimeObservation.create(
            endpoint=safe_endpoint,
            tls_version=tls_version,
            cipher_suite=cipher_name,
            cert_fields=parsed_cert.to_dict(),
            derived_algorithms=project_algorithms(cipher_name, tls_version),
            unavailable_fields=parsed_cert.unavailable_fields,
            observed_at=observed_at,
            observer_name=self.observer_name,
        )
