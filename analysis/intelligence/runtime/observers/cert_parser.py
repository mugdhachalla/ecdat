"""
Certificate parsing strategies for the Runtime Observer.

stdlib ssl/socket can report TLS version, cipher suite, and (if the peer is
verified against a CA) a certificate's subject/issuer/validity dates -- but
it cannot determine public key type, key size, or signature algorithm from
raw ASN.1. StdlibCertificateParser is honest about that gap (marks those
fields unavailable rather than guessing); CryptographyBackedCertificateParser
fills the gap when the optional `cryptography` package is installed.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import ssl
from typing import Any, Dict, Optional, Tuple

from analysis.intelligence.contracts.runtime_contract import TLSObservationField


@dataclass(frozen=True)
class ParsedCertificate:
    """Fields extracted from one certificate, with what couldn't be determined."""

    subject: Optional[str]
    issuer: Optional[str]
    fingerprint: Optional[str]
    not_before: Optional[str]
    not_after: Optional[str]
    key_type: Optional[str]
    key_size: Optional[int]
    signature_algorithm: Optional[str]
    unavailable_fields: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        """Serialize to the shape RuntimeObservation.create() expects as cert_fields."""
        return {
            "subject": self.subject,
            "issuer": self.issuer,
            "fingerprint": self.fingerprint,
            "not_before": self.not_before,
            "not_after": self.not_after,
            "key_type": self.key_type,
            "key_size": self.key_size,
            "signature_algorithm": self.signature_algorithm,
        }


class CertificateParserStrategy(ABC):
    """Abstract strategy for extracting ParsedCertificate fields from a DER certificate."""

    @abstractmethod
    def parse(self, der_bytes: Optional[bytes], cert_dict: Dict[str, Any]) -> ParsedCertificate:
        """Parse a certificate given its raw DER bytes and/or ssl's getpeercert() dict."""
        pass


def _flatten_name(rdn_sequence: Optional[Tuple[Any, ...]]) -> Optional[str]:
    """Flatten ssl.getpeercert()'s nested subject/issuer tuple into 'key=value,...'."""
    if not rdn_sequence:
        return None
    parts = []
    for rdn in rdn_sequence:
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ",".join(parts) if parts else None


def _asn1_time_to_iso(asn1_time: Optional[str]) -> Optional[str]:
    """Convert ssl's ASN.1 time string (e.g. 'Jun  1 00:00:00 2024 GMT') to ISO-8601."""
    if not asn1_time:
        return None
    try:
        seconds = ssl.cert_time_to_seconds(asn1_time)
        return datetime.fromtimestamp(seconds, tz=timezone.utc).isoformat()
    except Exception:
        return asn1_time


class StdlibCertificateParser(CertificateParserStrategy):
    """Default parser using only stdlib ssl/hashlib. Never guesses key_type/key_size/signature_algorithm."""

    def parse(self, der_bytes: Optional[bytes], cert_dict: Dict[str, Any]) -> ParsedCertificate:
        fingerprint = hashlib.sha256(der_bytes).hexdigest() if der_bytes else None

        unavailable = [TLSObservationField.KEY_TYPE.value, TLSObservationField.SIGNATURE_ALGORITHM.value]
        if not cert_dict:
            unavailable.append(TLSObservationField.CERTIFICATE.value)

        return ParsedCertificate(
            subject=_flatten_name(cert_dict.get("subject")),
            issuer=_flatten_name(cert_dict.get("issuer")),
            fingerprint=fingerprint,
            not_before=_asn1_time_to_iso(cert_dict.get("notBefore")),
            not_after=_asn1_time_to_iso(cert_dict.get("notAfter")),
            key_type=None,
            key_size=None,
            signature_algorithm=None,
            unavailable_fields=tuple(unavailable),
        )


class CryptographyBackedCertificateParser(CertificateParserStrategy):
    """
    Enhanced parser using the optional `cryptography` package to fill
    key_type/key_size/signature_algorithm from the parsed X.509 structure.
    Never imported by default construction paths (see StdlibCertificateParser).
    """

    def __init__(self):
        try:
            import cryptography  # noqa: F401
        except ImportError as e:
            raise RuntimeError(
                "CryptographyBackedCertificateParser requires the 'cryptography' package. "
                "Install it with: pip install cryptography"
            ) from e

    def parse(self, der_bytes: Optional[bytes], cert_dict: Dict[str, Any]) -> ParsedCertificate:
        if not der_bytes:
            return StdlibCertificateParser().parse(der_bytes, cert_dict)

        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa

        cert = x509.load_der_x509_certificate(der_bytes)
        public_key = cert.public_key()

        if isinstance(public_key, rsa.RSAPublicKey):
            key_type, key_size = "RSA", public_key.key_size
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            key_type, key_size = "EC", public_key.curve.key_size
        elif isinstance(public_key, dsa.DSAPublicKey):
            key_type, key_size = "DSA", public_key.key_size
        else:
            key_type, key_size = "UNKNOWN", None

        not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before
        not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after

        return ParsedCertificate(
            subject=cert.subject.rfc4514_string(),
            issuer=cert.issuer.rfc4514_string(),
            fingerprint=hashlib.sha256(der_bytes).hexdigest(),
            not_before=not_before.isoformat(),
            not_after=not_after.isoformat(),
            key_type=key_type,
            key_size=key_size,
            signature_algorithm=cert.signature_algorithm_oid._name,
            unavailable_fields=(),
        )


def best_available_parser() -> CertificateParserStrategy:
    """
    The strongest certificate parser this environment can actually run:
    `CryptographyBackedCertificateParser` (reads key_type/key_size/
    signature_algorithm straight from the certificate's DER bytes -- still
    metadata only, no private key, no decryption) if the optional
    `cryptography` package is installed, else `StdlibCertificateParser`
    (leaves those three fields honestly unavailable rather than guessing).

    This is a selection helper only -- it adds no parsing logic of its own,
    and never fabricates a value neither strategy could determine. Used by
    RuntimePipeline's default observer construction (the real production/CLI
    path) so a real demo environment with `cryptography` installed gets the
    richer fields; StdlibSSLTLSObserver's own bare default is left
    unchanged so existing tests asserting the stdlib-only behavior
    (analysis/intelligence/runtime/tests/test_tls_observer.py) still pass.
    """
    try:
        return CryptographyBackedCertificateParser()
    except RuntimeError:
        return StdlibCertificateParser()
