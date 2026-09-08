"""
Declares whether a TLS-handshake-metadata observer could ever see a given
(algorithm, operation, purpose) combination, independent of whether it
actually did. This is what turns file-level archival crypto (e.g. a dormant
DES call) into OUT_OF_RUNTIME_SCOPE rather than a false shadow-crypto claim --
a TLS observer was never capable of seeing it in the first place.

Explicit allowlist, not a rule engine: anything not listed here defaults to
out of scope, so a new algorithm/operation pairing never silently becomes an
unintended positive claim.
"""

from typing import FrozenSet, Optional, Tuple

RUNTIME_OBSERVABILITY_POLICY_VERSION: str = "TLS_METADATA_OBSERVABILITY_V1"

# Certificate authentication (signature over the handshake), TLS key exchange,
# and the negotiated record-layer cipher are the only things a TLS-handshake-
# metadata observer can see. Application-level hashing, key generation, and
# non-TLS encryption/decryption (e.g. file or database crypto) are not.
_DEFAULT_IN_SCOPE: FrozenSet[Tuple[str, str, str]] = frozenset({
    ("RSA", "SIGN", "AUTHENTICATION"),
    ("RSA", "VERIFY", "AUTHENTICATION"),
    ("ECDSA", "SIGN", "AUTHENTICATION"),
    ("ECDSA", "VERIFY", "AUTHENTICATION"),
    ("RSA", "KEY_AGREEMENT", "KEY_AGREEMENT"),
    ("ECDH", "KEY_AGREEMENT", "KEY_AGREEMENT"),
    ("AES", "ENCRYPT", "ENCRYPTION"),
    ("AES", "DECRYPT", "ENCRYPTION"),
})


class RuntimeObservabilityPolicy:
    """Table-driven allowlist of what a TLS observer could ever corroborate."""

    def __init__(self, in_scope: Optional[FrozenSet[Tuple[str, str, str]]] = None):
        self._in_scope = in_scope if in_scope is not None else _DEFAULT_IN_SCOPE
        self.version = RUNTIME_OBSERVABILITY_POLICY_VERSION

    def is_in_scope(self, algorithm: str, operation: str, purpose: str) -> bool:
        """True if this observer type could ever see this combination, regardless of whether it did."""
        key = (str(algorithm).strip().upper(), str(operation).strip().upper(), str(purpose).strip().upper())
        return key in self._in_scope
