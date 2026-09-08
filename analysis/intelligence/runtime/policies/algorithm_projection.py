"""
Projects an OpenSSL cipher-suite name into canonical algorithm tokens.

Reuses analysis.normalization.findings.canonicalize_algorithm so the runtime
track shares Discovery's algorithm vocabulary instead of inventing a second
one. A token canonicalize_algorithm doesn't recognize (e.g. SHA384) is kept
as-is -- that is a legitimate RUNTIME_ONLY_UNMAPPED signal, not a bug.

Known limitation: legacy OpenSSL short names that use RSA as the sole,
implicit key-exchange method omit any "RSA" token entirely (e.g. "AES256-SHA"
is short for "TLS_RSA_WITH_AES_256_CBC_SHA"). A purely textual tokenizer
cannot recover that omitted RSA -- this only affects a handful of
pre-ECDHE/DHE legacy suite names, not modern TLS 1.2/1.3 suites.
"""

from typing import Optional, Tuple

from analysis.normalization.findings import canonicalize_algorithm

# Cipher-suite-specific tokens with no equivalent in canonicalize_algorithm's
# generic alias table (key-exchange shorthand, and the pre-TLS1.2 bare "SHA"
# meaning SHA-1). Mapping to None means "drop, not an algorithm identifier".
_CIPHER_TOKEN_ALIASES = {
    "TLS": None,
    "ECDHE": "ECDH",
    "DHE": "DH",
    "ADH": "DH",
    "AECDH": "ECDH",
    "DSS": "DSA",
    "SHA": "SHA1",
    "GCM": None,
    "CBC": None,
    "CCM": None,
    "CCM8": None,
    "POLY1305": None,
    "NULL": None,
    "PSK": None,
    "EXPORT": None,
    "WITH": None,
}


def project_algorithms(cipher_name: Optional[str], tls_version: Optional[str] = None) -> Tuple[str, ...]:
    """
    Tokenize a cipher-suite string into canonical algorithm names.

    tls_version is accepted for future refinement (e.g. TLS 1.3 suites carry
    no key-exchange/auth token by design) but is not currently used to alter
    tokenization -- the absence of those tokens in a TLS 1.3 name already
    produces the correct, smaller token set on its own.
    """
    if not cipher_name:
        return ()

    raw_tokens = cipher_name.replace("_", "-").split("-")

    canonical_tokens = set()
    for raw in raw_tokens:
        # TLS 1.3 names separate key size from algorithm with "_" (e.g.
        # "TLS_AES_256_GCM_..."), unlike TLS 1.2's fused "AES256" -- a bare
        # numeral carries no algorithm identity on its own.
        if raw.isdigit():
            continue
        if raw in _CIPHER_TOKEN_ALIASES:
            mapped = _CIPHER_TOKEN_ALIASES[raw]
            if mapped is not None:
                canonical_tokens.add(mapped)
            continue
        canonical_tokens.add(canonicalize_algorithm(raw))

    return tuple(sorted(canonical_tokens))
