"""
Normalized Cryptographic Finding Model and Normalization Helpers.

ECDAT PS 164 Step 1: Defines the canonical CryptoFinding contract.
Every detection from any language scanner is converted to this common structure.
"""

from dataclasses import dataclass, field
import json
from typing import Any, Dict, List, Optional

from analysis.normalization.id_generator import generate_finding_id


# Supported canonical algorithm names (ECDAT MVP Step 1)
CANONICAL_ALGORITHMS = {
    # Asymmetric
    "RSA",
    "ECDSA",
    "ECDH",
    # Symmetric
    "AES",
    "DES",
    "TripleDES",
    # Hashing
    "MD5",
    "SHA1",
    "SHA256",
}

# Supported canonical operations
CANONICAL_OPERATIONS = {
    "SIGN",
    "VERIFY",
    "ENCRYPT",
    "DECRYPT",
    "HASH",
    "KEY_AGREEMENT",
    "KEY_GENERATION",
    "UNKNOWN",
}

# Supported canonical purposes
CANONICAL_PURPOSES = {
    "AUTHENTICATION",
    "ENCRYPTION",
    "HASHING",
    "KEY_AGREEMENT",
    "UNKNOWN",
}

# Alias mapping for algorithm canonicalization
_ALGORITHM_ALIASES: Dict[str, str] = {
    "tripledes": "TripleDES",
    "triple_des": "TripleDES",
    "3des": "TripleDES",
    "des3": "TripleDES",
    "desede": "TripleDES",
    "tdes": "TripleDES",
    "aes": "AES",
    "aes-128": "AES",
    "aes-192": "AES",
    "aes-256": "AES",
    "aes128": "AES",
    "aes192": "AES",
    "aes256": "AES",
    "rijndael": "AES",
    "des": "DES",
    "rsa": "RSA",
    "rsa2048": "RSA",
    "rsa-pss": "RSA",
    "rsa_pss": "RSA",
    "ecdsa": "ECDSA",
    "ecdh": "ECDH",
    "md5": "MD5",
    "sha1": "SHA1",
    "sha-1": "SHA1",
    "sha256": "SHA256",
    "sha-256": "SHA256",
}


def canonicalize_algorithm(name: str) -> str:
    """
    Canonicalize an algorithm name into its standard representation.
    
    Returns the canonical name if recognized, or the stripped uppercase name.
    """
    cleaned = name.strip()
    lookup = cleaned.lower()
    if lookup in _ALGORITHM_ALIASES:
        return _ALGORITHM_ALIASES[lookup]
    upper = cleaned.upper()
    if upper in CANONICAL_ALGORITHMS:
        return upper
    return cleaned


def canonicalize_operation(operation: str) -> str:
    """Canonicalize a cryptographic operation string."""
    cleaned = operation.strip().upper()
    return cleaned if cleaned in CANONICAL_OPERATIONS else "UNKNOWN"


def infer_purpose(
    operation: str,
    algorithm: str,
    context_hints: str = "",
) -> str:
    """
    Infer cryptographic purpose from operation, algorithm, and surrounding code context.
    
    Only infers when reasonably supported by code context; defaults to UNKNOWN.
    """
    context_lower = context_hints.lower()
    op_upper = operation.upper()

    if op_upper == "HASH":
        return "HASHING"

    if op_upper in ("SIGN", "VERIFY"):
        auth_keywords = {"auth", "token", "jwt", "login", "session", "user", "identity", "credential"}
        if any(kw in context_lower for kw in auth_keywords):
            return "AUTHENTICATION"
        # In asymmetric signing contexts, default to AUTHENTICATION
        return "AUTHENTICATION"

    if op_upper in ("ENCRYPT", "DECRYPT"):
        return "ENCRYPTION"

    if op_upper == "KEY_AGREEMENT":
        return "KEY_AGREEMENT"

    return "UNKNOWN"


@dataclass
class CryptoFinding:
    """
    Canonical Normalized Cryptographic Finding.
    
    Represents a discovered cryptographic API usage in source code.
    Strictly conforms to ECDAT Step 1 schema without intelligence/risk/pqc fields.
    """

    id: str
    asset: str
    algorithm: str
    variant: Optional[str]
    operation: str
    purpose: str
    file: str
    line: int
    evidence_sources: List[str] = field(default_factory=lambda: ["SOURCE_CODE"])

    @classmethod
    def create(
        cls,
        asset: str,
        algorithm: str,
        operation: str,
        file_path: str,
        line: int,
        variant: Optional[str] = None,
        purpose: Optional[str] = None,
        context_hints: str = "",
        qualifier: Optional[str] = None,
        finding_id: Optional[str] = None,
    ) -> "CryptoFinding":
        """
        Factory to construct and normalize a CryptoFinding.
        
        Canonicalizes algorithm, operation, and infers purpose if not provided.
        Generates a deterministic ID if not explicitly specified.
        """
        canon_algo = canonicalize_algorithm(algorithm)
        canon_op = canonicalize_operation(operation)
        
        canon_variant = str(variant).strip() if variant is not None else None
        if canon_variant in ("", "None", "null"):
            canon_variant = None

        if purpose:
            canon_purpose = purpose.strip().upper()
            if canon_purpose not in CANONICAL_PURPOSES:
                canon_purpose = infer_purpose(canon_op, canon_algo, context_hints)
        else:
            canon_purpose = infer_purpose(canon_op, canon_algo, context_hints)

        clean_file = file_path.strip().replace("\\", "/")
        clean_asset = asset.strip()

        fid = finding_id or generate_finding_id(
            asset=clean_asset,
            file_path=clean_file,
            algorithm=canon_algo,
            operation=canon_op,
            qualifier=qualifier or canon_variant,
        )

        return cls(
            id=fid,
            asset=clean_asset,
            algorithm=canon_algo,
            variant=canon_variant,
            operation=canon_op,
            purpose=canon_purpose,
            file=clean_file,
            line=int(line),
            evidence_sources=["SOURCE_CODE"],
        )

    def to_dict(self) -> Dict[str, Any]:
        """Convert finding to clean JSON-serializable dictionary."""
        return {
            "id": self.id,
            "asset": self.asset,
            "algorithm": self.algorithm,
            "variant": self.variant,
            "operation": self.operation,
            "purpose": self.purpose,
            "file": self.file,
            "line": self.line,
            "evidence_sources": list(self.evidence_sources),
        }

    def to_json(self, indent: Optional[int] = 2) -> str:
        """Serialize finding to JSON string."""
        return json.dumps(self.to_dict(), indent=indent)

