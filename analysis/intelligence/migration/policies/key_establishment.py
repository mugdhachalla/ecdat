"""
Key Establishment Migration Policy for ECDAT Migration Guidance Engine.

Governs post-quantum migration guidance for key agreement and asymmetric encryption primitives:
- RSA ENCRYPT / DECRYPT
- ECDH KEY_AGREEMENT / KEY_GENERATION

Authoritative target: ML-KEM (FIPS 203)
Guidance type: HYBRID_TRANSITION
Strategy: HYBRID
"""

from typing import Any, Dict, Tuple

from analysis.intelligence.migration.models import (
    GuidanceType,
    MigrationStrategy,
)


def build_key_establishment_guidance(
    algorithm: str,
    operation: str,
    pqc_recommendation: Any,
) -> Dict[str, Any]:
    """
    Construct guidance attributes for key agreement / asymmetric encryption migration.

    Copies alternate candidates from PQCRecommendation verbatim.
    """
    alt_candidates = tuple(getattr(pqc_recommendation, "alternate_candidates", ()))

    return {
        "guidance_type": GuidanceType.HYBRID_TRANSITION.value,
        "recommended_target": "ML-KEM",
        "alternate_targets": alt_candidates,
        "migration_strategy": MigrationStrategy.HYBRID.value,
        "recommended_actions": (
            "Identify all key exchange, agreement, and encryption callers in the codebase.",
            "Verify cryptographic provider support for ML-KEM (FIPS 203).",
            "Implement transitional hybrid key establishment combining classical mechanisms with ML-KEM.",
            "Configure protocol endpoints to negotiate hybrid key exchange.",
            "Maintain dual-algorithm support during the transition window.",
        ),
        "pre_migration_checks": (
            "Verify cryptographic provider support for FIPS 203 (ML-KEM) and standard hybrid combiners.",
            "Evaluate ciphertext and public key size overhead (~768 to ~1568 bytes encapsulation overhead).",
            "Check TLS 1.3 / protocol stack tolerance for larger ClientHello and KeyShare extensions.",
        ),
        "compatibility_considerations": (
            "Ensure backward compatibility with non-PQC legacy peers via dual/hybrid negotiation.",
            "Verify network middlebox tolerance for enlarged handshake packets.",
        ),
        "validation_steps": (
            "Execute unit and integration tests for hybrid key encapsulation and decapsulation.",
            "Validate shared secret derivation equivalence between classical and hybrid paths.",
            "Perform interoperability testing against heterogeneous endpoints.",
            "Perform ECDAT static rescan to verify hybrid transition deployment.",
        ),
        "policy_references": (
            "FIPS 203 (ML-KEM)",
            "NIST SP 800-56C Rev 2",
            "NIST IR 8547",
        ),
    }

