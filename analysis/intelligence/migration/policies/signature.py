"""
Signature Migration Policy for ECDAT Migration Guidance Engine.

Governs post-quantum migration guidance for digital signature primitives:
- RSA SIGN / VERIFY
- ECDSA SIGN / VERIFY / KEY_GENERATION

Authoritative target: ML-DSA (FIPS 204)
Guidance type: DIRECT_PQC_MIGRATION
Strategy: DIRECT_REPLACEMENT
"""

from typing import Any, Dict, Tuple

from analysis.intelligence.migration.models import (
    GuidanceType,
    MigrationStrategy,
)


def build_signature_guidance(
    algorithm: str,
    operation: str,
    pqc_recommendation: Any,
) -> Dict[str, Any]:
    """
    Construct guidance attributes for digital signature migration.

    Copies alternate candidates from PQCRecommendation verbatim.
    """
    alt_candidates = tuple(getattr(pqc_recommendation, "alternate_candidates", ()))

    refs = ["FIPS 204 (ML-DSA)", "NIST IR 8547"]
    if "SLH-DSA" in alt_candidates:
        refs.append("FIPS 205 (SLH-DSA)")

    return {
        "guidance_type": GuidanceType.DIRECT_PQC_MIGRATION.value,
        "recommended_target": "ML-DSA",
        "alternate_targets": alt_candidates,
        "migration_strategy": MigrationStrategy.DIRECT_REPLACEMENT.value,
        "recommended_actions": (
            "Identify all signature generation and verification callers in the codebase.",
            "Verify cryptographic provider support for ML-DSA (FIPS 204).",
            "Introduce or update a cryptographic abstraction boundary around signature operations.",
            "Implement ML-DSA signature generation and verification.",
            "Update public key certificates and trust store infrastructure for ML-DSA keys.",
            "Confirm old signature algorithm deprecation and decommission paths.",
        ),
        "pre_migration_checks": (
            "Verify cryptographic library and hardware acceleration support for FIPS 204 (ML-DSA).",
            "Evaluate signature size expansion overhead (~2.4 KB to ~4.6 KB vs classical 256-512 bytes).",
            "Evaluate verification throughput and latency impact on signature verification paths.",
        ),
        "compatibility_considerations": (
            "Assess X.509 certificate chain and protocol support across all client and peer systems.",
            "Ensure protocol message buffer limits tolerate larger ML-DSA signatures.",
        ),
        "validation_steps": (
            "Execute unit and integration test suites for ML-DSA signature generation and verification.",
            "Conduct interoperability testing with external verification systems.",
            "Perform ECDAT static rescan to verify replacement of the legacy signature algorithm.",
        ),
        "policy_references": tuple(refs),
    }

