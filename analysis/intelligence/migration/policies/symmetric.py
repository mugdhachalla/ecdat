"""
Symmetric Cryptography Migration Policy for ECDAT Migration Guidance Engine.

Governs guidance for symmetric ciphers:
- AES >= 256 bits: NO_ACTION, recommended_target = None
- AES < 256 bits or unspecified: SYMMETRIC_KEY_REVIEW, recommended_target = None

Authoritative rule:
Do NOT automatically recommend AES-256. Guidance must instruct the engineer to:
1. Confirm actual key length.
2. Assess protection requirements and lifetime.
3. Determine whether stronger symmetric protection is required.
4. Select an appropriate key length based on the application.
5. Validate compatibility if changing the key length.
"""

from typing import Any, Dict, Optional

from analysis.intelligence.migration.models import (
    GuidanceType,
    MigrationStrategy,
)


def _is_aes_256_or_greater(variant: Optional[str]) -> bool:
    """Return True if variant indicates 256 bits or greater."""
    if variant is None:
        return False
    try:
        return int(str(variant).strip()) >= 256
    except (ValueError, TypeError):
        # Handle string tokens like "256", "AES-256", "aes256"
        v_clean = str(variant).strip().upper()
        return "256" in v_clean


def build_symmetric_guidance(
    algorithm: str,
    variant: Optional[str],
    operation: str,
    pqc_recommendation: Any,
) -> Dict[str, Any]:
    """Construct guidance attributes for symmetric key review or no action."""
    algo_upper = str(algorithm).strip().upper()

    if algo_upper == "AES" and _is_aes_256_or_greater(variant):
        return {
            "guidance_type": GuidanceType.NO_ACTION.value,
            "recommended_target": None,
            "alternate_targets": (),
            "migration_strategy": MigrationStrategy.NOT_APPLICABLE.value,
            "recommended_actions": (
                "Maintain current AES-256 configuration and cryptographic parameters.",
                "Monitor ongoing NIST guidance regarding post-quantum symmetric security margins.",
            ),
            "pre_migration_checks": (
                "Confirm key length is strictly 256 bits across all initialization and key generation points.",
            ),
            "compatibility_considerations": (
                "AES-256 provides 128 bits of post-quantum security under Grover's algorithm, satisfying current standards.",
            ),
            "validation_steps": (
                "Verify key generation and configuration enforce 256-bit key length.",
                "Perform ECDAT static rescan to confirm continued compliance.",
            ),
            "policy_references": (
                "NIST SP 800-38D",
                "NIST SP 800-131A Rev 2",
                "NIST IR 8547",
            ),
        }

    # AES < 256 or unspecified variant
    return {
        "guidance_type": GuidanceType.SYMMETRIC_KEY_REVIEW.value,
        "recommended_target": None,
        "alternate_targets": (),
        "migration_strategy": MigrationStrategy.NOT_APPLICABLE.value,
        "recommended_actions": (
            "Confirm the actual key length used in the cryptographic implementation.",
            "Assess data protection requirements, threat model, and data lifetime expectations.",
            "Determine whether stronger symmetric protection is required for long-term security.",
            "Select an appropriate key length based on application context and compliance standards.",
            "Validate compatibility if updating key length across stored ciphertext or peer communications.",
        ),
        "pre_migration_checks": (
            "Identify all persisted ciphertext that may require re-encryption if key length is upgraded.",
            "Check provider and hardware acceleration support for prospective larger key sizes.",
        ),
        "compatibility_considerations": (
            "Key length changes may require data migration, schema updates, or protocol renegotiation.",
        ),
        "validation_steps": (
            "Verify selected key length in a staging environment.",
            "Test decryption of existing and newly encrypted data.",
            "Perform ECDAT static rescan after key configuration updates.",
        ),
        "policy_references": (
            "NIST SP 800-131A Rev 2",
            "NIST SP 800-38D",
        ),
    }

