"""
Classical Remediation Policy for ECDAT Migration Guidance Engine.

Governs remediation guidance for classically broken or deprecated primitives:
- MD5, SHA1 (broken hashing)
- DES, TripleDES (broken block ciphers)

Authoritative rule:
Do NOT automatically recommend SHA-256 or AES-256. Guidance must instruct
the engineer to determine the correct replacement based on:
1. Cryptographic purpose
2. Operation
3. Protocol
4. Interoperability dependencies
5. Application context
"""

from typing import Any, Dict

from analysis.intelligence.migration.models import (
    GuidanceType,
    MigrationStrategy,
)

_CLASSICAL_POLICY_REFS = {
    "MD5": ("NIST SP 800-131A Rev 2", "RFC 6151 (MD5 deprecation)"),
    "SHA1": ("NIST SP 800-131A Rev 2", "RFC 9155 (SHA-1 deprecation)"),
    "DES": ("NIST SP 800-131A Rev 2", "NIST SP 800-67 Rev 2"),
    "TRIPLEDES": ("NIST SP 800-131A Rev 2", "NIST SP 800-67 Rev 2"),
}


def build_classical_guidance(
    algorithm: str,
    operation: str,
    pqc_recommendation: Any,
) -> Dict[str, Any]:
    """Construct guidance attributes for classical algorithm remediation."""
    algo_clean = str(algorithm).strip().upper().replace("-", "").replace("_", "")
    refs = _CLASSICAL_POLICY_REFS.get(algo_clean, ("NIST SP 800-131A Rev 2",))

    return {
        "guidance_type": GuidanceType.CLASSICAL_REMEDIATION.value,
        "recommended_target": None,
        "alternate_targets": (),
        "migration_strategy": MigrationStrategy.NOT_APPLICABLE.value,
        "recommended_actions": (
            "Identify the specific cryptographic purpose for which this legacy primitive is employed.",
            "Identify the operation and calling context within the application.",
            "Identify protocol, external interface, and interoperability dependencies.",
            "Determine the appropriate modern replacement primitive based on application context.",
            "Validate compatibility across all affected components and data stores.",
            "Perform ECDAT static rescan to confirm legacy algorithm remediation.",
        ),
        "pre_migration_checks": (
            "Assess whether data at rest or stored digests/signatures are bound to the legacy primitive.",
            "Check cryptographic library support for candidate replacement algorithms.",
        ),
        "compatibility_considerations": (
            "Remediation may require data format migration, database schema modifications, or protocol version upgrades.",
        ),
        "validation_steps": (
            "Execute regression tests to ensure application functionality is preserved.",
            "Perform interoperability testing with external peers.",
            "Perform ECDAT static rescan to verify complete removal of the legacy primitive.",
        ),
        "policy_references": tuple(refs),
    }

