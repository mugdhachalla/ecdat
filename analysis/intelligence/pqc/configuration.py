"""
Configurable Parameters for ECDAT PQC Decision Engine.

Centralizes the ECDAT-V1-policy thresholds that the finalized methodology
(docs/pqc_decision_engine_specification.md) explicitly calls out as
engineering decisions layered on top of NIST-grounded facts, rather than
hardcoding them inline in decision logic:

- The SLH-DSA Alternate Surfacing Rule threshold (Section 10.2).
- The default migration strategy per migration category (Section 10.3).
- The AES key-length adequacy threshold (Section 9, row 17).

This mirrors the same policy-boundary-vs-calculation-boundary separation
used by the Confidence Engine (analysis/intelligence/confidence/configuration.py)
and the Risk Engine (analysis/intelligence/risk/policies/*.py): these values
are configurable ECDAT_PQC_V1 defaults, not immutable mathematical facts.
"""

from dataclasses import dataclass, field
from typing import FrozenSet


# Migration priority tiers at which the SLH-DSA alternate is surfaced
# alongside ML-DSA for signature migrations (spec Section 10.2).
DEFAULT_SLH_DSA_ALTERNATE_PRIORITIES: FrozenSet[str] = frozenset({"HIGH", "CRITICAL"})

# Default migration strategy per migration category (spec Section 10.3, 13).
DEFAULT_SIGNATURE_MIGRATION_STRATEGY: str = "PURE_PQC"
DEFAULT_KEY_ESTABLISHMENT_MIGRATION_STRATEGY: str = "HYBRID_TRANSITIONAL"

# Minimum AES key length (bits) considered to retain an adequate
# post-quantum security margin under Grover's algorithm (spec Section 9, row 17).
DEFAULT_AES_ADEQUATE_KEY_LENGTH_BITS: int = 256


@dataclass(frozen=True)
class PQCConfiguration:
    """
    Immutable configuration object for the PQC Decision Engine.

    Prevents ECDAT-V1 policy thresholds from being hardcoded inline across
    multiple modules. A future organization-specific configuration (e.g. an
    organization that has completed PQC validation and prefers pure-PQC key
    establishment over the hybrid-transitional default) can be introduced by
    constructing an alternate PQCConfiguration, without modifying the
    decision logic itself.
    """
    slh_dsa_alternate_priorities: FrozenSet[str] = field(
        default_factory=lambda: DEFAULT_SLH_DSA_ALTERNATE_PRIORITIES
    )
    signature_migration_strategy: str = DEFAULT_SIGNATURE_MIGRATION_STRATEGY
    key_establishment_migration_strategy: str = DEFAULT_KEY_ESTABLISHMENT_MIGRATION_STRATEGY
    aes_adequate_key_length_bits: int = DEFAULT_AES_ADEQUATE_KEY_LENGTH_BITS

    def should_surface_slh_dsa_alternate(self, migration_priority: str) -> bool:
        """Return True if SLH-DSA should be surfaced as an alternate at this priority."""
        return str(migration_priority).strip().upper() in self.slh_dsa_alternate_priorities

    @classmethod
    def default(cls) -> "PQCConfiguration":
        """Return the default ECDAT_PQC_V1 configuration."""
        return cls()
