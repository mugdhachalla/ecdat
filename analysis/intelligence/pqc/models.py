"""
Internal Domain Models for ECDAT PQC Decision Engine.

Contains intermediate evaluation containers passed between PQC engine stages.
Completely decoupled from the public PQCRecommendation contract, mirroring
the same internal/external separation used by the Risk Engine
(analysis/intelligence/risk/models.py) and the Confidence Engine
(analysis/intelligence/confidence/models.py).
"""

from dataclasses import dataclass
from typing import Optional, Tuple


@dataclass(frozen=True)
class QuantumVulnerabilityResult:
    """
    Result of classifying a single algorithm's exposure to quantum cryptanalysis.

    Produced by quantum_vulnerability.py. Deliberately narrow: it answers only
    "which hard math problem, if any, does this algorithm rely on, and is a
    NIST PQC replacement mechanism relevant" -- it does not know about
    operations, roles, or candidates.

    Attributes:
        status: QuantumVulnerabilityStatus value (as a plain string).
        is_recognized: False when the algorithm was not found in the PQC
            policy registry at all (status will be UNKNOWN in that case).
    """
    status: str
    is_recognized: bool


@dataclass(frozen=True)
class RoleMappingResult:
    """
    Result of resolving an (algorithm, operation) pair -- or a symmetric/hash
    algorithm needing no operation-based resolution -- to a PQC migration
    decision.

    Produced by mapping.py. Carries everything needed to populate the
    corresponding fields of PQCRecommendation, except for the risk/confidence
    pass-through values (added later by the pipeline) and the explanation
    text (added by explanation.py).

    Attributes:
        recommended_action: PQCRecommendedAction value (as a plain string).
        primary_candidate: Primary PQC mechanism name, or None.
        alternate_candidates: Additional PQC mechanism names, or ().
        migration_strategy: PQCMigrationStrategy value (as a plain string).
        policy_references: Citations supporting this specific decision.
        requires_manual_review: True when human interpretation is required.
        unknown_factors: Names of inputs that could not be resolved.
    """
    recommended_action: str
    primary_candidate: Optional[str]
    alternate_candidates: Tuple[str, ...]
    migration_strategy: str
    policy_references: Tuple[str, ...]
    requires_manual_review: bool
    unknown_factors: Tuple[str, ...]
