"""
ECDAT Normalization Package.

Provides normalized CryptoFinding models, schema definitions, and ID generation.
"""

from analysis.normalization.findings import (
    CryptoFinding,
    canonicalize_algorithm,
    canonicalize_operation,
    infer_purpose,
    CANONICAL_ALGORITHMS,
    CANONICAL_OPERATIONS,
    CANONICAL_PURPOSES,
)
from analysis.normalization.id_generator import (
    generate_finding_id,
    IdGeneratorStrategy,
    DeterministicFindingIdGenerator,
    get_id_generator,
    set_id_generator,
)

__all__ = [
    "CryptoFinding",
    "canonicalize_algorithm",
    "canonicalize_operation",
    "infer_purpose",
    "CANONICAL_ALGORITHMS",
    "CANONICAL_OPERATIONS",
    "CANONICAL_PURPOSES",
    "generate_finding_id",
    "IdGeneratorStrategy",
    "DeterministicFindingIdGenerator",
    "get_id_generator",
    "set_id_generator",
]

