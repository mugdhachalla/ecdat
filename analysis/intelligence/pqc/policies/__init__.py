"""
ECDAT PQC Decision Engine policy package.

Exposes the finalized quantum vulnerability classification and
operation-driven decision matrix as read-only, declarative policy data.
"""

from analysis.intelligence.pqc.policies.pqc_policy import (
    CLASSICAL_WEAKNESS_ALGORITHMS,
    CLASSICAL_WEAKNESS_POLICY_REFERENCES,
    ML_DSA,
    ML_KEM,
    NOT_QUANTUM_VULNERABLE_ALGORITHMS,
    NOT_QUANTUM_VULNERABLE_POLICY_REFERENCES,
    OPERATION_ROLE_MATRIX,
    QUANTUM_VULNERABLE_ALGORITHMS,
    SLH_DSA,
    classify_quantum_vulnerability_status,
    resolve_role_mapping,
)

__all__ = [
    "CLASSICAL_WEAKNESS_ALGORITHMS",
    "CLASSICAL_WEAKNESS_POLICY_REFERENCES",
    "ML_DSA",
    "ML_KEM",
    "NOT_QUANTUM_VULNERABLE_ALGORITHMS",
    "NOT_QUANTUM_VULNERABLE_POLICY_REFERENCES",
    "OPERATION_ROLE_MATRIX",
    "QUANTUM_VULNERABLE_ALGORITHMS",
    "SLH_DSA",
    "classify_quantum_vulnerability_status",
    "resolve_role_mapping",
]
