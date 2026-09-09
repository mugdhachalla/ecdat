"""
PQC Decision Policy Registry for ECDAT PQC Decision Engine.

Authoritative source of truth: docs/pqc_decision_engine_specification.md
(Section 7: Quantum Vulnerability Classification Methodology;
 Section 9: The Decision Matrix)
Model Version: ECDAT_PQC_V1

Encapsulates the finalized quantum vulnerability classification and the
finalized (algorithm, operation) decision matrix as data, completely
decoupled from calculation/orchestration logic -- mirroring the same
policy-registry pattern used by the Risk Engine
(analysis/intelligence/risk/policies/severity_policy.py).

This module is purely declarative. It must NOT be imported for its
side effects and must NOT perform any decision-making itself; lookups
are read-only.
"""

from typing import Dict, FrozenSet, Optional, Tuple

from analysis.intelligence.pqc.models import RoleMappingResult

# ==============================================================================
# 1. Quantum Vulnerability Classification (spec Section 7)
# ==============================================================================

# Shor-relevant public-key families: broken in polynomial time by Shor's
# algorithm on a cryptographically relevant quantum computer (CRQC).
# Includes DH for forward compatibility only -- Discovery's frozen
# CANONICAL_ALGORITHMS set does not currently emit "DH" at all
# (spec Section 9, row 15; Section 18, item 2).
QUANTUM_VULNERABLE_ALGORITHMS: FrozenSet[str] = frozenset({"RSA", "ECDSA", "ECDH", "DH"})

# Grover-weakened symmetric/hash primitives: not broken, retain an adequate
# security margin under a quadratic (not exponential) quantum speedup.
NOT_QUANTUM_VULNERABLE_ALGORITHMS: FrozenSet[str] = frozenset({"AES", "SHA256"})

# Classically broken primitives: already broken today for reasons unrelated
# to quantum computing (collision attacks, small block/key size). Per policy
# references below, single DES is intentionally NOT NIST-cited the same way
# TripleDES/SHA1/MD5 are (spec Section 9, row 18; golden case pqc_gc_012).
CLASSICAL_WEAKNESS_ALGORITHMS: FrozenSet[str] = frozenset({"MD5", "SHA1", "DES", "TRIPLEDES"})

CLASSICAL_WEAKNESS_POLICY_REFERENCES: Dict[str, Tuple[str, ...]] = {
    "MD5": ("NIST SP 800-131A Rev. 2",),
    "SHA1": ("NIST SP 800-131A Rev. 2",),
    "TRIPLEDES": ("NIST SP 800-131A Rev. 2",),
    "DES": (),  # Intentionally empty: not explicitly enumerated in the Risk
                # Engine's V1 policy registry (spec Section 18, item 3).
}

NOT_QUANTUM_VULNERABLE_POLICY_REFERENCES: Tuple[str, ...] = ("NIST PQC FAQ",)


def classify_quantum_vulnerability_status(algorithm: str) -> str:
    """
    Classify an algorithm's quantum vulnerability status.

    Returns one of "QUANTUM_VULNERABLE", "NOT_QUANTUM_VULNERABLE",
    "CLASSICAL_WEAKNESS_ONLY", or "UNKNOWN". Never guesses: an algorithm
    not present in any of the three known sets is UNKNOWN.
    """
    algo_key = str(algorithm).strip().upper()
    if algo_key in QUANTUM_VULNERABLE_ALGORITHMS:
        return "QUANTUM_VULNERABLE"
    if algo_key in NOT_QUANTUM_VULNERABLE_ALGORITHMS:
        return "NOT_QUANTUM_VULNERABLE"
    if algo_key in CLASSICAL_WEAKNESS_ALGORITHMS:
        return "CLASSICAL_WEAKNESS_ONLY"
    return "UNKNOWN"


# ==============================================================================
# 2. PQC Candidate Names (V1 scope; not hardcoded into contract validation --
#    see docs/contracts/pqc_contract.md Section 6.2)
# ==============================================================================

ML_KEM = "ML-KEM"
ML_DSA = "ML-DSA"
SLH_DSA = "SLH-DSA"


# ==============================================================================
# 3. Reference Sets (spec Section 5, Section 9 "Basis" column; verified
#    exactly against docs/pqc_golden_test_cases.json)
# ==============================================================================

SIGNATURE_REFS_RSA: Tuple[str, ...] = ("FIPS 204", "FIPS 186-5", "NIST IR 8547")
SIGNATURE_REFS_ECDSA: Tuple[str, ...] = ("FIPS 204", "NIST IR 8547")
KEY_ESTABLISHMENT_REFS_RSA: Tuple[str, ...] = ("FIPS 203", "NIST SP 800-56B Rev. 2", "NIST IR 8547")
KEY_ESTABLISHMENT_REFS_ECDH: Tuple[str, ...] = ("FIPS 203", "NIST IR 8547")
KEY_ESTABLISHMENT_REFS_DH: Tuple[str, ...] = ("FIPS 203", "NIST IR 8547")
ROLE_AMBIGUOUS_REFS_RSA: Tuple[str, ...] = ("FIPS 203", "FIPS 204", "NIST IR 8547")


# ==============================================================================
# 4. Operation-Driven Decision Matrix for Quantum-Vulnerable Algorithms
#    (spec Section 9, rows 1-15; Section 8.5 for structurally impossible pairs)
# ==============================================================================

def _signature_rule(refs: Tuple[str, ...]) -> RoleMappingResult:
    return RoleMappingResult(
        recommended_action="MIGRATE_TO_SIGNATURE_PQC",
        primary_candidate=ML_DSA,
        alternate_candidates=(),  # SLH-DSA is added dynamically by mapping.py
        migration_strategy="PURE_PQC",
        policy_references=refs,
        requires_manual_review=False,
        unknown_factors=(),
    )


def _key_establishment_rule(refs: Tuple[str, ...]) -> RoleMappingResult:
    return RoleMappingResult(
        recommended_action="MIGRATE_TO_KEY_ESTABLISHMENT_PQC",
        primary_candidate=ML_KEM,
        alternate_candidates=(),
        migration_strategy="HYBRID_TRANSITIONAL",
        policy_references=refs,
        requires_manual_review=False,
        unknown_factors=(),
    )


def _role_ambiguous_rule() -> RoleMappingResult:
    return RoleMappingResult(
        recommended_action="ROLE_AMBIGUOUS_MULTIPLE_CANDIDATES",
        primary_candidate=None,
        alternate_candidates=(ML_KEM, ML_DSA),
        migration_strategy="NOT_APPLICABLE",
        policy_references=ROLE_AMBIGUOUS_REFS_RSA,
        requires_manual_review=True,
        unknown_factors=("cryptographic_role",),
    )


def _unsupported_combination_rule() -> RoleMappingResult:
    return RoleMappingResult(
        recommended_action="UNSUPPORTED_COMBINATION",
        primary_candidate=None,
        alternate_candidates=(),
        migration_strategy="NOT_APPLICABLE",
        policy_references=(),
        requires_manual_review=True,
        unknown_factors=(),
    )


def _unknown_operation_rule() -> RoleMappingResult:
    return RoleMappingResult(
        recommended_action="UNKNOWN_OPERATION",
        primary_candidate=None,
        alternate_candidates=(),
        migration_strategy="NOT_APPLICABLE",
        policy_references=(),
        requires_manual_review=True,
        unknown_factors=("input_operation",),
    )


# RSA: signature role for SIGN/VERIFY (spec row 1); key-establishment role
# for ENCRYPT/DECRYPT (row 2, the SP 800-56B key-transport inference) and
# KEY_AGREEMENT (row 3, operation is authoritative even though atypical for
# RSA); role-ambiguous for KEY_GENERATION (row 4); HASH is a structurally
# impossible pairing (RSA does not hash) and is resolved via the same
# UNSUPPORTED_COMBINATION principle already used for e.g. ECDH+SIGN (spec
# Section 8.5) -- this specific cell is not spelled out as its own row in
# the spec's table but is a direct, non-inventive application of that rule,
# needed to satisfy matrix exhaustiveness with no silent fallthrough.
_RSA_MATRIX: Dict[str, RoleMappingResult] = {
    "SIGN": _signature_rule(SIGNATURE_REFS_RSA),
    "VERIFY": _signature_rule(SIGNATURE_REFS_RSA),
    "ENCRYPT": _key_establishment_rule(KEY_ESTABLISHMENT_REFS_RSA),
    "DECRYPT": _key_establishment_rule(KEY_ESTABLISHMENT_REFS_RSA),
    "KEY_AGREEMENT": _key_establishment_rule(KEY_ESTABLISHMENT_REFS_RSA),
    "KEY_GENERATION": _role_ambiguous_rule(),
    "HASH": _unsupported_combination_rule(),
    "UNKNOWN": _unknown_operation_rule(),
}

# ECDSA: single-role signature algorithm. SIGN/VERIFY and (unambiguously)
# KEY_GENERATION all resolve to signature migration (spec rows 6-7).
# ENCRYPT/DECRYPT/KEY_AGREEMENT/HASH are structurally impossible for a
# signature-only algorithm (spec row 8, extended to HASH per the same
# principle noted above for RSA).
_ECDSA_MATRIX: Dict[str, RoleMappingResult] = {
    "SIGN": _signature_rule(SIGNATURE_REFS_ECDSA),
    "VERIFY": _signature_rule(SIGNATURE_REFS_ECDSA),
    "KEY_GENERATION": _signature_rule(SIGNATURE_REFS_ECDSA),
    "ENCRYPT": _unsupported_combination_rule(),
    "DECRYPT": _unsupported_combination_rule(),
    "KEY_AGREEMENT": _unsupported_combination_rule(),
    "HASH": _unsupported_combination_rule(),
    "UNKNOWN": _unknown_operation_rule(),
}

# ECDH: single-role key-establishment algorithm. KEY_AGREEMENT (its natural
# operation), ENCRYPT/DECRYPT (scanner-labeled but semantically still key
# establishment, spec row 11), and (unambiguously) KEY_GENERATION all
# resolve to key-establishment migration (spec rows 10-12). SIGN/VERIFY/HASH
# are structurally impossible for a key-agreement-only algorithm (spec
# row 13, extended to HASH per the same principle as above).
_ECDH_MATRIX: Dict[str, RoleMappingResult] = {
    "KEY_AGREEMENT": _key_establishment_rule(KEY_ESTABLISHMENT_REFS_ECDH),
    "ENCRYPT": _key_establishment_rule(KEY_ESTABLISHMENT_REFS_ECDH),
    "DECRYPT": _key_establishment_rule(KEY_ESTABLISHMENT_REFS_ECDH),
    "KEY_GENERATION": _key_establishment_rule(KEY_ESTABLISHMENT_REFS_ECDH),
    "SIGN": _unsupported_combination_rule(),
    "VERIFY": _unsupported_combination_rule(),
    "HASH": _unsupported_combination_rule(),
    "UNKNOWN": _unknown_operation_rule(),
}

# DH (plain, finite-field Diffie-Hellman): forward-compatibility only, not
# currently reachable via Discovery's frozen CANONICAL_ALGORITHMS set (spec
# Section 9, row 15; Section 18, item 2). Classic DH is exclusively a
# key-agreement protocol -- unlike ECDH it has no encrypt/decrypt-labeled
# construction in common use, so ENCRYPT/DECRYPT are treated as structurally
# impossible here rather than folded into key establishment as ECDH's are.
_DH_MATRIX: Dict[str, RoleMappingResult] = {
    "KEY_AGREEMENT": _key_establishment_rule(KEY_ESTABLISHMENT_REFS_DH),
    "KEY_GENERATION": _key_establishment_rule(KEY_ESTABLISHMENT_REFS_DH),
    "SIGN": _unsupported_combination_rule(),
    "VERIFY": _unsupported_combination_rule(),
    "ENCRYPT": _unsupported_combination_rule(),
    "DECRYPT": _unsupported_combination_rule(),
    "HASH": _unsupported_combination_rule(),
    "UNKNOWN": _unknown_operation_rule(),
}

OPERATION_ROLE_MATRIX: Dict[str, Dict[str, RoleMappingResult]] = {
    "RSA": _RSA_MATRIX,
    "ECDSA": _ECDSA_MATRIX,
    "ECDH": _ECDH_MATRIX,
    "DH": _DH_MATRIX,
}


def resolve_role_mapping(algorithm: str, operation: str) -> RoleMappingResult:
    """
    Resolve a quantum-vulnerable (algorithm, operation) pair to its finalized
    RoleMappingResult.

    Preconditions: `algorithm` must be a member of QUANTUM_VULNERABLE_ALGORITHMS.
    `operation` is matched against the algorithm's explicit operation table;
    an operation not recognized by Discovery's CANONICAL_OPERATIONS set is
    treated identically to the "UNKNOWN" sentinel (never guessed).
    """
    algo_key = str(algorithm).strip().upper()
    op_key = str(operation).strip().upper()
    algo_matrix = OPERATION_ROLE_MATRIX.get(algo_key)
    if algo_matrix is None:
        # Should never happen if the caller already verified quantum
        # vulnerability status -- defensive fallback only.
        return _unknown_operation_rule()
    return algo_matrix.get(op_key, _unknown_operation_rule())
