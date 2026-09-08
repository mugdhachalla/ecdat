"""
Decision Matrix Orchestrator for ECDAT PQC Decision Engine.

Authoritative source of truth: docs/pqc_decision_engine_specification.md
(Sections 8, 9, 10, 11, 13)
Model Version: ECDAT_PQC_V1

Applies Single Responsibility Principle (SRP): responsible solely for
resolving a (algorithm, variant, operation) tuple to a base PQC decision
(recommended_action, primary_candidate, alternate_candidates,
migration_strategy, policy_references, requires_manual_review,
unknown_factors), applying the SLH-DSA alternate-surfacing overlay once
migration priority is known, and computing migration_priority itself as a
direct pass-through of the upstream RiskAssessment classification.

Does NOT classify quantum vulnerability itself (delegates to
quantum_vulnerability.py / policies.pqc_policy), does NOT generate
explanations (delegates to explanation.py), and does NOT read RiskAssessment
or CryptoFinding objects directly (the pipeline extracts primitive values
and passes them in) -- keeping this module pure and independently testable.
"""

from dataclasses import replace
from typing import Optional

from analysis.intelligence.pqc.configuration import PQCConfiguration
from analysis.intelligence.pqc.models import RoleMappingResult
from analysis.intelligence.pqc.policies.pqc_policy import (
    CLASSICAL_WEAKNESS_POLICY_REFERENCES,
    NOT_QUANTUM_VULNERABLE_POLICY_REFERENCES,
    SLH_DSA,
    classify_quantum_vulnerability_status,
    resolve_role_mapping,
)

# Recommended actions for which no PQC migration is applicable at all --
# migration_priority becomes NOT_APPLICABLE for exactly these three actions
# (spec Section 13; verified exactly against docs/pqc_golden_test_cases.json
# pqc_gc_006, pqc_gc_007, pqc_gc_008, pqc_gc_009, pqc_gc_010, pqc_gc_011,
# pqc_gc_012). Every other action -- including UNKNOWN_ALGORITHM,
# UNKNOWN_OPERATION, UNSUPPORTED_COMBINATION, and
# ROLE_AMBIGUOUS_MULTIPLE_CANDIDATES -- still carries a real underlying risk
# classification worth surfacing (pqc_gc_013, pqc_gc_015, pqc_gc_016,
# pqc_gc_017 all pass through overall_risk_classification unmodified), since
# "PQC applicability is unresolved" is a different condition from
# "PQC migration is definitively not required."
_NO_PRIORITY_ACTIONS = frozenset({
    "NO_PQC_MIGRATION_REQUIRED",
    "SYMMETRIC_KEY_LENGTH_REVIEW",
    "NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY",
})

_VALID_RISK_PRIORITIES = frozenset({"LOW", "MEDIUM", "HIGH", "CRITICAL"})


def _aes_variant_is_adequate(variant: Optional[str], threshold_bits: int) -> bool:
    """Return True only when the AES variant is numeric and >= the adequacy threshold."""
    if variant is None:
        return False
    try:
        return int(str(variant).strip()) >= threshold_bits
    except (TypeError, ValueError):
        return False


def resolve_base_action(
    algorithm: str,
    variant: Optional[str],
    operation: str,
    config: PQCConfiguration,
) -> RoleMappingResult:
    """
    Resolve the base PQC decision for a cryptographic finding, before the
    SLH-DSA alternate-surfacing overlay (which requires migration_priority,
    computed afterward -- see resolve_migration_priority and
    apply_slh_dsa_overlay below).

    Dispatch order follows the quantum vulnerability classification exactly
    (spec Section 7): UNKNOWN algorithms never guess; classical-weakness-only
    algorithms never receive a PQC migration recommendation; not-quantum-
    vulnerable algorithms receive either "no migration required" or a
    symmetric key-length review (AES only); quantum-vulnerable algorithms are
    routed to the operation-driven decision matrix.
    """
    algo_key = str(algorithm).strip().upper()
    status = classify_quantum_vulnerability_status(algo_key)

    if status == "UNKNOWN":
        return RoleMappingResult(
            recommended_action="UNKNOWN_ALGORITHM",
            primary_candidate=None,
            alternate_candidates=(),
            migration_strategy="NOT_APPLICABLE",
            policy_references=(),
            requires_manual_review=True,
            unknown_factors=("input_algorithm",),
        )

    if status == "CLASSICAL_WEAKNESS_ONLY":
        refs = CLASSICAL_WEAKNESS_POLICY_REFERENCES.get(algo_key, ())
        return RoleMappingResult(
            recommended_action="NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY",
            primary_candidate=None,
            alternate_candidates=(),
            migration_strategy="NOT_APPLICABLE",
            policy_references=refs,
            requires_manual_review=False,
            unknown_factors=(),
        )

    if status == "NOT_QUANTUM_VULNERABLE":
        if algo_key == "AES":
            action = (
                "NO_PQC_MIGRATION_REQUIRED"
                if _aes_variant_is_adequate(variant, config.aes_adequate_key_length_bits)
                else "SYMMETRIC_KEY_LENGTH_REVIEW"
            )
        else:
            action = "NO_PQC_MIGRATION_REQUIRED"
        return RoleMappingResult(
            recommended_action=action,
            primary_candidate=None,
            alternate_candidates=(),
            migration_strategy="NOT_APPLICABLE",
            policy_references=NOT_QUANTUM_VULNERABLE_POLICY_REFERENCES,
            requires_manual_review=False,
            unknown_factors=(),
        )

    # status == "QUANTUM_VULNERABLE"
    return resolve_role_mapping(algo_key, operation)


def apply_slh_dsa_overlay(
    role_result: RoleMappingResult,
    migration_priority: str,
    config: PQCConfiguration,
) -> RoleMappingResult:
    """
    Apply the finalized SLH-DSA Alternate Surfacing Rule (spec Section 10.2):
    for signature migrations, SLH-DSA is added as an alternate candidate only
    when migration_priority is HIGH or CRITICAL. ML-DSA always remains the
    primary candidate; this never changes the recommended_action itself.
    """
    if role_result.recommended_action != "MIGRATE_TO_SIGNATURE_PQC":
        return role_result
    if not config.should_surface_slh_dsa_alternate(migration_priority):
        return role_result
    return replace(role_result, alternate_candidates=(SLH_DSA,))


def resolve_migration_priority(recommended_action: str, overall_risk_classification: str) -> str:
    """
    Compute migration_priority as a direct, unmodified pass-through of
    RiskAssessment.overall_risk_classification (spec Section 13) -- never an
    independently computed score, never a function of QER, confidence, or
    severity.

    Returns "NOT_APPLICABLE" for the three actions in _NO_PRIORITY_ACTIONS
    (no PQC migration applies at all). For every other action -- including
    the unknown/unsupported/ambiguous states, which still carry a real,
    worth-reporting underlying risk classification -- the value is the
    upstream overall_risk_classification, verbatim.
    """
    if recommended_action in _NO_PRIORITY_ACTIONS:
        return "NOT_APPLICABLE"

    priority = str(overall_risk_classification).strip().upper()
    if priority not in _VALID_RISK_PRIORITIES:
        raise ValueError(
            f"Invalid RiskAssessment.overall_risk_classification '{overall_risk_classification}'. "
            f"Must be one of: {sorted(_VALID_RISK_PRIORITIES)}"
        )
    return priority
