"""
Deterministic Explanation Builder for ECDAT PQC Decision Engine.

Authoritative source of truth: docs/pqc_decision_engine_specification.md
(Section 14: Explainability Requirements)
Model Version: ECDAT_PQC_V1

Applies Single Responsibility Principle (SRP): responsible solely for
generating an auditable, deterministic, human-readable explanation for a
PQCRecommendation. Strictly deterministic: does NOT use an LLM or any
generative model, mirroring the Confidence Engine's
(analysis/intelligence/confidence/explanation.py) and Risk Engine's
(analysis/intelligence/risk/explanation.py) explanation builders.
"""

from typing import Optional, Sequence, Tuple


def build_explanation(
    algorithm: str,
    variant: Optional[str],
    operation: str,
    file: str,
    quantum_vulnerability_status: str,
    recommended_action: str,
    primary_candidate: Optional[str],
    alternate_candidates: Tuple[str, ...],
    migration_strategy: str,
    migration_priority: str,
    confidence_score: float,
    confidence_classification: str,
    risk_assessment_state: str,
    requires_manual_review: bool,
    unknown_factors: Sequence[str],
) -> str:
    """
    Assemble the ten required explanation components (spec Section 14) into
    a single deterministic, human-readable narrative.

    1. Finding summary
    2. Quantum vulnerability status
    3. Operation-based reasoning (why operation, not algorithm name alone)
    4. Recommended PQC mechanism(s)
    5. Migration strategy
    6. Migration priority, attributed explicitly to the Risk Engine
    7. Confidence context
    8. Unknown/ambiguity disclosures
    9. Manual review requirement, where applicable
    10. Recommendation-only / non-implementation disclaimer
    """
    variant_str = f" {variant}" if variant else ""
    parts = []

    # 1. Finding summary
    parts.append(
        f"Finding: {algorithm}{variant_str} observed with operation {operation} in {file}."
    )

    # 2. Quantum vulnerability status
    if quantum_vulnerability_status == "QUANTUM_VULNERABLE":
        parts.append(
            f"{algorithm} is quantum-vulnerable: it relies on a mathematical hard "
            "problem broken in polynomial time by Shor's algorithm on a "
            "cryptographically relevant quantum computer."
        )
    elif quantum_vulnerability_status == "NOT_QUANTUM_VULNERABLE":
        parts.append(
            f"{algorithm} is not quantum-vulnerable: it retains an adequate security "
            "margin under Grover's algorithm, which provides only a quadratic "
            "speedup against symmetric/hash primitives, not a break."
        )
    elif quantum_vulnerability_status == "CLASSICAL_WEAKNESS_ONLY":
        parts.append(
            f"{algorithm} is broken by classical cryptanalysis for reasons unrelated "
            "to quantum computing; this is a classical weakness, not a "
            "post-quantum migration concern, and is therefore out of PQC scope."
        )
    else:
        parts.append(
            f"'{algorithm}' is not recognized by the PQC policy registry; its "
            "quantum vulnerability status is UNKNOWN."
        )

    # 3. Operation-based reasoning
    if recommended_action in ("MIGRATE_TO_SIGNATURE_PQC", "MIGRATE_TO_KEY_ESTABLISHMENT_PQC"):
        role = "a digital signature role" if recommended_action == "MIGRATE_TO_SIGNATURE_PQC" else "a key establishment role"
        parts.append(
            f"The {operation} operation establishes {role} for this finding; the "
            "recommendation is based on this operation, not on the algorithm name alone."
        )
    elif recommended_action == "ROLE_AMBIGUOUS_MULTIPLE_CANDIDATES":
        parts.append(
            f"The {operation} operation alone does not establish whether this key "
            "will be used for signing or for key establishment, and {algorithm} "
            "supports both roles, so the cryptographic role remains ambiguous."
            .format(algorithm=algorithm)
        )
    elif recommended_action == "UNSUPPORTED_COMBINATION":
        parts.append(
            f"{algorithm} has no valid cryptographic role for the {operation} "
            "operation; this combination is structurally unsupported."
        )
    elif recommended_action == "UNKNOWN_OPERATION":
        parts.append(
            "The operation for this finding could not be determined upstream, so no "
            "cryptographic role can be inferred from the algorithm alone."
        )

    # 4. Recommended PQC mechanism(s)
    if primary_candidate:
        candidate_str = primary_candidate
        if alternate_candidates:
            candidate_str += f", with {', '.join(alternate_candidates)} presented as alternate(s)"
        parts.append(f"Recommended post-quantum mechanism: {candidate_str}.")
    elif alternate_candidates:
        parts.append(
            f"Candidate post-quantum mechanisms presented for manual selection: "
            f"{', '.join(alternate_candidates)}."
        )
    else:
        parts.append("No post-quantum mechanism is recommended for this finding.")

    # 5. Migration strategy
    if migration_strategy == "PURE_PQC":
        parts.append("Migration strategy: pure PQC replacement.")
    elif migration_strategy == "HYBRID_TRANSITIONAL":
        parts.append(
            "Migration strategy: hybrid transitional, combining the classical "
            "mechanism with a PQC mechanism during the transition period."
        )
    else:
        parts.append("Migration strategy: not applicable.")

    # 6. Migration priority, attributed to Risk
    if migration_priority == "NOT_APPLICABLE":
        parts.append("Migration priority is not applicable; no PQC migration action applies.")
    else:
        parts.append(
            f"Migration priority is {migration_priority}, inherited directly and "
            "unmodified from the Risk Engine's overall risk classification."
        )

    # 7. Confidence context
    parts.append(
        f"Evidential confidence is {confidence_classification} (score: "
        f"{confidence_score:.4f}); confidence does not influence this recommendation "
        "and is provided for transparency and analyst review."
    )
    if risk_assessment_state == "UNCERTAIN":
        parts.append(
            "The upstream RiskAssessment is marked UNCERTAIN; this recommendation is "
            "still produced because the cryptographic mapping itself is deterministic."
        )

    # 8. Unknown/ambiguity disclosures
    if unknown_factors:
        parts.append(f"Unresolved input factors: {', '.join(unknown_factors)}.")

    # 9. Manual review requirement
    if requires_manual_review:
        parts.append(
            "Manual review is required before acting on this recommendation."
        )

    # 10. Recommendation-only disclaimer
    parts.append(
        "This is a recommendation only; ECDAT does not implement ML-KEM, ML-DSA, "
        "SLH-DSA, or any cryptographic operation."
    )

    return " ".join(parts)
