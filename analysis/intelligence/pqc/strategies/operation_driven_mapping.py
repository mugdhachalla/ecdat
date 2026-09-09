"""
Operation-Driven Mapping Strategy for ECDAT PQC Decision Engine.

Authoritative source of truth: docs/pqc_decision_engine_specification.md
Model Version: ECDAT_PQC_V1

Implements the finalized ECDAT_PQC_V1 decision sequence:
1. Input validation.
2. Algorithm/operation normalization.
3. Quantum vulnerability classification.
4. Operation interpretation and compatibility validation (decision matrix
   lookup -- these two are one step in this implementation: the matrix
   lookup itself resolves both the cryptographic role and any structurally
   impossible combination).
5. Candidate selection (including the SLH-DSA alternate overlay).
6. Migration strategy selection.
7. Risk priority pass-through.
8. Confidence echo.
9. Manual review determination.
10. Explanation generation.
11. Construction of an immutable PQCRecommendation.
"""

from typing import Any

from analysis.intelligence.contracts.pqc_contract import PQC_MODEL_VERSION, PQCRecommendation
from analysis.intelligence.pqc.base import PQCMappingStrategy
from analysis.intelligence.pqc.configuration import PQCConfiguration
from analysis.intelligence.pqc.explanation import build_explanation
from analysis.intelligence.pqc.mapping import (
    apply_slh_dsa_overlay,
    resolve_base_action,
    resolve_migration_priority,
)
from analysis.intelligence.pqc.policies.pqc_policy import classify_quantum_vulnerability_status


class OperationDrivenMappingStrategy(PQCMappingStrategy):
    """
    Concrete implementation of the ECDAT_PQC_V1 operation-driven PQC
    decision methodology.
    """

    def __init__(self, config: PQCConfiguration = None):
        self.config: PQCConfiguration = config or PQCConfiguration.default()

    @property
    def strategy_name(self) -> str:
        return "OperationDrivenMappingStrategy"

    @property
    def model_version(self) -> str:
        return PQC_MODEL_VERSION

    def recommend(self, finding: Any, risk_assessment: Any) -> PQCRecommendation:
        """
        Execute the deterministic PQC decision pipeline for a single
        cryptographic finding.

        `finding` and `risk_assessment` are consumed read-only via
        attribute access (duck-typed): neither is mutated, and neither is
        required to be the exact frozen dataclass type -- any object
        exposing the same attributes (e.g. a real CryptoFinding/
        RiskAssessment, or a lightweight test double) is accepted, mirroring
        the same convention already used by RiskAssessmentStrategy.assess().
        """
        # 1. Input validation
        algorithm = getattr(finding, "algorithm", None)
        operation = getattr(finding, "operation", None)
        if not algorithm or not str(algorithm).strip():
            raise ValueError("PQC recommendation requires a non-empty finding.algorithm.")
        if not operation or not str(operation).strip():
            raise ValueError("PQC recommendation requires a non-empty finding.operation.")

        variant = getattr(finding, "variant", None)
        file_path = getattr(finding, "file", "") or ""

        # 2. Algorithm/operation normalization
        algorithm = str(algorithm).strip()
        operation = str(operation).strip().upper()

        # 3. Quantum vulnerability classification
        quantum_status = classify_quantum_vulnerability_status(algorithm)

        # 4. Operation interpretation, compatibility validation, and decision
        #    matrix lookup (resolve_base_action dispatches on quantum_status
        #    and, for quantum-vulnerable algorithms, the operation-driven
        #    matrix -- this also resolves UNSUPPORTED_COMBINATION and
        #    UNKNOWN_OPERATION states).
        role_result = resolve_base_action(algorithm, variant, operation, self.config)

        # 5 & 7. Risk priority pass-through (must be computed before the
        #    SLH-DSA overlay, since the overlay condition depends on it).
        overall_risk_classification = getattr(risk_assessment, "overall_risk_classification", None)
        migration_priority = resolve_migration_priority(
            role_result.recommended_action, overall_risk_classification
        )

        # 5 (continued). Candidate selection: SLH-DSA alternate overlay.
        role_result = apply_slh_dsa_overlay(role_result, migration_priority, self.config)

        # 8. Confidence echo (read-only, never influences the decision above)
        confidence_score = getattr(risk_assessment, "confidence_score", 0.0)
        confidence_classification = getattr(risk_assessment, "confidence_classification", "UNKNOWN")
        risk_assessment_state = getattr(risk_assessment, "assessment_state", "UNCERTAIN")

        # 9. Manual review determination is carried directly on role_result,
        #    set exhaustively by the decision matrix / classification step.

        # 10. Explanation generation
        explanation = build_explanation(
            algorithm=algorithm,
            variant=variant,
            operation=operation,
            file=file_path,
            quantum_vulnerability_status=quantum_status,
            recommended_action=role_result.recommended_action,
            primary_candidate=role_result.primary_candidate,
            alternate_candidates=role_result.alternate_candidates,
            migration_strategy=role_result.migration_strategy,
            migration_priority=migration_priority,
            confidence_score=float(confidence_score),
            confidence_classification=str(confidence_classification),
            risk_assessment_state=str(risk_assessment_state),
            requires_manual_review=role_result.requires_manual_review,
            unknown_factors=role_result.unknown_factors,
        )

        # Finding ID resolution (mirrors DeterministicRiskStrategy's pattern)
        finding_id = str(
            getattr(finding, "id", None) or getattr(risk_assessment, "finding_id", "")
        ).strip()
        if not finding_id:
            raise ValueError(
                "PQC recommendation requires a valid non-empty finding.id or "
                "risk_assessment.finding_id."
            )

        # 11. Construct the immutable PQCRecommendation
        return PQCRecommendation(
            finding_id=finding_id,
            input_algorithm=algorithm,
            input_variant=variant,
            input_operation=operation,
            quantum_vulnerability_status=quantum_status,
            recommended_action=role_result.recommended_action,
            primary_candidate=role_result.primary_candidate,
            migration_strategy=role_result.migration_strategy,
            migration_priority=migration_priority,
            risk_assessment_state=str(risk_assessment_state),
            confidence_score=float(confidence_score),
            confidence_classification=str(confidence_classification),
            requires_manual_review=role_result.requires_manual_review,
            explanation=explanation,
            alternate_candidates=role_result.alternate_candidates,
            policy_references=role_result.policy_references,
            unknown_factors=role_result.unknown_factors,
            model_version=self.model_version,
        )
