"""
Deterministic Risk Strategy for ECDAT Risk Engine.

Authoritative source of truth: docs/risk_model_specification.md
Model Version: ECDAT_RISK_V1

Implements the 7 frozen decisions of ECDAT_RISK_V1:
1. Intrinsic Cryptographic Severity via centralized policy registry.
2. Continuous Quantum Urgency & QER under Mosca's theorem.
3. Contextual Priority with partial-context renormalization.
4. Threshold classification for contextual priority.
5. 4x4 Decision Matrix with Severity Floor principle.
6. Complete independence of evidential confidence and impact risk.
7. Explicit unknown handling ('Unknown != Low').
"""

from typing import Any, List, Optional, Sequence

from analysis.intelligence.contracts.evidence_contract import (
    ConfidenceClassification,
    ConfidenceResult,
)
from analysis.intelligence.contracts.risk_contract import (
    RISK_MODEL_VERSION,
    RiskAssessment,
    RiskAssessmentState,
    RiskContext,
)
from analysis.intelligence.risk.base import RiskAssessmentStrategy
from analysis.intelligence.risk.contextual import ContextualEvaluator
from analysis.intelligence.risk.decision import DecisionEvaluator
from analysis.intelligence.risk.explanation import ExplanationBuilder
from analysis.intelligence.risk.quantum import QuantumEvaluator
from analysis.intelligence.risk.severity import SeverityEvaluator


class DeterministicRiskStrategy(RiskAssessmentStrategy):
    """
    Concrete implementation of ECDAT_RISK_V1 deterministic risk methodology.
    """

    def __init__(
        self,
        severity_evaluator: Optional[SeverityEvaluator] = None,
        quantum_evaluator: Optional[QuantumEvaluator] = None,
        contextual_evaluator: Optional[ContextualEvaluator] = None,
        decision_evaluator: Optional[DecisionEvaluator] = None,
        explanation_builder: Optional[ExplanationBuilder] = None,
    ):
        self.severity_evaluator = severity_evaluator or SeverityEvaluator()
        self.quantum_evaluator = quantum_evaluator or QuantumEvaluator()
        self.contextual_evaluator = contextual_evaluator or ContextualEvaluator()
        self.decision_evaluator = decision_evaluator or DecisionEvaluator()
        self.explanation_builder = explanation_builder or ExplanationBuilder()

    @property
    def strategy_name(self) -> str:
        return "DeterministicRiskStrategy"

    @property
    def model_version(self) -> str:
        return RISK_MODEL_VERSION

    def assess(
        self,
        finding: Any,
        confidence_result: ConfidenceResult,
        context: Optional[RiskContext] = None,
    ) -> RiskAssessment:
        """
        Execute deterministic risk evaluation pipeline for a cryptographic finding.
        """
        ctx = context or RiskContext()

        # Stage 1: Intrinsic Cryptographic Severity
        severity_res = self.severity_evaluator.evaluate(finding)

        # Stage 2: Quantum Urgency and Continuous QER
        quantum_res = self.quantum_evaluator.evaluate(severity_res, ctx)

        # Stage 3 & 4: Contextual Priority Evaluation & Normalization
        contextual_res = self.contextual_evaluator.evaluate(quantum_res, ctx)

        # Stage 5: Final 4x4 Decision Matrix with Severity Floor
        decision_res = self.decision_evaluator.evaluate(severity_res, contextual_res)

        # Stage 6: Unknown Factors Tracking
        unknowns: List[str] = []
        if not severity_res.is_known:
            unknowns.append("algorithm_policy")

        # Quantum missing parameters
        for p in quantum_res.missing_parameters:
            if p not in unknowns:
                unknowns.append(p)

        # Contextual missing factors
        for f in contextual_res.missing_factors:
            if f == "quantum_urgency":
                # If underlying quantum parameters already tracked, skip redundant 'quantum_urgency'
                if not quantum_res.missing_parameters and f not in unknowns:
                    unknowns.append(f)
            elif f not in unknowns:
                unknowns.append(f)

        # Stage 7: Assessment State Evaluation
        # UNCERTAIN if:
        # - Any unknown factor exists
        # - Intrinsic severity is UNKNOWN
        # - Quantum urgency is UNKNOWN
        # - Evidential confidence is UNKNOWN or POSSIBLE
        # - Confidence score is < 0.60
        conf_score = float(confidence_result.confidence_score)
        conf_class = str(confidence_result.classification).strip().upper()

        is_uncertain = (
            len(unknowns) > 0
            or severity_res.severity_value == "UNKNOWN"
            or quantum_res.urgency_value == "UNKNOWN"
            or conf_class in (ConfidenceClassification.UNKNOWN.value, ConfidenceClassification.POSSIBLE.value)
            or conf_score < 0.60
        )

        state = (
            RiskAssessmentState.UNCERTAIN.value
            if is_uncertain
            else RiskAssessmentState.ASSESSED.value
        )

        # Finding ID resolution
        finding_id = str(
            getattr(finding, "id", None)
            or getattr(confidence_result, "finding_id", "")
        ).strip()
        if not finding_id:
            raise ValueError("Finding must have a valid non-empty 'id' or confidence_result.finding_id.")

        # Stage 8: Deterministic 9-part structured explanation
        explanation = self.explanation_builder.build_explanation(
            finding=finding,
            severity=severity_res,
            quantum=quantum_res,
            contextual=contextual_res,
            decision=decision_res,
            confidence_result=confidence_result,
            assessment_state=state,
            unknown_factors=tuple(unknowns),
            risk_context=ctx,
        )

        return RiskAssessment(
            finding_id=finding_id,
            model_version=self.model_version,
            cryptographic_severity=severity_res.severity_value,
            quantum_urgency=quantum_res.urgency_value,
            quantum_exposure_ratio=quantum_res.quantum_exposure_ratio,
            contextual_priority_score=contextual_res.score,
            contextual_priority_classification=contextual_res.classification_value,
            overall_risk_classification=decision_res.risk_value,
            confidence_score=conf_score,
            confidence_classification=conf_class,
            assessment_state=state,
            risk_factors=contextual_res.risk_factors,
            unknown_factors=tuple(unknowns),
            explanation=explanation,
        )

