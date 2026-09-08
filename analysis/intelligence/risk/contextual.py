"""
Contextual Priority Evaluator for ECDAT Risk Engine.

Authoritative source of truth: docs/risk_model_specification.md (Sections 11, 12)
Model Version: ECDAT_RISK_V1

Applies Single Responsibility Principle (SRP):
Responsible solely for normalizing contextual factors, computing weighted contextual priority,
handling partial contexts with renormalization, and mapping to discrete priority tiers.
"""

from typing import Optional

from analysis.intelligence.contracts.risk_contract import RiskContext
from analysis.intelligence.risk.models import EvaluatedContext, EvaluatedQuantum
from analysis.intelligence.risk.policies.context_policy import ContextPolicy


class ContextualEvaluator:
    """
    Evaluates contextual priority from quantum urgency and organizational context.
    """

    def __init__(self, policy: Optional[ContextPolicy] = None):
        self.policy: ContextPolicy = policy or ContextPolicy()

    def evaluate(
        self,
        quantum_result: EvaluatedQuantum,
        context: Optional[RiskContext] = None,
    ) -> EvaluatedContext:
        """
        Evaluate contextual priority score and classification.

        Args:
            quantum_result: Evaluated quantum urgency container.
            context: Organizational RiskContext containing BC, DS, EE.

        Returns:
            EvaluatedContext containing continuous score, qualitative classification,
            populated RiskFactors, missing factor list, and rationale.
        """
        bc = context.business_criticality if context is not None else None
        ds = context.data_sensitivity if context is not None else None
        ee = context.external_exposure if context is not None else None

        result = self.policy.evaluate(
            quantum_urgency=quantum_result.quantum_urgency,
            business_criticality=bc,
            data_sensitivity=ds,
            external_exposure=ee,
        )

        return EvaluatedContext(
            score=result.score,
            classification=result.classification,
            risk_factors=result.risk_factors,
            missing_factors=result.missing_factors,
            rationale=result.rationale,
        )

