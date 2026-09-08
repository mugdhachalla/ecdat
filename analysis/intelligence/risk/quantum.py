"""
Quantum Risk Evaluator for ECDAT Risk Engine.

Authoritative source of truth: docs/risk_model_specification.md (Section 10)
Model Version: ECDAT_RISK_V1

Applies Single Responsibility Principle (SRP):
Responsible solely for evaluating continuous Quantum Exposure Ratio (QER) and discrete Quantum Urgency.
"""

from typing import Optional

from analysis.intelligence.contracts.risk_contract import RiskContext
from analysis.intelligence.risk.models import EvaluatedQuantum, EvaluatedSeverity
from analysis.intelligence.risk.policies.quantum_policy import QuantumPolicy


class QuantumEvaluator:
    """
    Evaluates quantum urgency and exposure ratio for a cryptographic finding given its severity evaluation and context.
    """

    def __init__(self, policy: Optional[QuantumPolicy] = None):
        self.policy: QuantumPolicy = policy or QuantumPolicy()

    def evaluate(
        self,
        severity_result: EvaluatedSeverity,
        context: Optional[RiskContext] = None,
    ) -> EvaluatedQuantum:
        """
        Evaluate quantum urgency and exposure ratio.

        Args:
            severity_result: Output from SeverityEvaluator.
            context: Organizational RiskContext with X, Y, Z parameters.

        Returns:
            EvaluatedQuantum with continuous QER, discrete urgency, missing parameters, and rationale.
        """
        is_vulnerable = (
            severity_result.policy_record.is_quantum_vulnerable
            if severity_result.policy_record is not None
            else True  # Unknown algorithms cannot be assumed quantum-safe
        )

        pl = context.protection_lifetime if context is not None else None
        mt = context.migration_time if context is not None else None
        qph = context.quantum_planning_horizon if context is not None else None

        result = self.policy.evaluate(
            is_quantum_vulnerable=is_vulnerable,
            protection_lifetime=pl,
            migration_time=mt,
            quantum_planning_horizon=qph,
        )

        return EvaluatedQuantum(
            quantum_urgency=result.quantum_urgency,
            quantum_exposure_ratio=result.quantum_exposure_ratio,
            is_quantum_vulnerable=result.is_quantum_vulnerable,
            missing_parameters=result.missing_parameters,
            rationale=result.rationale,
        )

