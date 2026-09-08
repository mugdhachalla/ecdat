"""
Severity Evaluator for ECDAT Risk Engine.

Authoritative source of truth: docs/risk_model_specification.md (Section 9)
Model Version: ECDAT_RISK_V1

Applies Single Responsibility Principle (SRP):
Responsible solely for evaluating intrinsic cryptographic severity using the versioned policy registry.
Does NOT perform quantum calculations or contextual scoring.
"""

from typing import Any, Optional

from analysis.intelligence.contracts.risk_contract import CryptographicSeverity
from analysis.intelligence.risk.models import EvaluatedSeverity
from analysis.intelligence.risk.policies.severity_policy import (
    CryptographicPolicyRecord,
    SeverityPolicyRegistry,
)


class SeverityEvaluator:
    """
    Evaluates intrinsic cryptographic severity from a finding against the policy registry.
    """

    def __init__(self, registry: Optional[SeverityPolicyRegistry] = None):
        self.registry: SeverityPolicyRegistry = registry or SeverityPolicyRegistry.create_default()

    def evaluate(self, finding: Any) -> EvaluatedSeverity:
        """
        Evaluate intrinsic cryptographic severity for a cryptographic finding.

        Args:
            finding: Discovered CryptoFinding (or duck-typed object with algorithm, variant, operation).

        Returns:
            EvaluatedSeverity containing severity enum, policy record, and rationale.
        """
        algo = getattr(finding, "algorithm", "") or ""
        variant = getattr(finding, "variant", None)
        operation = getattr(finding, "operation", None)

        record: Optional[CryptographicPolicyRecord] = self.registry.get(
            algorithm=algo,
            variant=variant,
            operation=operation,
        )

        if record is not None:
            return EvaluatedSeverity(
                severity=record.intrinsic_severity,
                policy_record=record,
                is_known=True,
                rationale=(
                    f"Policy match for {record.algorithm}: Intrinsic severity={record.severity_value}. "
                    f"{record.rationale} (Reference: {record.policy_reference})"
                ),
            )

        return EvaluatedSeverity(
            severity=CryptographicSeverity.UNKNOWN,
            policy_record=None,
            is_known=False,
            rationale=(
                f"Unrecognized cryptographic primitive '{algo}'. "
                "Intrinsic severity is UNKNOWN (not evaluated as LOW)."
            ),
        )

