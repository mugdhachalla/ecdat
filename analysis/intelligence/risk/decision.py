"""
Final Risk Decision Evaluator for ECDAT Risk Engine.

Authoritative source of truth: docs/risk_model_specification.md (Section 13)
Model Version: ECDAT_RISK_V1

Applies Single Responsibility Principle (SRP):
Responsible solely for mapping Intrinsic Cryptographic Severity and Contextual Priority
through the frozen 4x4 Decision Matrix enforcing the Severity Floor Principle.
"""

from typing import Dict, Optional, Tuple

from analysis.intelligence.contracts.risk_contract import (
    ContextualPriority,
    CryptographicSeverity,
    OverallRisk,
)
from analysis.intelligence.risk.models import (
    EvaluatedContext,
    EvaluatedDecision,
    EvaluatedSeverity,
)


# The explicit 4x4 Severity Floor Decision Matrix (docs/risk_model_specification.md Section 13.2)
DECISION_MATRIX: Dict[Tuple[str, str], OverallRisk] = {
    # Intrinsic LOW
    (CryptographicSeverity.LOW.value, ContextualPriority.LOW.value): OverallRisk.LOW,
    (CryptographicSeverity.LOW.value, ContextualPriority.MODERATE.value): OverallRisk.LOW,
    (CryptographicSeverity.LOW.value, ContextualPriority.HIGH.value): OverallRisk.MEDIUM,
    (CryptographicSeverity.LOW.value, ContextualPriority.CRITICAL.value): OverallRisk.HIGH,

    # Intrinsic MEDIUM
    (CryptographicSeverity.MEDIUM.value, ContextualPriority.LOW.value): OverallRisk.MEDIUM,
    (CryptographicSeverity.MEDIUM.value, ContextualPriority.MODERATE.value): OverallRisk.MEDIUM,
    (CryptographicSeverity.MEDIUM.value, ContextualPriority.HIGH.value): OverallRisk.HIGH,
    (CryptographicSeverity.MEDIUM.value, ContextualPriority.CRITICAL.value): OverallRisk.HIGH,

    # Intrinsic HIGH
    (CryptographicSeverity.HIGH.value, ContextualPriority.LOW.value): OverallRisk.HIGH,
    (CryptographicSeverity.HIGH.value, ContextualPriority.MODERATE.value): OverallRisk.HIGH,
    (CryptographicSeverity.HIGH.value, ContextualPriority.HIGH.value): OverallRisk.HIGH,
    (CryptographicSeverity.HIGH.value, ContextualPriority.CRITICAL.value): OverallRisk.CRITICAL,

    # Intrinsic CRITICAL
    (CryptographicSeverity.CRITICAL.value, ContextualPriority.LOW.value): OverallRisk.CRITICAL,
    (CryptographicSeverity.CRITICAL.value, ContextualPriority.MODERATE.value): OverallRisk.CRITICAL,
    (CryptographicSeverity.CRITICAL.value, ContextualPriority.HIGH.value): OverallRisk.CRITICAL,
    (CryptographicSeverity.CRITICAL.value, ContextualPriority.CRITICAL.value): OverallRisk.CRITICAL,
}

# ==============================================================================
# FORMALIZED BEHAVIOR (ECDAT_RISK_V1): UNKNOWN Intrinsic Severity Provisional Mapping
#
# MODEL SPECIFICATION ALIGNMENT:
# In docs/risk_model_specification.md §13.4 and docs/contracts/risk_contract.md §7.4,
# the 4x4 Severity Floor Decision Matrix is supplemented for the case where
# CryptographicSeverity is UNKNOWN.
#
# The Risk Contract (analysis/intelligence/contracts/risk_contract.py) defines:
#   - CryptographicSeverity: LOW, MEDIUM, HIGH, CRITICAL, UNKNOWN
#   - OverallRisk:           LOW, MEDIUM, HIGH, CRITICAL (UNKNOWN is NOT an option)
#
# BEHAVIOR:
# When CryptographicSeverity is UNKNOWN, ContextualPriority serves as the provisional
# overall risk indicator (LOW -> LOW, MODERATE -> MEDIUM, HIGH -> HIGH, CRITICAL -> CRITICAL).
# Crucially, UNKNOWN is NOT treated as LOW severity; rather, intrinsic severity is absent,
# so operational context provisionally guides enterprise prioritization.
# Epistemic uncertainty is strictly preserved by setting assessment_state = UNCERTAIN
# and tracking "algorithm_policy" in unknown_factors.
# ==============================================================================
UNKNOWN_INTRINSIC_CONTEXT_MAPPING: Dict[str, OverallRisk] = {
    ContextualPriority.LOW.value: OverallRisk.LOW,
    ContextualPriority.MODERATE.value: OverallRisk.MEDIUM,
    ContextualPriority.HIGH.value: OverallRisk.HIGH,
    ContextualPriority.CRITICAL.value: OverallRisk.CRITICAL,
}


class DecisionEvaluator:
    """
    Evaluates final overall risk using the 4x4 Severity Floor Decision Matrix.
    """

    def evaluate(
        self,
        severity_result: EvaluatedSeverity,
        context_result: EvaluatedContext,
    ) -> EvaluatedDecision:
        """
        Synthesize Intrinsic Severity and Contextual Priority into OverallRisk.

        Args:
            severity_result: Evaluated intrinsic severity container.
            context_result: Evaluated contextual priority container.

        Returns:
            EvaluatedDecision containing final OverallRisk, matrix rule, and rationale.
        """
        sev_val = severity_result.severity_value
        ctx_val = context_result.classification_value

        lookup_key = (sev_val, ctx_val)

        if lookup_key in DECISION_MATRIX:
            overall_risk = DECISION_MATRIX[lookup_key]
            floor_applied = (
                (sev_val == CryptographicSeverity.CRITICAL.value and overall_risk == OverallRisk.CRITICAL)
                or (sev_val == CryptographicSeverity.HIGH.value and overall_risk in (OverallRisk.HIGH, OverallRisk.CRITICAL))
            )
            rule_str = f"Matrix[{sev_val}, {ctx_val}] -> {overall_risk.value}"
            rationale = (
                f"4x4 Matrix evaluation: Intrinsic Severity '{sev_val}' + Contextual Priority '{ctx_val}' -> "
                f"Overall Risk '{overall_risk.value}'. (Severity Floor: {floor_applied})"
            )
            return EvaluatedDecision(
                overall_risk=overall_risk,
                matrix_rule=rule_str,
                severity_floor_applied=floor_applied,
                rationale=rationale,
            )

        # Handling for UNKNOWN Intrinsic Severity
        if sev_val == CryptographicSeverity.UNKNOWN.value:
            overall_risk = UNKNOWN_INTRINSIC_CONTEXT_MAPPING.get(ctx_val, OverallRisk.LOW)
            rule_str = f"Matrix[UNKNOWN, {ctx_val}] -> {overall_risk.value} (Provisional Contextual Mapping)"
            rationale = (
                f"Intrinsic severity is UNKNOWN. Overall Risk provisionally assigned '{overall_risk.value}' "
                f"based on contextual priority '{ctx_val}'. Assessment state marked UNCERTAIN."
            )
            return EvaluatedDecision(
                overall_risk=overall_risk,
                matrix_rule=rule_str,
                severity_floor_applied=False,
                rationale=rationale,
            )

        # Fallback defensive classification (should never be reached with valid enums)
        fallback_risk = OverallRisk.HIGH
        return EvaluatedDecision(
            overall_risk=fallback_risk,
            matrix_rule=f"Fallback[{sev_val}, {ctx_val}] -> {fallback_risk.value}",
            severity_floor_applied=False,
            rationale=f"Unexpected input ({sev_val}, {ctx_val}); assigned conservative risk {fallback_risk.value}.",
        )
