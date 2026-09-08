"""
Internal Domain Models for ECDAT Risk Engine.

Contains intermediate evaluation containers passed between risk engine stages.
Completely decoupled from the public RiskContract to allow internal evolution.
"""

from dataclasses import dataclass
from typing import Optional, Tuple

from analysis.intelligence.contracts.risk_contract import (
    CryptographicSeverity,
    ContextualPriority,
    OverallRisk,
    QuantumUrgency,
    RiskFactors,
)
from analysis.intelligence.risk.policies.severity_policy import CryptographicPolicyRecord


@dataclass(frozen=True)
class EvaluatedSeverity:
    """Intermediate container for intrinsic cryptographic severity evaluation."""
    severity: CryptographicSeverity
    policy_record: Optional[CryptographicPolicyRecord]
    is_known: bool
    rationale: str

    @property
    def severity_value(self) -> str:
        return self.severity.value


@dataclass(frozen=True)
class EvaluatedQuantum:
    """Intermediate container for quantum urgency evaluation."""
    quantum_urgency: QuantumUrgency
    quantum_exposure_ratio: Optional[float]
    is_quantum_vulnerable: bool
    missing_parameters: Tuple[str, ...]
    rationale: str

    @property
    def urgency_value(self) -> str:
        return self.quantum_urgency.value


@dataclass(frozen=True)
class EvaluatedContext:
    """Intermediate container for contextual priority evaluation."""
    score: float
    classification: ContextualPriority
    risk_factors: RiskFactors
    missing_factors: Tuple[str, ...]
    rationale: str

    @property
    def classification_value(self) -> str:
        return self.classification.value


@dataclass(frozen=True)
class EvaluatedDecision:
    """Intermediate container for final 4x4 matrix risk decision."""
    overall_risk: OverallRisk
    matrix_rule: str
    severity_floor_applied: bool
    rationale: str

    @property
    def risk_value(self) -> str:
        return self.overall_risk.value

