"""
ECDAT Risk Engine package.

Authoritative source of truth: docs/risk_model_specification.md
Model Version: ECDAT_RISK_V1

Provides versioned cryptographic severity evaluation, continuous Mosca quantum urgency,
contextual prioritization, and 4x4 severity floor matrix decision making.
"""

from analysis.intelligence.contracts.risk_contract import (
    RISK_MODEL_VERSION,
    BusinessCriticality,
    ContextualPriority,
    CryptographicSeverity,
    DataSensitivity,
    ExternalExposure,
    OverallRisk,
    QuantumUrgency,
    RiskAssessment,
    RiskAssessmentState,
    RiskContext,
    RiskFactors,
)
from analysis.intelligence.risk.base import RiskAssessmentStrategy
from analysis.intelligence.risk.contextual import ContextualEvaluator
from analysis.intelligence.risk.decision import DecisionEvaluator
from analysis.intelligence.risk.explanation import ExplanationBuilder
from analysis.intelligence.risk.pipeline import RiskEngine
from analysis.intelligence.risk.policies.context_policy import (
    ContextEvaluationResult,
    ContextPolicy,
)
from analysis.intelligence.risk.policies.quantum_policy import (
    QuantumEvaluationResult,
    QuantumPolicy,
)
from analysis.intelligence.risk.policies.severity_policy import (
    CryptographicPolicyRecord,
    SeverityPolicyRegistry,
)
from analysis.intelligence.risk.quantum import QuantumEvaluator
from analysis.intelligence.risk.severity import SeverityEvaluator
from analysis.intelligence.risk.strategies.deterministic import DeterministicRiskStrategy

__all__ = [
    # Top-level coordinator and strategies
    "RiskEngine",
    "RiskAssessmentStrategy",
    "DeterministicRiskStrategy",
    # Evaluators
    "SeverityEvaluator",
    "QuantumEvaluator",
    "ContextualEvaluator",
    "DecisionEvaluator",
    "ExplanationBuilder",
    # Policies
    "SeverityPolicyRegistry",
    "CryptographicPolicyRecord",
    "QuantumPolicy",
    "QuantumEvaluationResult",
    "ContextPolicy",
    "ContextEvaluationResult",
    # Contract re-exports
    "RISK_MODEL_VERSION",
    "RiskAssessment",
    "RiskContext",
    "RiskFactors",
    "CryptographicSeverity",
    "QuantumUrgency",
    "BusinessCriticality",
    "DataSensitivity",
    "ExternalExposure",
    "ContextualPriority",
    "OverallRisk",
    "RiskAssessmentState",
]

