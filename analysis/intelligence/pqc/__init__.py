"""
ECDAT PQC Decision Engine package.

Authoritative source of truth: docs/pqc_decision_engine_specification.md
Model Version: ECDAT_PQC_V1

Consumes CryptoFinding and RiskAssessment (both read-only) and produces
canonical PQCRecommendation objects via a deterministic, operation-driven,
policy-based decision matrix. Does not discover cryptography, collect
evidence, or compute confidence/severity/urgency/risk -- those remain
upstream responsibilities.
"""

from analysis.intelligence.contracts.pqc_contract import (
    PQC_MODEL_VERSION,
    PQCMigrationPriority,
    PQCMigrationStrategy,
    PQCRecommendation,
    PQCRecommendedAction,
    QuantumVulnerabilityStatus,
)
from analysis.intelligence.pqc.base import PQCMappingStrategy
from analysis.intelligence.pqc.configuration import PQCConfiguration
from analysis.intelligence.pqc.pipeline import PQCEngine
from analysis.intelligence.pqc.quantum_vulnerability import QuantumVulnerabilityClassifier
from analysis.intelligence.pqc.strategies.operation_driven_mapping import (
    OperationDrivenMappingStrategy,
)

__all__ = [
    # Top-level coordinator and strategies
    "PQCEngine",
    "PQCMappingStrategy",
    "OperationDrivenMappingStrategy",
    # Configuration
    "PQCConfiguration",
    # Evaluators
    "QuantumVulnerabilityClassifier",
    # Contract re-exports
    "PQC_MODEL_VERSION",
    "PQCRecommendation",
    "QuantumVulnerabilityStatus",
    "PQCRecommendedAction",
    "PQCMigrationStrategy",
    "PQCMigrationPriority",
]
