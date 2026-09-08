"""
Strategy Interface for ECDAT PQC Decision Engine.

Defines the replaceable PQCMappingStrategy abstraction.
Enforces SOLID principles (SRP, OCP, LSP, ISP, DIP), mirroring the same
strategy-pattern interface used by the Confidence Engine
(ConfidenceFusionStrategy) and the Risk Engine (RiskAssessmentStrategy):
the pipeline depends on this abstraction, enabling future replacement
(e.g. a future strategy incorporating a shared cryptographic policy
registry, or supporting additional PQC mechanisms) without modifying
pipeline coordination or upstream/downstream contracts.
"""

from abc import ABC, abstractmethod
from typing import Any

from analysis.intelligence.contracts.pqc_contract import PQCRecommendation


class PQCMappingStrategy(ABC):
    """
    Abstract strategy for mapping a cryptographic finding and its risk
    assessment to a post-quantum migration recommendation.
    """

    @property
    @abstractmethod
    def strategy_name(self) -> str:
        """Return the unique identifier for this PQC mapping strategy."""
        pass

    @property
    @abstractmethod
    def model_version(self) -> str:
        """Return the bound model version identifier (e.g. 'ECDAT_PQC_V1')."""
        pass

    @abstractmethod
    def recommend(
        self,
        finding: Any,
        risk_assessment: Any,
    ) -> PQCRecommendation:
        """
        Produce a post-quantum migration recommendation for a cryptographic
        finding, given its upstream risk assessment.

        Args:
            finding: Discovered CryptoFinding (or duck-typed object exposing
                     algorithm, variant, operation, file, id).
            risk_assessment: Upstream RiskAssessment (or duck-typed object
                     exposing overall_risk_classification, assessment_state,
                     confidence_score, confidence_classification, finding_id).

        Returns:
            Immutable PQCRecommendation conforming to the PQC Contract.
        """
        pass
