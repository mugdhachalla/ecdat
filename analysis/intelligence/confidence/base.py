"""
Strategy Interface for ECDAT Confidence Fusion.

Defines the replaceable ConfidenceFusionStrategy abstraction.
Enforces SOLID principles (SRP, OCP, LSP, ISP, DIP):
The pipeline depends on this abstraction, enabling seamless replacement with future
Bayesian, Machine Learning, or Weighted strategies without modifying pipeline coordination.
"""

from abc import ABC, abstractmethod
from typing import Optional

from analysis.intelligence.contracts.evidence_contract import EvidenceResult
from analysis.intelligence.confidence.configuration import ConfidenceConfig
from analysis.intelligence.confidence.models import InternalConfidenceAssessment


class ConfidenceFusionStrategy(ABC):
    """
    Abstract strategy for fusing evidence and evaluating cryptographic finding confidence.
    """

    @property
    @abstractmethod
    def strategy_name(self) -> str:
        """Return the unique identifier for this fusion strategy."""
        pass

    @abstractmethod
    def assess(
        self,
        evidence_result: EvidenceResult,
        config: Optional[ConfidenceConfig] = None,
    ) -> InternalConfidenceAssessment:
        """
        Assess confidence for an EvidenceResult.
        
        Args:
            evidence_result: Aggregated evidence for a single CryptoFinding.
            config: Optional configuration overriding default parameters.
            
        Returns:
            InternalConfidenceAssessment instance containing belief metrics and classification.
        """
        pass

