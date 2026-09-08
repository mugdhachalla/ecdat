"""
Strategy Interface for ECDAT Risk Engine.

Defines the replaceable RiskAssessmentStrategy abstraction.
Enforces SOLID principles (SRP, OCP, LSP, ISP, DIP):
The high-level RiskEngine coordinates via this abstraction, allowing seamless replacement
with future strategies (e.g. MLRiskStrategy, GraphRiskStrategy, or ECDAT_RISK_V2)
without modifying upstream Discovery, Evidence, or downstream PQC components.
"""

from abc import ABC, abstractmethod
from typing import Any, Optional

from analysis.intelligence.contracts.evidence_contract import ConfidenceResult
from analysis.intelligence.contracts.risk_contract import (
    RISK_MODEL_VERSION,
    RiskAssessment,
    RiskContext,
)


class RiskAssessmentStrategy(ABC):
    """
    Abstract strategy for evaluating cryptographic risk for a discovered finding.
    """

    @property
    @abstractmethod
    def strategy_name(self) -> str:
        """Return the unique identifier for this risk strategy."""
        pass

    @property
    @abstractmethod
    def model_version(self) -> str:
        """Return the bound model version identifier (e.g. 'ECDAT_RISK_V1')."""
        pass

    @abstractmethod
    def assess(
        self,
        finding: Any,
        confidence_result: ConfidenceResult,
        context: Optional[RiskContext] = None,
    ) -> RiskAssessment:
        """
        Assess risk for a cryptographic finding given its confidence result and organizational context.

        Args:
            finding: Discovered CryptoFinding (or duck-typed object).
            confidence_result: Upstream evidential fusion result from Confidence Engine.
            context: Optional organizational, temporal, and exposure context.

        Returns:
            Immutable RiskAssessment conforming to the Risk Contract.
        """
        pass

