"""
Strategy Interface for ECDAT Migration Guidance Engine.

Defines the replaceable MigrationGuidanceStrategy abstraction.
Enforces SOLID principles (SRP, OCP, LSP, ISP, DIP), mirroring the same
strategy-pattern interface used by Confidence, Risk, and PQC engines.
"""

from abc import ABC, abstractmethod
from typing import Any, Optional

from analysis.intelligence.migration.models import (
    MIGRATION_MODEL_VERSION,
    MigrationGuidance,
)


class MigrationGuidanceStrategy(ABC):
    """
    Abstract strategy for producing actionable migration guidance from a
    cryptographic finding and its upstream intelligence assessments.
    """

    @property
    @abstractmethod
    def strategy_name(self) -> str:
        """Return the unique identifier for this migration guidance strategy."""
        pass

    @property
    @abstractmethod
    def model_version(self) -> str:
        """Return the bound model version identifier (e.g. 'ECDAT_MIGRATION_V1')."""
        pass

    @abstractmethod
    def generate_guidance(
        self,
        finding: Any,
        confidence: Any,
        risk_assessment: Any,
        pqc_recommendation: Any,
        runtime_status: Optional[Any] = None,
    ) -> MigrationGuidance:
        """
        Produce deterministic migration guidance for a cryptographic finding.

        Args:
            finding: Discovered CryptoFinding (or duck-typed equivalent).
            confidence: Upstream ConfidenceResult (or duck-typed equivalent).
            risk_assessment: Upstream RiskAssessment (or duck-typed equivalent).
            pqc_recommendation: Upstream PQCRecommendation (or duck-typed equivalent).
            runtime_status: Optional runtime status string, enum, or RuntimeComparisonResult.

        Returns:
            Immutable MigrationGuidance conforming to ECDAT_MIGRATION_V1.
        """
        pass

