"""
Internal Models for ECDAT Confidence Engine.

Defines rich, immutable assessment representations and internal polarity concepts
without altering the frozen shared contract.
"""

from dataclasses import dataclass
from enum import Enum
import json
from typing import Any, Dict, Optional, Tuple

from analysis.intelligence.contracts.evidence_contract import ConfidenceResult


class EvidencePolarity(str, Enum):
    """
    Internal polarity indicator for evidence items.
    
    Supports future contradictory or uncertain evidence without modifying
    the shared EvidenceItem contract.
    """
    SUPPORTS = "SUPPORTS"          # Supports hypothesis H (finding is genuinely applicable)
    CONTRADICTS = "CONTRADICTS"    # Supports hypothesis ¬H (finding is not applicable)
    UNKNOWN = "UNKNOWN"            # Unresolved evidential uncertainty Θ


@dataclass(frozen=True)
class InternalConfidenceAssessment:
    """
    Richer internal confidence assessment produced by fusion strategies.
    
    Preserves Dempster-Shafer evidential quantities (Belief, Plausibility,
    Uncertainty, Conflict) and seamlessly adapts to public ConfidenceResult.
    """
    finding_id: str
    confidence_score: float
    belief: float
    plausibility: float
    uncertainty: float
    conflict: float
    conflicted: bool
    classification: str
    supporting_evidence: Tuple[str, ...]
    explanation: str
    strategy_name: str

    def to_confidence_result(self) -> ConfidenceResult:
        """
        Adapt internal assessment to the public, frozen ConfidenceResult contract.
        """
        return ConfidenceResult(
            finding_id=self.finding_id,
            confidence_score=round(self.confidence_score, 4),
            classification=self.classification,
            supporting_evidence=self.supporting_evidence,
            explanation=self.explanation,
        )

    def to_dict(self) -> Dict[str, Any]:
        """Convert internal assessment to dictionary representation."""
        return {
            "finding_id": self.finding_id,
            "confidence_score": self.confidence_score,
            "belief": self.belief,
            "plausibility": self.plausibility,
            "uncertainty": self.uncertainty,
            "conflict": self.conflict,
            "conflicted": self.conflicted,
            "classification": self.classification,
            "supporting_evidence": list(self.supporting_evidence),
            "explanation": self.explanation,
            "strategy_name": self.strategy_name,
        }

    def to_json(self, indent: Optional[int] = None) -> str:
        """Serialize internal assessment to JSON string."""
        return json.dumps(self.to_dict(), indent=indent)

