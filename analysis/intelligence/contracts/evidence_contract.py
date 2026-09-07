"""
Shared Contract between Evidence Layer and Confidence Engine for ECDAT.

Defines the canonical, immutable data structures exchanged between:
1. Evidence Layer  -> EvidenceResult
2. Confidence Engine -> ConfidenceResult

Responsibilities:
- Evidence Layer describes WHAT observations exist (EvidenceResult).
- Confidence Engine determines HOW STRONGLY those observations support the finding (ConfidenceResult).
- Evidence must NOT contain confidence scores.
- Confidence must NOT invent evidence.
"""

from dataclasses import dataclass, field
from enum import Enum
import json
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple


class EvidenceSource(str, Enum):
    """
    Allowed evidence source categories for ECDAT.
    
    A source must only be reported if it was actually observed/analyzed.
    Never fabricate sources that were not executed or analyzed.
    """
    SOURCE_CODE = "SOURCE_CODE"
    CONFIGURATION = "CONFIGURATION"
    DEPENDENCY = "DEPENDENCY"
    CERTIFICATE = "CERTIFICATE"
    RUNTIME = "RUNTIME"


ALLOWED_EVIDENCE_SOURCES: Set[str] = frozenset(s.value for s in EvidenceSource)


class ConfidenceClassification(str, Enum):
    """
    Qualitative confidence classifications produced by the Confidence Engine.
    
    The numerical confidence_score is mapped to these classifications
    by the Confidence Engine's evaluation model.
    """
    CONFIRMED = "CONFIRMED"
    PROBABLE = "PROBABLE"
    POSSIBLE = "POSSIBLE"
    UNKNOWN = "UNKNOWN"


ALLOWED_CONFIDENCE_CLASSIFICATIONS: Set[str] = frozenset(c.value for c in ConfidenceClassification)


@dataclass(frozen=True)
class EvidenceItem:
    """
    A single piece of cryptographic evidence discovered by an analysis source.
    
    Immutable contract object.
    
    Attributes:
        source: Evidence source category (must be in ALLOWED_EVIDENCE_SOURCES).
        type: Kind of observation (e.g. STATIC_CODE, CONFIG_SETTING, DEPENDENCY_REFERENCE,
              CERTIFICATE_PROPERTY, RUNTIME_OBSERVATION).
        description: Human-readable explanation of what was observed.
        location: Where the evidence came from (e.g. auth/auth.py:29, config/security.conf).
        strength: Strength of THIS individual item (e.g. STRONG, MEDIUM, WEAK).
                  MUST NOT represent the overall finding confidence.
    """
    source: str
    type: str
    description: str
    location: str
    strength: str

    def __post_init__(self):
        source_val = str(self.source).strip().upper()
        if source_val not in ALLOWED_EVIDENCE_SOURCES:
            raise ValueError(
                f"Invalid evidence source '{self.source}'. "
                f"Must be one of: {sorted(ALLOWED_EVIDENCE_SOURCES)}"
            )
        # Normalize source to uppercase canonical string
        object.__setattr__(self, "source", source_val)

        if not self.type or not str(self.type).strip():
            raise ValueError("EvidenceItem.type must be a non-empty string.")
        if not self.description or not str(self.description).strip():
            raise ValueError("EvidenceItem.description must be a non-empty string.")
        if not self.location or not str(self.location).strip():
            raise ValueError("EvidenceItem.location must be a non-empty string.")
        if not self.strength or not str(self.strength).strip():
            raise ValueError("EvidenceItem.strength must be a non-empty string.")

    def to_dict(self) -> Dict[str, Any]:
        """Serialize EvidenceItem to a JSON-friendly dictionary."""
        return {
            "source": self.source,
            "type": self.type,
            "description": self.description,
            "location": self.location,
            "strength": self.strength,
        }

    def to_json(self, indent: Optional[int] = None) -> str:
        """Serialize EvidenceItem to a JSON string."""
        return json.dumps(self.to_dict(), indent=indent)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "EvidenceItem":
        """Construct an EvidenceItem from a dictionary."""
        return cls(
            source=data["source"],
            type=data["type"],
            description=data["description"],
            location=data["location"],
            strength=data["strength"],
        )

    @classmethod
    def from_json(cls, json_str: str) -> "EvidenceItem":
        """Construct an EvidenceItem from a JSON string."""
        return cls.from_dict(json.loads(json_str))


@dataclass(frozen=True)
class EvidenceResult:
    """
    Aggregated evidence supporting a specific cryptographic finding.
    
    Produced by the Evidence Layer and consumed by the Confidence Engine.
    Loosely coupled: references CryptoFinding only via finding_id.
    
    Attributes:
        finding_id: Identifier matching CryptoFinding.id.
        evidence_items: Immutable sequence of EvidenceItem instances.
    """
    finding_id: str
    evidence_items: Tuple[EvidenceItem, ...] = ()

    def __post_init__(self):
        if not self.finding_id or not str(self.finding_id).strip():
            raise ValueError("EvidenceResult.finding_id must be a non-empty string.")

        # Ensure evidence_items is converted to an immutable tuple
        if not isinstance(self.evidence_items, tuple):
            object.__setattr__(self, "evidence_items", tuple(self.evidence_items))

        for idx, item in enumerate(self.evidence_items):
            if not isinstance(item, EvidenceItem):
                raise TypeError(
                    f"EvidenceResult.evidence_items[{idx}] must be an EvidenceItem instance, "
                    f"got {type(item).__name__}"
                )

    def to_dict(self) -> Dict[str, Any]:
        """Serialize EvidenceResult to a JSON-friendly dictionary."""
        return {
            "finding_id": self.finding_id,
            "evidence_items": [item.to_dict() for item in self.evidence_items],
        }

    def to_json(self, indent: Optional[int] = None) -> str:
        """Serialize EvidenceResult to a JSON string."""
        return json.dumps(self.to_dict(), indent=indent)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "EvidenceResult":
        """Construct an EvidenceResult from a dictionary."""
        items = tuple(EvidenceItem.from_dict(item) for item in data.get("evidence_items", []))
        return cls(
            finding_id=data["finding_id"],
            evidence_items=items,
        )

    @classmethod
    def from_json(cls, json_str: str) -> "EvidenceResult":
        """Construct an EvidenceResult from a JSON string."""
        return cls.from_dict(json.loads(json_str))


@dataclass(frozen=True)
class ConfidenceResult:
    """
    Confidence assessment produced by the Confidence Engine for a cryptographic finding.
    
    Attributes:
        finding_id: Identifier matching CryptoFinding.id and EvidenceResult.finding_id.
        confidence_score: Normalized numerical score between 0.0 and 1.0 (inclusive).
        classification: Qualitative category (CONFIRMED, PROBABLE, POSSIBLE, UNKNOWN).
        supporting_evidence: Distinct evidence sources that corroborated this finding.
        explanation: Human-readable justification of how the score and classification were derived.
    """
    finding_id: str
    confidence_score: float
    classification: str
    supporting_evidence: Tuple[str, ...]
    explanation: str

    def __post_init__(self):
        if not self.finding_id or not str(self.finding_id).strip():
            raise ValueError("ConfidenceResult.finding_id must be a non-empty string.")

        try:
            score = float(self.confidence_score)
        except (ValueError, TypeError):
            raise TypeError("ConfidenceResult.confidence_score must be a float or numeric value.")

        if score < 0.0 or score > 1.0:
            raise ValueError(
                f"ConfidenceResult.confidence_score must be between 0.0 and 1.0 (inclusive), got {score}"
            )
        object.__setattr__(self, "confidence_score", score)

        class_val = str(self.classification).strip().upper()
        if class_val not in ALLOWED_CONFIDENCE_CLASSIFICATIONS:
            raise ValueError(
                f"Invalid classification '{self.classification}'. "
                f"Must be one of: {sorted(ALLOWED_CONFIDENCE_CLASSIFICATIONS)}"
            )
        object.__setattr__(self, "classification", class_val)

        # Ensure supporting_evidence is an immutable tuple of strings
        if not isinstance(self.supporting_evidence, tuple):
            object.__setattr__(self, "supporting_evidence", tuple(str(s).strip().upper() for s in self.supporting_evidence))

        for s in self.supporting_evidence:
            if s not in ALLOWED_EVIDENCE_SOURCES:
                raise ValueError(
                    f"Invalid supporting evidence source '{s}'. "
                    f"Must be one of: {sorted(ALLOWED_EVIDENCE_SOURCES)}"
                )

        if not self.explanation or not str(self.explanation).strip():
            raise ValueError("ConfidenceResult.explanation must be a non-empty string.")

    def to_dict(self) -> Dict[str, Any]:
        """Serialize ConfidenceResult to a JSON-friendly dictionary."""
        return {
            "finding_id": self.finding_id,
            "confidence_score": self.confidence_score,
            "classification": self.classification,
            "supporting_evidence": list(self.supporting_evidence),
            "explanation": self.explanation,
        }

    def to_json(self, indent: Optional[int] = None) -> str:
        """Serialize ConfidenceResult to a JSON string."""
        return json.dumps(self.to_dict(), indent=indent)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ConfidenceResult":
        """Construct a ConfidenceResult from a dictionary."""
        return cls(
            finding_id=data["finding_id"],
            confidence_score=float(data["confidence_score"]),
            classification=data["classification"],
            supporting_evidence=tuple(data.get("supporting_evidence", ())),
            explanation=data["explanation"],
        )

    @classmethod
    def from_json(cls, json_str: str) -> "ConfidenceResult":
        """Construct a ConfidenceResult from a JSON string."""
        return cls.from_dict(json.loads(json_str))
