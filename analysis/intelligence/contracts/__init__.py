"""
ECDAT Intelligence Contracts Package.

Exposes shared, immutable contract objects and enums between Evidence and Confidence layers.
"""

from analysis.intelligence.contracts.evidence_contract import (
    EvidenceSource,
    ALLOWED_EVIDENCE_SOURCES,
    ConfidenceClassification,
    ALLOWED_CONFIDENCE_CLASSIFICATIONS,
    EvidenceItem,
    EvidenceResult,
    ConfidenceResult,
)

__all__ = [
    "EvidenceSource",
    "ALLOWED_EVIDENCE_SOURCES",
    "ConfidenceClassification",
    "ALLOWED_CONFIDENCE_CLASSIFICATIONS",
    "EvidenceItem",
    "EvidenceResult",
    "ConfidenceResult",
]

