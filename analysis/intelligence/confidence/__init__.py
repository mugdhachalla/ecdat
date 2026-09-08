"""
ECDAT Confidence Engine Package.

Provides replaceable evidence fusion strategies, classification, and pipeline orchestration.
"""

from analysis.intelligence.confidence.base import ConfidenceFusionStrategy
from analysis.intelligence.confidence.configuration import ConfidenceConfig
from analysis.intelligence.confidence.models import EvidencePolarity, InternalConfidenceAssessment
from analysis.intelligence.confidence.classification import classify_score
from analysis.intelligence.confidence.explanation import generate_explanation
from analysis.intelligence.confidence.pipeline import ConfidencePipeline
from analysis.intelligence.confidence.strategies.dempster_shafer import (
    DempsterShaferStrategy,
    MassFunction,
    FOCAL_H,
    FOCAL_NOT_H,
    FOCAL_THETA,
)

__all__ = [
    "ConfidenceFusionStrategy",
    "ConfidenceConfig",
    "EvidencePolarity",
    "InternalConfidenceAssessment",
    "classify_score",
    "generate_explanation",
    "ConfidencePipeline",
    "DempsterShaferStrategy",
    "MassFunction",
    "FOCAL_H",
    "FOCAL_NOT_H",
    "FOCAL_THETA",
]

