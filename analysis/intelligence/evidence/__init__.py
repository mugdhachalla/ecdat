"""
ECDAT Evidence Layer Package.

Provides empirical evidence collection, collectors, fusion, and pipeline execution.
"""

from analysis.intelligence.evidence.collectors import (
    BaseEvidenceCollector,
    SourceCodeEvidenceCollector,
    ConfigurationEvidenceCollector,
    DependencyEvidenceCollector,
)
from analysis.intelligence.evidence.fusion import EvidenceFusion
from analysis.intelligence.evidence.evidence_pipeline import EvidencePipeline

__all__ = [
    "BaseEvidenceCollector",
    "SourceCodeEvidenceCollector",
    "ConfigurationEvidenceCollector",
    "DependencyEvidenceCollector",
    "EvidenceFusion",
    "EvidencePipeline",
]

