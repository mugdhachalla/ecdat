"""
ECDAT Evidence Collectors Package.

Exports base and concrete evidence collectors for source code, configuration, and dependencies.
"""

from analysis.intelligence.evidence.collectors.base import BaseEvidenceCollector
from analysis.intelligence.evidence.collectors.source_code_collector import SourceCodeEvidenceCollector
from analysis.intelligence.evidence.collectors.configuration_collector import ConfigurationEvidenceCollector
from analysis.intelligence.evidence.collectors.dependency_collector import DependencyEvidenceCollector

__all__ = [
    "BaseEvidenceCollector",
    "SourceCodeEvidenceCollector",
    "ConfigurationEvidenceCollector",
    "DependencyEvidenceCollector",
]

