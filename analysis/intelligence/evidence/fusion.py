"""
Evidence Fusion Engine for ECDAT Evidence Layer.

Aggregates empirical evidence across multiple collectors, performs deterministic
deduplication, preserves evidence source independence, and constructs canonical,
immutable EvidenceResult objects.
"""

from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from analysis.intelligence.contracts.evidence_contract import EvidenceItem, EvidenceResult
from analysis.intelligence.evidence.collectors.base import BaseEvidenceCollector
from analysis.intelligence.evidence.collectors.source_code_collector import SourceCodeEvidenceCollector
from analysis.intelligence.evidence.collectors.configuration_collector import ConfigurationEvidenceCollector
from analysis.intelligence.evidence.collectors.dependency_collector import DependencyEvidenceCollector
from analysis.normalization.findings import CryptoFinding


class EvidenceFusion:
    """
    Coordinates evidence collection and fusion for cryptographic findings.
    """

    def __init__(self, collectors: Optional[List[BaseEvidenceCollector]] = None):
        self.collectors: List[BaseEvidenceCollector] = collectors or [
            SourceCodeEvidenceCollector(),
            ConfigurationEvidenceCollector(),
            DependencyEvidenceCollector(),
        ]

    def fuse_for_finding(
        self,
        finding: CryptoFinding,
        repo_path: Path,
        context: Optional[Dict[str, Any]] = None,
    ) -> EvidenceResult:
        """
        Collect and fuse evidence for a single CryptoFinding.
        
        Args:
            finding: Discovered cryptographic finding.
            repo_path: Absolute Path to the repository root.
            context: Optional shared context (e.g. parsed configuration cache).
            
        Returns:
            Canonical, immutable EvidenceResult instance.
        """
        raw_items: List[EvidenceItem] = []

        for collector in self.collectors:
            try:
                items = collector.collect(finding, repo_path, context=context)
                raw_items.extend(items)
            except Exception:
                # Collectors must degrade gracefully
                continue

        # Deterministic deduplication
        deduped = self._deduplicate_items(raw_items)

        # Deterministic sorting
        deduped.sort(key=lambda item: (item.source, item.location, item.type, item.description))

        return EvidenceResult(
            finding_id=finding.id,
            evidence_items=tuple(deduped),
        )

    def _deduplicate_items(self, items: List[EvidenceItem]) -> List[EvidenceItem]:
        """
        Deduplicate evidence items deterministically.
        Preserves first-seen order of genuinely distinct observations.
        """
        seen: Set[Tuple[str, str, str, str]] = set()
        unique_items: List[EvidenceItem] = []

        for item in items:
            key = (item.source, item.type, item.location, item.description)
            if key not in seen:
                seen.add(key)
                unique_items.append(item)

        return unique_items

