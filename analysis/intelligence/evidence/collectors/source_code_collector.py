"""
Source Code Evidence Collector for ECDAT Evidence Layer.

Converts established discovery findings into canonical SOURCE_CODE EvidenceItems.
Strictly reports factual observations without speculating about internal AST mechanics.
"""

from pathlib import Path
from typing import Any, Dict, List, Optional

from analysis.intelligence.contracts.evidence_contract import EvidenceItem, EvidenceSource
from analysis.intelligence.evidence.collectors.base import BaseEvidenceCollector
from analysis.normalization.findings import CryptoFinding


class SourceCodeEvidenceCollector(BaseEvidenceCollector):
    """
    Collects empirical source code evidence from a CryptoFinding.
    """

    @property
    def name(self) -> str:
        return "SourceCodeEvidenceCollector"

    @property
    def supported_source(self) -> EvidenceSource:
        return EvidenceSource.SOURCE_CODE

    def collect(
        self,
        finding: CryptoFinding,
        repo_path: Path,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[EvidenceItem]:
        """
        Convert established CryptoFinding into a SOURCE_CODE EvidenceItem.
        """
        variant_str = f" {finding.variant}" if finding.variant else ""
        description = (
            f"{finding.algorithm}{variant_str} {finding.operation} operation "
            f"identified by static source analysis in {finding.file}:{finding.line}."
        )
        location = f"{finding.file}:{finding.line}"

        item = EvidenceItem(
            source=self.supported_source.value,
            type="STATIC_CODE",
            description=description,
            location=location,
            strength="STRONG",
        )
        return [item]

