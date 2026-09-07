"""
Base Evidence Collector Interface for ECDAT Evidence Layer.

Applies SOLID principles (SRP, OCP, LSP, ISP, DIP):
Each collector is specialized for a single evidence category (e.g. SOURCE_CODE, CONFIGURATION, DEPENDENCY)
and produces canonical, immutable EvidenceItem objects.
"""

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Dict, List, Optional

from analysis.intelligence.contracts.evidence_contract import EvidenceItem, EvidenceSource
from analysis.normalization.findings import CryptoFinding


class BaseEvidenceCollector(ABC):
    """Abstract base class for all empirical evidence collectors."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Return the unique identifier for this collector."""
        pass

    @property
    @abstractmethod
    def supported_source(self) -> EvidenceSource:
        """Return the canonical EvidenceSource category produced by this collector."""
        pass

    @abstractmethod
    def collect(
        self,
        finding: CryptoFinding,
        repo_path: Path,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[EvidenceItem]:
        """
        Collect empirical evidence items supporting the given CryptoFinding.
        
        Args:
            finding: The discovered cryptographic finding.
            repo_path: Absolute Path to the repository root.
            context: Optional pre-parsed repository context (e.g. parsed config or dependencies).
            
        Returns:
            List of EvidenceItem instances.
        """
        pass

