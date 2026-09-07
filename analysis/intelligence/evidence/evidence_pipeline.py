"""
Evidence Pipeline for ECDAT Evidence Layer.

High-level coordinator that accepts CryptoFinding collections,
runs evidence fusion across registered collectors, and produces EvidenceResults.
Uses lightweight in-memory caching for manifest and configuration parsing.
"""

import json
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional, Union

# Ensure repository root is on sys.path for direct CLI execution
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from analysis.discovery.repository_scanner import RepositoryScanner
from analysis.intelligence.contracts.evidence_contract import EvidenceResult
from analysis.intelligence.evidence.fusion import EvidenceFusion
from analysis.normalization.findings import CryptoFinding


class EvidencePipeline:
    """
    Coordinates end-to-end evidence collection for batches of CryptoFinding objects.
    """

    def __init__(self, fusion: Optional[EvidenceFusion] = None):
        self.fusion: EvidenceFusion = fusion or EvidenceFusion()

    def process_findings(
        self,
        findings: List[CryptoFinding],
        repo_path: Union[Path, str],
    ) -> Dict[str, EvidenceResult]:
        """
        Process a list of CryptoFindings and produce a mapping of finding_id -> EvidenceResult.
        
        Args:
            findings: List of discovered CryptoFinding objects.
            repo_path: Path to the root of the local repository.
            
        Returns:
            Dictionary mapping finding_id to canonical EvidenceResult.
        """
        root = Path(repo_path).resolve()
        # In-memory shared context for this execution run (parsed once)
        context: Dict[str, Any] = {}

        results: Dict[str, EvidenceResult] = {}
        for finding in findings:
            result = self.fusion.fuse_for_finding(
                finding=finding,
                repo_path=root,
                context=context,
            )
            results[finding.id] = result

        return results

    def collect_for_repository(
        self,
        repo_path: Union[Path, str],
    ) -> Dict[str, EvidenceResult]:
        """
        Convenience method: runs Discovery on repository, then collects Evidence.
        """
        root = Path(repo_path).resolve()
        discovery_scanner = RepositoryScanner()
        findings = discovery_scanner.scan_repository(root)
        return self.process_findings(findings, root)


def main():
    """CLI entrypoint for Evidence Pipeline."""
    if len(sys.argv) < 2:
        print(f"Usage: python3 {sys.argv[0]} <repository_path>", file=sys.stderr)
        sys.exit(1)

    repo_path = sys.argv[1]
    pipeline = EvidencePipeline()

    try:
        results = pipeline.collect_for_repository(repo_path)
        output_dicts = [res.to_dict() for res in results.values()]
        print(json.dumps(output_dicts, indent=2))
        sys.exit(0)
    except Exception as e:
        print(f"Error executing evidence pipeline: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()

