"""
Confidence Pipeline for ECDAT Intelligence Layer.

High-level coordinator that accepts EvidenceResults, evaluates confidence via
a replaceable ConfidenceFusionStrategy, and outputs canonical ConfidenceResults.

Applies Dependency Inversion Principle (DIP):
Depends exclusively on the ConfidenceFusionStrategy abstraction.
"""

import json
from pathlib import Path
import sys
from typing import Dict, Iterable, List, Optional, Union

# Ensure repository root is on sys.path for direct execution
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from analysis.intelligence.contracts.evidence_contract import ConfidenceResult, EvidenceResult
from analysis.intelligence.confidence.base import ConfidenceFusionStrategy
from analysis.intelligence.confidence.configuration import ConfidenceConfig
from analysis.intelligence.confidence.models import InternalConfidenceAssessment
from analysis.intelligence.confidence.strategies.dempster_shafer import DempsterShaferStrategy
from analysis.intelligence.evidence.evidence_pipeline import EvidencePipeline


class ConfidencePipeline:
    """
    Coordinates evidence assessment through a replaceable fusion strategy.
    """

    def __init__(
        self,
        strategy: Optional[ConfidenceFusionStrategy] = None,
        config: Optional[ConfidenceConfig] = None,
    ):
        self.strategy: ConfidenceFusionStrategy = strategy or DempsterShaferStrategy()
        self.config: ConfidenceConfig = config or ConfidenceConfig.default()

    def assess_finding(self, evidence_result: EvidenceResult) -> ConfidenceResult:
        """
        Assess confidence for a single EvidenceResult and return canonical ConfidenceResult.
        """
        assessment = self.strategy.assess(evidence_result, config=self.config)
        return assessment.to_confidence_result()

    def assess_finding_internal(self, evidence_result: EvidenceResult) -> InternalConfidenceAssessment:
        """
        Assess confidence for a single EvidenceResult and return rich internal assessment.
        """
        return self.strategy.assess(evidence_result, config=self.config)

    def process_evidence_results(
        self,
        evidence_results: Union[Dict[str, EvidenceResult], List[EvidenceResult]],
    ) -> Dict[str, ConfidenceResult]:
        """
        Process a collection of EvidenceResults and return a mapping of finding_id -> ConfidenceResult.
        """
        results_map: Dict[str, EvidenceResult]
        if isinstance(evidence_results, list):
            results_map = {res.finding_id: res for res in evidence_results}
        else:
            results_map = evidence_results

        confidence_map: Dict[str, ConfidenceResult] = {}
        for finding_id, ev_res in results_map.items():
            confidence_map[finding_id] = self.assess_finding(ev_res)

        return confidence_map

    def evaluate_repository(
        self,
        repo_path: Union[Path, str],
    ) -> Dict[str, ConfidenceResult]:
        """
        Convenience pipeline: executes Discovery -> Evidence -> Confidence on a repository path.
        """
        root = Path(repo_path).resolve()
        evidence_pipeline = EvidencePipeline()
        evidence_results = evidence_pipeline.collect_for_repository(root)
        return self.process_evidence_results(evidence_results)


def main():
    """CLI entrypoint for Confidence Pipeline."""
    if len(sys.argv) < 2:
        print(f"Usage: python3 {sys.argv[0]} <repository_path>", file=sys.stderr)
        sys.exit(1)

    repo_path = sys.argv[1]
    pipeline = ConfidencePipeline()

    try:
        results = pipeline.evaluate_repository(repo_path)
        output_dicts = [res.to_dict() for res in results.values()]
        print(json.dumps(output_dicts, indent=2))
        sys.exit(0)
    except Exception as e:
        print(f"Error executing confidence pipeline: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()

