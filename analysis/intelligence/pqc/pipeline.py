"""
PQC Engine Pipeline for ECDAT Intelligence Layer.

High-level coordinator that accepts a CryptoFinding and its RiskAssessment,
delegates evaluation to a replaceable PQCMappingStrategy (defaulting to
OperationDrivenMappingStrategy), and produces canonical PQCRecommendation
contract objects.

Applies Dependency Inversion Principle (DIP), mirroring RiskEngine
(analysis/intelligence/risk/pipeline.py): coordinates via the
PQCMappingStrategy abstraction, supporting future replacement without
changing the public recommend() interface.
"""

from pathlib import Path
import sys
from typing import Any, Dict, Iterable, List, Optional, Union

# Ensure repository root is on sys.path for direct execution
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from analysis.intelligence.contracts.pqc_contract import PQCRecommendation
from analysis.intelligence.pqc.base import PQCMappingStrategy
from analysis.intelligence.pqc.strategies.operation_driven_mapping import (
    OperationDrivenMappingStrategy,
)


class PQCEngine:
    """
    High-level coordinator for producing PQC migration recommendations in ECDAT.
    """

    def __init__(self, strategy: Optional[PQCMappingStrategy] = None):
        """
        Initialize PQCEngine with a replaceable mapping strategy.

        Args:
            strategy: Optional PQCMappingStrategy implementation.
                      Defaults to OperationDrivenMappingStrategy (ECDAT_PQC_V1).
        """
        self.strategy: PQCMappingStrategy = strategy or OperationDrivenMappingStrategy()

    @property
    def strategy_name(self) -> str:
        """Return the active strategy identifier."""
        return self.strategy.strategy_name

    @property
    def model_version(self) -> str:
        """Return the active model version identifier."""
        return self.strategy.model_version

    def recommend(self, finding: Any, risk_assessment: Any) -> PQCRecommendation:
        """
        Produce a PQC migration recommendation for a single cryptographic finding.

        Args:
            finding: Discovered CryptoFinding (or duck-typed object).
            risk_assessment: Upstream RiskAssessment (or duck-typed object).

        Returns:
            Canonical PQCRecommendation.
        """
        return self.strategy.recommend(finding=finding, risk_assessment=risk_assessment)

    def recommend_batch(
        self,
        findings: Iterable[Any],
        risk_assessments: Union[Dict[str, Any], List[Any]],
    ) -> Dict[str, PQCRecommendation]:
        """
        Produce PQC migration recommendations for a collection of findings.

        Args:
            findings: Collection of CryptoFinding instances.
            risk_assessments: Dict mapping finding_id -> RiskAssessment, or a
                              list of RiskAssessment objects (indexed by their
                              own finding_id attribute).

        Returns:
            Dict mapping finding_id -> PQCRecommendation. Findings with no
            matching RiskAssessment are skipped (there is nothing to pass
            through without an upstream risk assessment).
        """
        risk_map: Dict[str, Any]
        if isinstance(risk_assessments, list):
            risk_map = {getattr(r, "finding_id", None): r for r in risk_assessments}
        else:
            risk_map = risk_assessments

        recommendations: Dict[str, PQCRecommendation] = {}
        for finding in findings:
            fid = getattr(finding, "id", None)
            if not fid or fid not in risk_map:
                continue
            recommendations[fid] = self.recommend(finding, risk_map[fid])

        return recommendations
