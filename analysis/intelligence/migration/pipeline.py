"""
Migration Guidance Engine Pipeline for ECDAT Intelligence Layer.

High-level coordinator that coordinates CryptoFinding, ConfidenceResult,
RiskAssessment, PQCRecommendation, and optional runtime status to produce
canonical MigrationGuidance contract objects.

Applies Dependency Inversion Principle (DIP), mirroring RiskEngine and PQCEngine.
"""

from typing import Any, Dict, Iterable, List, Optional, Union

from analysis.intelligence.migration.base import MigrationGuidanceStrategy
from analysis.intelligence.migration.guidance import DeterministicMigrationStrategy
from analysis.intelligence.migration.models import MigrationGuidance


class MigrationPipeline:
    """
    High-level coordinator for producing actionable migration guidance in ECDAT.
    """

    def __init__(self, strategy: Optional[MigrationGuidanceStrategy] = None):
        """
        Initialize MigrationPipeline with an injectable strategy.

        Args:
            strategy: Optional MigrationGuidanceStrategy implementation.
                      Defaults to DeterministicMigrationStrategy (ECDAT_MIGRATION_V1).
        """
        self.strategy: MigrationGuidanceStrategy = strategy or DeterministicMigrationStrategy()

    @property
    def strategy_name(self) -> str:
        """Return the active strategy identifier."""
        return self.strategy.strategy_name

    @property
    def model_version(self) -> str:
        """Return the active model version identifier."""
        return self.strategy.model_version

    def generate_guidance(
        self,
        finding: Any,
        confidence: Any,
        risk_assessment: Any,
        pqc_recommendation: Any,
        runtime_status: Optional[Any] = None,
    ) -> MigrationGuidance:
        """
        Produce migration guidance for a single cryptographic finding.

        Args:
            finding: Discovered CryptoFinding (or duck-typed equivalent).
            confidence: Upstream ConfidenceResult (or duck-typed equivalent).
            risk_assessment: Upstream RiskAssessment (or duck-typed equivalent).
            pqc_recommendation: Upstream PQCRecommendation (or duck-typed equivalent).
            runtime_status: Optional runtime status string, enum, or RuntimeComparisonResult.

        Returns:
            Canonical MigrationGuidance.
        """
        return self.strategy.generate_guidance(
            finding=finding,
            confidence=confidence,
            risk_assessment=risk_assessment,
            pqc_recommendation=pqc_recommendation,
            runtime_status=runtime_status,
        )

    def generate_batch(
        self,
        findings: Iterable[Any],
        confidences: Union[Dict[str, Any], List[Any]],
        risk_assessments: Union[Dict[str, Any], List[Any]],
        pqc_recommendations: Union[Dict[str, Any], List[Any]],
        runtime_statuses: Optional[Union[Dict[str, Any], List[Any]]] = None,
    ) -> Dict[str, MigrationGuidance]:
        """
        Produce migration guidance for a collection of findings.

        Args:
            findings: Collection of CryptoFinding instances.
            confidences: Dict mapping finding_id -> ConfidenceResult, or List.
            risk_assessments: Dict mapping finding_id -> RiskAssessment, or List.
            pqc_recommendations: Dict mapping finding_id -> PQCRecommendation, or List.
            runtime_statuses: Optional Dict mapping finding_id -> runtime status, or List.

        Returns:
            Dict mapping finding_id -> MigrationGuidance.
        """
        conf_map: Dict[str, Any]
        if isinstance(confidences, list):
            conf_map = {getattr(c, "finding_id", None): c for c in confidences}
        else:
            conf_map = confidences

        risk_map: Dict[str, Any]
        if isinstance(risk_assessments, list):
            risk_map = {getattr(r, "finding_id", None): r for r in risk_assessments}
        else:
            risk_map = risk_assessments

        pqc_map: Dict[str, Any]
        if isinstance(pqc_recommendations, list):
            pqc_map = {getattr(p, "finding_id", None): p for p in pqc_recommendations}
        else:
            pqc_map = pqc_recommendations

        rt_map: Dict[str, Any] = {}
        if runtime_statuses is not None:
            if isinstance(runtime_statuses, list):
                rt_map = {getattr(rt, "finding_id", None): rt for rt in runtime_statuses}
            else:
                rt_map = runtime_statuses

        guidance_results: Dict[str, MigrationGuidance] = {}
        for finding in findings:
            fid = getattr(finding, "id", None)
            if not fid:
                continue

            conf = conf_map.get(fid)
            risk = risk_map.get(fid)
            pqc = pqc_map.get(fid)

            # Skip findings that do not have upstream PQC recommendations
            if not pqc:
                continue

            rt_status = rt_map.get(fid)
            guidance_results[fid] = self.generate_guidance(
                finding=finding,
                confidence=conf,
                risk_assessment=risk,
                pqc_recommendation=pqc,
                runtime_status=rt_status,
            )

        return guidance_results

