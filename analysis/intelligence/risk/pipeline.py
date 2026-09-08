"""
Risk Engine Pipeline for ECDAT Intelligence Layer.

High-level coordinator that accepts CryptoFinding, ConfidenceResult, and RiskContext,
delegates evaluation to a replaceable RiskAssessmentStrategy (defaulting to DeterministicRiskStrategy),
and produces canonical RiskAssessment contract objects.

Applies Dependency Inversion Principle (DIP):
Coordinates via the RiskAssessmentStrategy abstraction, supporting future replacement with
MLRiskStrategy or ECDAT_RISK_V2 without changing the public assess interface.
"""

from pathlib import Path
import sys
from typing import Any, Dict, Iterable, List, Optional, Union

# Ensure repository root is on sys.path for direct execution
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from analysis.intelligence.contracts.evidence_contract import ConfidenceResult
from analysis.intelligence.contracts.risk_contract import (
    RiskAssessment,
    RiskContext,
)
from analysis.intelligence.risk.base import RiskAssessmentStrategy
from analysis.intelligence.risk.strategies.deterministic import DeterministicRiskStrategy


class RiskEngine:
    """
    High-level coordinator for evaluating cryptographic risk in ECDAT.
    """

    def __init__(self, strategy: Optional[RiskAssessmentStrategy] = None):
        """
        Initialize RiskEngine with a replaceable assessment strategy.

        Args:
            strategy: Optional RiskAssessmentStrategy implementation.
                      Defaults to DeterministicRiskStrategy (ECDAT_RISK_V1).
        """
        self.strategy: RiskAssessmentStrategy = strategy or DeterministicRiskStrategy()

    @property
    def strategy_name(self) -> str:
        """Return the active strategy identifier."""
        return self.strategy.strategy_name

    @property
    def model_version(self) -> str:
        """Return the active model version identifier."""
        return self.strategy.model_version

    def assess(
        self,
        finding: Any,
        confidence_result: ConfidenceResult,
        context: Optional[RiskContext] = None,
    ) -> RiskAssessment:
        """
        Assess risk for a single cryptographic finding.

        Args:
            finding: Discovered CryptoFinding (or duck-typed object).
            confidence_result: Upstream evidential fusion result.
            context: Optional organizational RiskContext.

        Returns:
            Canonical RiskAssessment.
        """
        return self.strategy.assess(
            finding=finding,
            confidence_result=confidence_result,
            context=context,
        )

    def assess_batch(
        self,
        findings: Iterable[Any],
        confidence_results: Union[Dict[str, ConfidenceResult], List[ConfidenceResult]],
        contexts: Optional[Dict[str, RiskContext]] = None,
        default_context: Optional[RiskContext] = None,
    ) -> Dict[str, RiskAssessment]:
        """
        Assess risk for a collection of findings.

        Args:
            findings: Collection of CryptoFinding instances.
            confidence_results: Dict mapping finding_id -> ConfidenceResult or list of ConfidenceResults.
            contexts: Optional mapping of finding_id -> RiskContext.
            default_context: Context applied if finding_id is not in contexts.

        Returns:
            Dict mapping finding_id -> RiskAssessment.
        """
        conf_map: Dict[str, ConfidenceResult]
        if isinstance(confidence_results, list):
            conf_map = {res.finding_id: res for res in confidence_results}
        else:
            conf_map = confidence_results

        ctx_map: Dict[str, RiskContext] = contexts or {}
        fallback_ctx = default_context or RiskContext()

        assessments: Dict[str, RiskAssessment] = {}
        for finding in findings:
            fid = getattr(finding, "id", None)
            if not fid:
                continue

            conf_res = conf_map.get(fid)
            if conf_res is None:
                # If no confidence result provided, create an uncorroborated placeholder
                conf_res = ConfidenceResult(
                    finding_id=fid,
                    confidence_score=0.0,
                    classification="UNKNOWN",
                    supporting_evidence=(),
                    explanation="No upstream evidential fusion result available.",
                )

            ctx = ctx_map.get(fid, fallback_ctx)
            assessments[fid] = self.assess(
                finding=finding,
                confidence_result=conf_res,
                context=ctx,
            )

        return assessments

