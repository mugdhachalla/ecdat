"""
Default ComparisonStrategy: compares static CryptoFindings against
RuntimeObservations, producing one of the five ComparisonOutcomes per
finding/observation. Never treats "not observed" as "unused" -- see
ComparisonOutcome in the runtime contract for what each outcome means.
"""

from datetime import datetime, timezone
from typing import Optional, Sequence

from analysis.normalization.findings import CryptoFinding
from analysis.intelligence.contracts.runtime_contract import (
    ComparisonOutcome,
    ComparisonReport,
    RuntimeComparisonResult,
    RuntimeObservation,
)
from analysis.intelligence.runtime.base import ComparisonStrategy
from analysis.intelligence.runtime.policies.observability_policy import RuntimeObservabilityPolicy


def _default_iso_clock() -> str:
    return datetime.now(timezone.utc).isoformat()


class ComparisonEngine(ComparisonStrategy):
    """Table-driven scope check (RuntimeObservabilityPolicy) + algorithm-token matching."""

    def __init__(self, policy: Optional[RuntimeObservabilityPolicy] = None, clock=_default_iso_clock):
        self._policy = policy or RuntimeObservabilityPolicy()
        self._clock = clock

    def compare(
        self,
        findings: Sequence[CryptoFinding],
        observations: Sequence[RuntimeObservation],
        repository: str = "unspecified-repository",
        snapshot_id: Optional[str] = None,
    ) -> ComparisonReport:
        results = []
        results.extend(self._compare_findings(findings, observations))
        results.extend(self._find_unmapped_observations(findings, observations))

        return ComparisonReport(
            repository=repository,
            snapshot_id=snapshot_id,
            results=tuple(results),
            generated_at=self._clock(),
        )

    def _compare_findings(self, findings, observations):
        for finding in findings:
            if not self._policy.is_in_scope(finding.algorithm, finding.operation, finding.purpose):
                yield RuntimeComparisonResult(
                    finding_id=finding.id,
                    observation_id=None,
                    outcome=ComparisonOutcome.OUT_OF_RUNTIME_SCOPE.value,
                    explanation=(
                        f"{finding.algorithm} {finding.operation} for {finding.purpose} is not the kind "
                        f"of thing a TLS-handshake-metadata observer could ever see."
                    ),
                )
                continue

            if not observations:
                yield RuntimeComparisonResult(
                    finding_id=finding.id,
                    observation_id=None,
                    outcome=ComparisonOutcome.NO_RUNTIME_COVERAGE.value,
                    explanation="No runtime observations were collected; no evidence either way.",
                )
                continue

            matching_observation = next(
                (obs for obs in observations if finding.algorithm in obs.derived_algorithms), None
            )
            if matching_observation is not None:
                yield RuntimeComparisonResult(
                    finding_id=finding.id,
                    observation_id=matching_observation.id,
                    outcome=ComparisonOutcome.CORROBORATED.value,
                    matched_algorithms=(finding.algorithm,),
                    explanation=f"{finding.algorithm} was observed live at {matching_observation.endpoint}.",
                )
            else:
                yield RuntimeComparisonResult(
                    finding_id=finding.id,
                    observation_id=None,
                    outcome=ComparisonOutcome.STATIC_ONLY_UNVERIFIED.value,
                    explanation=(
                        f"{finding.algorithm} is in scope for runtime observation, and observations exist, "
                        f"but none corroborate it -- a shadow-crypto candidate, not a confirmed negative."
                    ),
                )

    def _find_unmapped_observations(self, findings, observations):
        in_scope_algorithms = {
            f.algorithm for f in findings if self._policy.is_in_scope(f.algorithm, f.operation, f.purpose)
        }
        for obs in observations:
            if not obs.derived_algorithms:
                continue
            if not (set(obs.derived_algorithms) & in_scope_algorithms):
                yield RuntimeComparisonResult(
                    finding_id=None,
                    observation_id=obs.id,
                    outcome=ComparisonOutcome.RUNTIME_ONLY_UNMAPPED.value,
                    explanation=(
                        f"Observed {obs.derived_algorithms} at {obs.endpoint} with no corresponding "
                        f"in-scope static finding."
                    ),
                )
