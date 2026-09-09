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


def _matches_certificate_key_type(finding: CryptoFinding, obs: RuntimeObservation) -> bool:
    """
    Check if the certificate's public key type corroborates an authentication/signature finding.

    TLS certificate key types corroborate authentication/signature operations (SIGN, VERIFY,
    or purpose AUTHENTICATION), but never unrelated algorithms (e.g. AES) or unrelated operations
    (e.g. ENCRYPT/DECRYPT).
    """
    if not obs.key_type:
        return False

    if finding.operation in ("ENCRYPT", "DECRYPT", "HASH"):
        return False

    is_auth_related = (
        finding.operation in ("SIGN", "VERIFY")
        or finding.purpose == "AUTHENTICATION"
        or getattr(finding, "category", None) == "AUTHENTICATION"
    )
    if not is_auth_related:
        return False

    algo = str(finding.algorithm).strip().upper()
    kt = str(obs.key_type).strip().upper()

    if algo == "RSA" and kt == "RSA":
        return True
    if algo in ("ECDSA", "EC") and kt in ("EC", "ECDSA"):
        return True
    if algo == "DSA" and kt == "DSA":
        return True

    return False


def _observation_corroborates(obs: RuntimeObservation, finding: CryptoFinding) -> bool:
    """True if observation derived algorithms or certificate key type corroborate the finding."""
    if finding.algorithm in obs.derived_algorithms:
        return True
    return _matches_certificate_key_type(finding, obs)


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
                (obs for obs in observations if _observation_corroborates(obs, finding)), None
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
            f.algorithm.upper() for f in findings if self._policy.is_in_scope(f.algorithm, f.operation, f.purpose)
        }
        for obs in observations:
            if not obs.derived_algorithms:
                continue
            seen = set()
            for algo in obs.derived_algorithms:
                algo_upper = str(algo).strip().upper()
                if algo_upper in seen:
                    continue
                seen.add(algo_upper)
                if algo_upper not in in_scope_algorithms:
                    yield RuntimeComparisonResult(
                        finding_id=None,
                        observation_id=obs.id,
                        outcome=ComparisonOutcome.RUNTIME_ONLY_UNMAPPED.value,
                        explanation=(
                            f"Observed {algo} at {obs.endpoint} with no corresponding "
                            f"in-scope static finding."
                        ),
                    )
