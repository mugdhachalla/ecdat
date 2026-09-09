"""
Runtime <-> Finding association adapter (LOCKED DECISION 2 / Step 18).

This module invents no matching algorithm. The deterministic association
rule is:

    1. Take the most recently captured RuntimeSnapshot from the existing
       SnapshotStore (its own list_snapshots() ordering, which sorts
       filenames lexicographically by their ISO-8601 timestamp prefix --
       see analysis/intelligence/runtime/snapshots/store.py).
    2. Run the existing ComparisonEngine (the same engine RuntimePipeline
       itself uses) against exactly that one finding and that snapshot's
       observations.
    3. Return the single RuntimeComparisonResult the engine produced for
       this finding_id.

ComparisonEngine.compare() always yields exactly one RuntimeComparisonResult
per input finding -- CORROBORATED, STATIC_ONLY_UNVERIFIED,
NO_RUNTIME_COVERAGE, or OUT_OF_RUNTIME_SCOPE (see
analysis/intelligence/runtime/comparison/engine.py:_compare_findings). When
no snapshot exists at all, this module passes an empty observation set
through to that same engine rather than fabricating a result itself, so the
"no coverage" state is still the engine's own NO_RUNTIME_COVERAGE outcome,
not an API-layer invention.

No Runtime intelligence file is modified to support this: SnapshotStore and
ComparisonEngine are used exactly as they already exist.
"""

from typing import Any, Dict, List, Optional

from analysis.intelligence.contracts.runtime_contract import DriftReport, RuntimeComparisonResult, RuntimeSnapshot
from analysis.intelligence.runtime.comparison.engine import ComparisonEngine
from analysis.intelligence.runtime.drift.engine import DriftEngine
from analysis.intelligence.runtime.snapshots.store import SnapshotStore


def get_runtime_status_for_finding(
    finding: Any,
    snapshot_store: Optional[SnapshotStore] = None,
    comparison_engine: Optional[ComparisonEngine] = None,
) -> RuntimeComparisonResult:
    """
    Return the authoritative RuntimeComparisonResult for one finding against
    the most recent snapshot, or an engine-produced NO_RUNTIME_COVERAGE
    result if no snapshot has ever been captured.
    """
    store = snapshot_store or SnapshotStore()
    engine = comparison_engine or ComparisonEngine()

    snapshot_paths = store.list_snapshots()
    if snapshot_paths:
        snapshot = store.load(snapshot_paths[-1])
        observations = snapshot.observations
        snapshot_id = snapshot.snapshot_id
    else:
        observations = ()
        snapshot_id = None

    report = engine.compare(
        findings=[finding],
        observations=observations,
        repository=str(getattr(finding, "asset", "") or "unspecified-repository"),
        snapshot_id=snapshot_id,
    )

    for result in report.results:
        if result.finding_id == finding.id:
            return result

    # Unreachable given ComparisonEngine's one-result-per-finding contract,
    # but never silently return nothing -- surface an explicit state.
    return RuntimeComparisonResult(
        finding_id=finding.id,
        observation_id=None,
        outcome="NO_RUNTIME_COVERAGE",
        explanation="No runtime comparison result could be determined for this finding.",
    )


def list_snapshot_summaries(snapshot_store: Optional[SnapshotStore] = None) -> List[Dict[str, Any]]:
    """
    Metadata-only snapshot listing (Step 17): id, timestamp, and observation
    count -- never the observations themselves (LOCKED DECISION 2: "Runtime
    remains metadata only. Do not expose payload contents.").
    """
    store = snapshot_store or SnapshotStore()
    summaries = []
    for path in store.list_snapshots():
        snapshot = store.load(path)
        summaries.append(
            {
                "snapshot_id": snapshot.snapshot_id,
                "captured_at": snapshot.captured_at,
                "observation_count": len(snapshot.observations),
            }
        )
    return summaries


def get_snapshot_summary(snapshot_id: str, snapshot_store: Optional[SnapshotStore] = None) -> Optional[Dict[str, Any]]:
    """Metadata for one snapshot by its snapshot_id, or None if not found."""
    for summary in list_snapshot_summaries(snapshot_store):
        if summary["snapshot_id"] == snapshot_id:
            return summary
    return None


def get_latest_drift(
    snapshot_store: Optional[SnapshotStore] = None,
    drift_engine: Optional[DriftEngine] = None,
) -> Optional[DriftReport]:
    """
    Drift between the two most recently captured snapshots (Step 19), via
    the existing DriftEngine -- no second drift engine, no persistence of
    the result (Runtime's JSON snapshot model remains authoritative). None
    if fewer than two snapshots exist yet.
    """
    store = snapshot_store or SnapshotStore()
    pair = store.latest_two()
    if pair is None:
        return None
    before, after = pair
    engine = drift_engine or DriftEngine()
    return engine.diff(before, after)
