"""
Runtime <-> Finding association adapter (LOCKED DECISION 2 / Step 18).

This module invents no matching algorithm. The deterministic association
rule is:

    1. Take the most recently captured RuntimeSnapshot from the existing
       persistence layer (analysis/intelligence/persistence/runtime.py),
       ordered by captured_at.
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

No Runtime intelligence file is modified to support this: ComparisonEngine
and DriftEngine are used exactly as they already exist. Snapshots/
observations are now read from SQLite (via the same per-request `conn`
every other route already uses) instead of the JSON SnapshotStore, so the
CLI's persisted `observe` output and the dashboard/API read from the same
source of truth -- see analysis/intelligence/persistence/runtime.py.
"""

import sqlite3
from typing import Any, Dict, List, Optional

from analysis.intelligence.contracts.runtime_contract import DriftReport, RuntimeComparisonResult
from analysis.intelligence.persistence.runtime import (
    get_latest_two_runtime_snapshots,
    get_runtime_snapshot,
    list_runtime_snapshots,
)
from analysis.intelligence.runtime.comparison.engine import ComparisonEngine
from analysis.intelligence.runtime.drift.engine import DriftEngine


def get_runtime_status_for_finding(
    conn: sqlite3.Connection,
    finding: Any,
    comparison_engine: Optional[ComparisonEngine] = None,
) -> RuntimeComparisonResult:
    """
    Return the authoritative RuntimeComparisonResult for one finding against
    the most recent persisted snapshot, or an engine-produced
    NO_RUNTIME_COVERAGE result if no snapshot has ever been captured.
    """
    engine = comparison_engine or ComparisonEngine()

    snapshots = list_runtime_snapshots(conn)
    if snapshots:
        snapshot = snapshots[-1]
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


def list_snapshot_summaries(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    """
    Metadata-only snapshot listing (Step 17): id, timestamp, and observation
    count -- never the observations themselves (LOCKED DECISION 2: "Runtime
    remains metadata only. Do not expose payload contents.").
    """
    return [
        {"snapshot_id": s.snapshot_id, "captured_at": s.captured_at, "observation_count": len(s.observations)}
        for s in list_runtime_snapshots(conn)
    ]


def get_snapshot_summary(conn: sqlite3.Connection, snapshot_id: str) -> Optional[Dict[str, Any]]:
    """Metadata for one snapshot by its snapshot_id, or None if not found."""
    snapshot = get_runtime_snapshot(conn, snapshot_id)
    if snapshot is None:
        return None
    return {"snapshot_id": snapshot.snapshot_id, "captured_at": snapshot.captured_at, "observation_count": len(snapshot.observations)}


def get_latest_drift(
    conn: sqlite3.Connection,
    drift_engine: Optional[DriftEngine] = None,
) -> Optional[DriftReport]:
    """
    Drift between the two most recently captured snapshots (Step 19), via
    the existing DriftEngine -- no second drift engine, no persistence of
    the drift result itself. None if fewer than two snapshots exist yet.
    """
    pair = get_latest_two_runtime_snapshots(conn)
    if pair is None:
        return None
    before, after = pair
    engine = drift_engine or DriftEngine()
    return engine.diff(before, after)
