"""
Finding read/detail/migration composition service.

Every function here assembles already-authoritative objects (from
persistence and, for migration guidance, the real MigrationPipeline). None
of them recalculate risk, confidence, PQC, or migration guidance.
"""

import sqlite3
from typing import Any, Dict, List, Optional

from analysis.intelligence.migration.pipeline import MigrationPipeline
from analysis.intelligence.persistence.evidence import get_evidence_for_finding
from analysis.intelligence.persistence.findings import get_finding
from analysis.intelligence.persistence.pqc import (
    get_latest_pqc_recommendation,
    list_pqc_recommendations_for_finding,
)
from analysis.intelligence.persistence.queries import list_findings_paginated
from analysis.intelligence.persistence.risk import (
    get_latest_risk_assessment,
    list_risk_assessments_for_finding,
)
from analysis.api.services.runtime_service import get_runtime_status_for_finding
from analysis.intelligence.runtime.snapshots.store import SnapshotStore

_migration_pipeline = MigrationPipeline()


def list_findings(conn: sqlite3.Connection, **filters: Any) -> Dict[str, Any]:
    """Thin pass-through to the persistence layer's paginated finding listing."""
    return list_findings_paginated(conn, **filters)


def get_finding_bundle(conn: sqlite3.Connection, finding_id: str) -> Optional[Dict[str, Any]]:
    """
    finding + evidence + latest risk_assessment + latest pqc_recommendation,
    or None if the finding itself does not exist. A missing risk assessment
    or PQC recommendation is represented as None, not as an error.
    """
    finding = get_finding(conn, finding_id)
    if finding is None:
        return None
    return {
        "finding": finding,
        "evidence": get_evidence_for_finding(conn, finding_id),
        "risk_assessment": get_latest_risk_assessment(conn, finding_id),
        "pqc_recommendation": get_latest_pqc_recommendation(conn, finding_id),
    }


def compose_migration_guidance(
    conn: sqlite3.Connection, finding_id: str, snapshot_store: Optional[SnapshotStore] = None
) -> Optional[Dict[str, Any]]:
    """
    Returns {"migration_guidance": MigrationGuidance | None, "unavailable_reason": str | None},
    or None if the finding itself does not exist (caller raises 404).

    Migration Guidance is generated fresh on every call via the real
    MigrationPipeline (LOCKED DECISION 3: never persisted, never
    reimplemented here). `confidence` is passed as None; DeterministicMigrationStrategy
    already falls back to reading confidence_score/confidence_classification
    from the PQCRecommendation itself when no separate ConfidenceResult is
    given (analysis/intelligence/migration/guidance.py) -- since
    ConfidenceResult is not persisted (see docs/frontend_backend_contract.md
    Section 4), this avoids fabricating one.
    """
    bundle = get_finding_bundle(conn, finding_id)
    if bundle is None:
        return None

    risk_assessment = bundle["risk_assessment"]
    pqc_recommendation = bundle["pqc_recommendation"]

    if risk_assessment is None or pqc_recommendation is None:
        missing = []
        if risk_assessment is None:
            missing.append("risk_assessment")
        if pqc_recommendation is None:
            missing.append("pqc_recommendation")
        return {
            "migration_guidance": None,
            "unavailable_reason": (
                f"Migration guidance requires an upstream {', '.join(missing)}, "
                "which has not been produced for this finding yet."
            ),
        }

    runtime_result = get_runtime_status_for_finding(bundle["finding"], snapshot_store=snapshot_store)
    guidance = _migration_pipeline.generate_guidance(
        finding=bundle["finding"],
        confidence=None,
        risk_assessment=risk_assessment,
        pqc_recommendation=pqc_recommendation,
        runtime_status=runtime_result,
    )
    return {"migration_guidance": guidance, "unavailable_reason": None}


def get_finding_detail(
    conn: sqlite3.Connection, finding_id: str, snapshot_store: Optional[SnapshotStore] = None
) -> Optional[Dict[str, Any]]:
    """
    Full composed investigation view: finding, evidence, latest risk, latest
    PQC, on-demand migration guidance, and the finding's runtime comparison
    result. Returns None if the finding itself does not exist.
    """
    bundle = get_finding_bundle(conn, finding_id)
    if bundle is None:
        return None

    runtime_result = get_runtime_status_for_finding(bundle["finding"], snapshot_store=snapshot_store)

    migration_guidance = None
    if bundle["risk_assessment"] is not None and bundle["pqc_recommendation"] is not None:
        migration_guidance = _migration_pipeline.generate_guidance(
            finding=bundle["finding"],
            confidence=None,
            risk_assessment=bundle["risk_assessment"],
            pqc_recommendation=bundle["pqc_recommendation"],
            runtime_status=runtime_result,
        )

    return {
        "finding": bundle["finding"],
        "evidence": bundle["evidence"],
        "risk_assessment": bundle["risk_assessment"],
        "pqc_recommendation": bundle["pqc_recommendation"],
        "migration_guidance": migration_guidance,
        "runtime": runtime_result,
    }


def get_risk_history(conn: sqlite3.Connection, finding_id: str) -> Optional[List[Any]]:
    """Full RiskAssessment history, oldest first, or None if the finding does not exist."""
    if get_finding(conn, finding_id) is None:
        return None
    return list_risk_assessments_for_finding(conn, finding_id)


def get_pqc_history(conn: sqlite3.Connection, finding_id: str) -> Optional[List[Any]]:
    """Full PQCRecommendation history, oldest first, or None if the finding does not exist."""
    if get_finding(conn, finding_id) is None:
        return None
    return list_pqc_recommendations_for_finding(conn, finding_id)
