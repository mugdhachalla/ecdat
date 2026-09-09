"""
Composed read queries for Dashboard readiness.

These functions only assemble data already produced by the intelligence
engines (via the other modules in this package); they perform no
severity/risk/PQC computation of any kind -- e.g. get_repository_overview()
below does plain COUNT(*) aggregation, never a risk rollup.
"""

import sqlite3
from typing import Any, Dict, Optional

from analysis.intelligence.persistence.evidence import get_evidence_for_finding
from analysis.intelligence.persistence.findings import get_finding
from analysis.intelligence.persistence.pqc import get_latest_pqc_recommendation
from analysis.intelligence.persistence.repositories import get_repository
from analysis.intelligence.persistence.risk import get_latest_risk_assessment


def get_finding_detail(conn: sqlite3.Connection, finding_id: str) -> Optional[Dict[str, Any]]:
    """
    Assemble the composed view a Dashboard "finding detail" page needs:
    the finding itself, its evidence items, its latest risk assessment, and
    its latest PQC recommendation.

    Returns None if the finding itself does not exist. A missing risk
    assessment or PQC recommendation is represented as None within the
    returned dict, not as an error or a fabricated value -- a finding may
    legitimately not have been risk- or PQC-evaluated yet.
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


def get_repository_overview(conn: sqlite3.Connection, repository_id: str) -> Optional[Dict[str, Any]]:
    """
    Assemble the composed view a Dashboard "repository overview" page needs:
    the repository record, plus a plain count of its assets and findings.

    Returns None if the repository does not exist.
    """
    repository = get_repository(conn, repository_id)
    if repository is None:
        return None

    asset_count = conn.execute(
        "SELECT COUNT(*) FROM assets WHERE repository_id = ?", (repository_id,)
    ).fetchone()[0]
    finding_count = conn.execute(
        """
        SELECT COUNT(*) FROM findings f
        JOIN assets a ON f.asset_id = a.id
        WHERE a.repository_id = ?
        """,
        (repository_id,),
    ).fetchone()[0]

    return {
        "repository": repository,
        "asset_count": asset_count,
        "finding_count": finding_count,
    }
