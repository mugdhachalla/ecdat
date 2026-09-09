"""
Composed read queries for Dashboard readiness.

These functions only assemble data already produced by the intelligence
engines (via the other modules in this package); they perform no
severity/risk/PQC computation of any kind -- e.g. get_repository_overview()
below does plain COUNT(*) aggregation, never a risk rollup.

Added for ECDAT Backend Application Layer Phase 0.5 (docs/api_specification.md):
list_findings_paginated() and get_dashboard_summary() perform SQL-level
filtering/pagination/sorting/aggregation over already-persisted, already
-authoritative RiskAssessment/PQCRecommendation rows. Neither function
computes, reclassifies, or infers any risk, confidence, or PQC value --
every classification they group or count by is a value the Risk/PQC/
Confidence engines already produced and this package already persisted
verbatim (see risk.py, pqc.py). "Latest per finding" is resolved via a
MAX(id)-per-finding_id correlated join, matching the exact semantics
already used by get_latest_risk_assessment() / get_latest_pqc_recommendation()
below -- just applied across many findings in one query instead of one.
"""

import sqlite3
from typing import Any, Dict, List, Optional

from analysis.intelligence.persistence.evidence import get_evidence_for_finding
from analysis.intelligence.persistence.findings import get_finding, record_to_finding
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


# ==============================================================================
# Finding inventory listing (Phase 0.5 API layer support)
# ==============================================================================

# Columns a caller may sort by, mapped to their fully-qualified SQL expression.
# Restricted to an allow-list (rather than interpolating a caller-supplied
# column name) because SQLite does not accept ORDER BY targets as bound
# parameters.
_FINDING_SORT_COLUMNS: Dict[str, str] = {
    "finding_id": "f.finding_id",
    "algorithm": "f.algorithm",
    "file": "f.file",
    "overall_risk_classification": "lr.overall_risk_classification",
}

# Shared FROM/JOIN clause: findings joined to their asset, plus the single
# latest risk_assessments row and single latest recommendations row per
# finding_id (append-only tables -- "latest" is deliberately resolved the
# same way get_latest_risk_assessment()/get_latest_pqc_recommendation() do:
# the highest surrogate `id` for that finding_id).
_FINDING_LISTING_FROM = """
    FROM findings f
    JOIN assets a ON f.asset_id = a.id
    LEFT JOIN (
        SELECT r.* FROM risk_assessments r
        JOIN (
            SELECT finding_id, MAX(id) AS max_id FROM risk_assessments GROUP BY finding_id
        ) latest_r ON r.id = latest_r.max_id
    ) lr ON lr.finding_id = f.finding_id
    LEFT JOIN (
        SELECT p.* FROM recommendations p
        JOIN (
            SELECT finding_id, MAX(id) AS max_id FROM recommendations GROUP BY finding_id
        ) latest_p ON p.id = latest_p.max_id
    ) lp ON lp.finding_id = f.finding_id
"""


def list_findings_paginated(
    conn: sqlite3.Connection,
    repository_id: Optional[str] = None,
    algorithm: Optional[str] = None,
    overall_risk_classification: Optional[str] = None,
    confidence_classification: Optional[str] = None,
    quantum_vulnerability_status: Optional[str] = None,
    evidence_source: Optional[str] = None,
    language: Optional[str] = None,
    search: Optional[str] = None,
    page: int = 1,
    page_size: int = 25,
    sort_by: str = "finding_id",
    sort_dir: str = "asc",
) -> Dict[str, Any]:
    """
    Paginated, filterable, deterministically-sorted finding listing for the
    Inventory screen. Every filter is a plain equality/EXISTS/LIKE clause
    over already-persisted columns; the "latest_*" fields exposed for each
    row are copied verbatim from the finding's latest RiskAssessment/
    PQCRecommendation row, never recomputed here.

    Returns {"items": [...], "total": int, "page": int, "page_size": int}.
    Each item is {"finding": CryptoFinding, "latest_overall_risk_classification": ...,
    ...}. A finding with no risk/PQC history yet has all "latest_*" fields as
    None -- this is surfaced explicitly, never coerced to a default value.
    """
    if page < 1:
        raise ValueError("page must be >= 1.")
    if page_size < 1 or page_size > 200:
        raise ValueError("page_size must be between 1 and 200.")
    if sort_by not in _FINDING_SORT_COLUMNS:
        raise ValueError(
            f"Invalid sort_by '{sort_by}'. Must be one of: {sorted(_FINDING_SORT_COLUMNS)}"
        )
    sort_dir_norm = str(sort_dir).strip().lower()
    if sort_dir_norm not in ("asc", "desc"):
        raise ValueError("sort_dir must be 'asc' or 'desc'.")

    where_clauses: List[str] = []
    params: List[Any] = []

    if repository_id:
        where_clauses.append("a.repository_id = ?")
        params.append(repository_id)
    if algorithm:
        where_clauses.append("f.algorithm = ?")
        params.append(algorithm)
    if overall_risk_classification:
        where_clauses.append("lr.overall_risk_classification = ?")
        params.append(overall_risk_classification)
    if confidence_classification:
        where_clauses.append("lr.confidence_classification = ?")
        params.append(confidence_classification)
    if quantum_vulnerability_status:
        where_clauses.append("lp.quantum_vulnerability_status = ?")
        params.append(quantum_vulnerability_status)
    if language:
        where_clauses.append("a.asset_type = ?")
        params.append(language)
    if evidence_source:
        where_clauses.append(
            "EXISTS (SELECT 1 FROM evidence e WHERE e.finding_id = f.finding_id AND e.source = ?)"
        )
        params.append(evidence_source)
    if search:
        like = f"%{search}%"
        where_clauses.append(
            "(f.file LIKE ? OR f.algorithm LIKE ? OR f.asset_label LIKE ? OR IFNULL(f.variant, '') LIKE ?)"
        )
        params.extend([like, like, like, like])

    where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""

    total = conn.execute(
        f"SELECT COUNT(*) {_FINDING_LISTING_FROM} {where_sql}", params
    ).fetchone()[0]

    sort_column = _FINDING_SORT_COLUMNS[sort_by]
    order_sql = f"ORDER BY {sort_column} {sort_dir_norm.upper()}"
    if sort_by != "finding_id":
        # Deterministic tie-break: two rows sharing a sort value must still
        # come back in a stable order across identical requests.
        order_sql += ", f.finding_id ASC"

    offset = (page - 1) * page_size
    rows = conn.execute(
        f"""
        SELECT f.*,
               lr.overall_risk_classification AS latest_overall_risk_classification,
               lr.assessment_state AS latest_risk_assessment_state,
               lr.confidence_classification AS latest_confidence_classification,
               lr.confidence_score AS latest_confidence_score,
               lr.quantum_urgency AS latest_quantum_urgency,
               lp.recommended_action AS latest_recommended_action,
               lp.migration_priority AS latest_migration_priority,
               lp.quantum_vulnerability_status AS latest_quantum_vulnerability_status
        {_FINDING_LISTING_FROM}
        {where_sql}
        {order_sql}
        LIMIT ? OFFSET ?
        """,
        [*params, page_size, offset],
    ).fetchall()

    items: List[Dict[str, Any]] = []
    for row in rows:
        record = dict(row)
        items.append(
            {
                "finding": record_to_finding(record),
                "latest_overall_risk_classification": record["latest_overall_risk_classification"],
                "latest_risk_assessment_state": record["latest_risk_assessment_state"],
                "latest_confidence_classification": record["latest_confidence_classification"],
                "latest_confidence_score": record["latest_confidence_score"],
                "latest_quantum_urgency": record["latest_quantum_urgency"],
                "latest_recommended_action": record["latest_recommended_action"],
                "latest_migration_priority": record["latest_migration_priority"],
                "latest_quantum_vulnerability_status": record["latest_quantum_vulnerability_status"],
            }
        )

    return {"items": items, "total": total, "page": page, "page_size": page_size}


# PQC recommended actions that call for an actual migration decision, as
# opposed to a no-action/review/unresolved outcome. Sourced directly from
# analysis/intelligence/contracts/pqc_contract.py's PQCRecommendedAction enum
# -- this list is not a new classification, it is naming the subset of that
# enum's existing values that represent "a PQC migration is on the table".
_PQC_MIGRATION_CANDIDATE_ACTIONS: List[str] = [
    "MIGRATE_TO_KEY_ESTABLISHMENT_PQC",
    "MIGRATE_TO_SIGNATURE_PQC",
    "ROLE_AMBIGUOUS_MULTIPLE_CANDIDATES",
]


def get_dashboard_summary(
    conn: sqlite3.Connection, repository_id: Optional[str] = None
) -> Dict[str, Any]:
    """
    Aggregate counts for the Dashboard screen, optionally scoped to one
    repository. Every count is a plain SQL COUNT(*)/GROUP BY over already
    -persisted RiskAssessment/PQCRecommendation classifications -- this
    function never assigns a severity, urgency, or migration classification
    of its own. See docs/api_specification.md's dashboard metric table for
    the exact Metric -> Source -> Query -> Contract -> API field mapping.

    A finding that has never been risk-assessed contributes to
    total_findings but to none of the four risk buckets; its count is
    reported separately as "not_yet_assessed" rather than folded into any
    bucket, per ECDAT's Unknown != Low principle.
    """
    where_sql = ""
    params: List[Any] = []
    if repository_id:
        where_sql = "WHERE a.repository_id = ?"
        params = [repository_id]
    and_or_where = " AND " if where_sql else " WHERE "

    total_findings = conn.execute(
        f"SELECT COUNT(*) {_FINDING_LISTING_FROM} {where_sql}", params
    ).fetchone()[0]

    if repository_id:
        files_scanned = conn.execute(
            "SELECT COUNT(*) FROM assets WHERE repository_id = ?", [repository_id]
        ).fetchone()[0]
        repository_count = conn.execute(
            "SELECT COUNT(*) FROM repositories WHERE id = ?", [repository_id]
        ).fetchone()[0]
    else:
        files_scanned = conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0]
        repository_count = conn.execute("SELECT COUNT(*) FROM repositories").fetchone()[0]

    risk_distribution = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
    not_yet_assessed = 0
    for row in conn.execute(
        f"""
        SELECT lr.overall_risk_classification AS classification, COUNT(*) AS n
        {_FINDING_LISTING_FROM} {where_sql}
        GROUP BY lr.overall_risk_classification
        """,
        params,
    ).fetchall():
        classification = row["classification"]
        if classification is None:
            not_yet_assessed = row["n"]
        elif classification in risk_distribution:
            risk_distribution[classification] = row["n"]

    confidence_distribution = {"CONFIRMED": 0, "PROBABLE": 0, "POSSIBLE": 0, "UNKNOWN": 0}
    for row in conn.execute(
        f"""
        SELECT lr.confidence_classification AS classification, COUNT(*) AS n
        {_FINDING_LISTING_FROM} {where_sql}
        GROUP BY lr.confidence_classification
        """,
        params,
    ).fetchall():
        classification = row["classification"]
        # A None here means "no RiskAssessment persisted yet" (already
        # counted in not_yet_assessed above), which is a distinct state
        # from an assessed-but-UNKNOWN evidential confidence -- it is
        # intentionally not folded into the "UNKNOWN" bucket below.
        if classification in confidence_distribution:
            confidence_distribution[classification] = row["n"]

    quantum_vulnerable = conn.execute(
        f"""SELECT COUNT(*) {_FINDING_LISTING_FROM} {where_sql}{and_or_where}
            lp.quantum_vulnerability_status = 'QUANTUM_VULNERABLE'""",
        params,
    ).fetchone()[0]

    classical_weaknesses = conn.execute(
        f"""SELECT COUNT(*) {_FINDING_LISTING_FROM} {where_sql}{and_or_where}
            lp.quantum_vulnerability_status = 'CLASSICAL_WEAKNESS_ONLY'""",
        params,
    ).fetchone()[0]

    quantum_urgent = conn.execute(
        f"""SELECT COUNT(*) {_FINDING_LISTING_FROM} {where_sql}{and_or_where}
            lr.quantum_urgency IN ('HIGH', 'CRITICAL')""",
        params,
    ).fetchone()[0]

    placeholders = ", ".join("?" for _ in _PQC_MIGRATION_CANDIDATE_ACTIONS)
    pqc_migration_candidates = conn.execute(
        f"""SELECT COUNT(*) {_FINDING_LISTING_FROM} {where_sql}{and_or_where}
            lp.recommended_action IN ({placeholders})""",
        [*params, *_PQC_MIGRATION_CANDIDATE_ACTIONS],
    ).fetchone()[0]

    algorithm_distribution: Dict[str, int] = {}
    for row in conn.execute(
        f"SELECT f.algorithm AS algorithm, COUNT(*) AS n {_FINDING_LISTING_FROM} {where_sql} GROUP BY f.algorithm",
        params,
    ).fetchall():
        algorithm_distribution[row["algorithm"]] = row["n"]

    priority_rows = conn.execute(
        f"""
        SELECT f.finding_id AS finding_id, f.algorithm AS algorithm, f.file AS file,
               lr.overall_risk_classification AS overall_risk_classification,
               lr.quantum_urgency AS quantum_urgency
        {_FINDING_LISTING_FROM} {where_sql}{and_or_where}
        lr.overall_risk_classification = 'CRITICAL'
        ORDER BY f.finding_id
        LIMIT 10
        """,
        params,
    ).fetchall()
    priority_findings = [dict(row) for row in priority_rows]

    return {
        "total_findings": total_findings,
        "files_scanned": files_scanned,
        "repository_count": repository_count,
        "critical_risk": risk_distribution["CRITICAL"],
        "high_risk": risk_distribution["HIGH"],
        "medium_risk": risk_distribution["MEDIUM"],
        "low_risk": risk_distribution["LOW"],
        "not_yet_assessed": not_yet_assessed,
        "quantum_vulnerable": quantum_vulnerable,
        "quantum_urgent": quantum_urgent,
        "classical_weaknesses": classical_weaknesses,
        "pqc_migration_candidates": pqc_migration_candidates,
        "algorithm_distribution": algorithm_distribution,
        "risk_distribution": risk_distribution,
        "confidence_distribution": confidence_distribution,
        "priority_findings": priority_findings,
    }
