"""
Composed persistence for a complete analysis result.

Persists Repository + Asset + Finding + Evidence + (optional) RiskAssessment
+ (optional) PQCRecommendation as a single coherent SQLite transaction, per
docs/database_persistence_specification.md's transaction-handling section:
if any step fails, nothing from this call is committed.

This module contains no intelligence logic -- it only sequences the
save_*() calls already defined in the sibling modules of this package.
"""

import sqlite3
from typing import Any, Iterable, Optional

from analysis.intelligence.persistence.assets import save_asset
from analysis.intelligence.persistence.database import transaction
from analysis.intelligence.persistence.evidence import save_evidence_items
from analysis.intelligence.persistence.findings import save_finding
from analysis.intelligence.persistence.pqc import save_pqc_recommendation
from analysis.intelligence.persistence.repositories import save_repository
from analysis.intelligence.persistence.risk import save_risk_assessment


def persist_analysis_result(
    conn: sqlite3.Connection,
    repository_name: str,
    repository_path: str,
    finding: Any,
    evidence_items: Iterable[Any] = (),
    risk_assessment: Optional[Any] = None,
    pqc_recommendation: Optional[Any] = None,
    asset_type: Optional[str] = None,
) -> str:
    """
    Persist one finding's complete analysis result as a single transaction.

    Args:
        conn: An open, schema-initialized connection (see database.create_database).
        repository_name: Human-readable repository name.
        repository_path: Repository filesystem path (drives its stable id).
        finding: The CryptoFinding this result is for.
        evidence_items: EvidenceItems supporting the finding (may be empty --
            a finding is not required to already have evidence persisted).
        risk_assessment: The finding's RiskAssessment, if one exists yet.
        pqc_recommendation: The finding's PQCRecommendation, if one exists yet.
        asset_type: Optional override for the asset's type; derived from the
            finding's file extension if not given (see assets.save_asset).

    Returns:
        The persisted finding_id.

    Raises:
        Whatever the underlying save_*() call raises (ValueError for invalid
        input, sqlite3.IntegrityError/OperationalError for constraint or
        schema problems) -- nothing is silently swallowed, and nothing is
        committed if any step raises.
    """
    with transaction(conn):
        repository_id = save_repository(conn, repository_name, repository_path)
        asset_id = save_asset(conn, repository_id, getattr(finding, "file"), asset_type)
        finding_id = save_finding(conn, finding, asset_id)

        evidence_items = list(evidence_items)
        if evidence_items:
            save_evidence_items(conn, finding_id, evidence_items)

        if risk_assessment is not None:
            save_risk_assessment(conn, risk_assessment)

        if pqc_recommendation is not None:
            save_pqc_recommendation(conn, pqc_recommendation)

    return finding_id
