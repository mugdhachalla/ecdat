"""
Finding persistence for ECDAT: maps CryptoFinding <-> `findings` table rows.

Authoritative contract: analysis/normalization/findings.py (CryptoFinding).
This module never recalculates or reinterprets a finding -- it stores
exactly what Discovery/Normalization produced, and reconstructs an
equivalent CryptoFinding object on read.
"""

from datetime import datetime, timezone
import sqlite3
from typing import Any, Dict, List, Optional

from analysis.normalization.findings import CryptoFinding
from analysis.intelligence.persistence.database import transaction
from analysis.intelligence.persistence.serialization import dumps_list, loads_list


def finding_to_record(finding: Any, asset_id: str) -> Dict[str, Any]:
    """
    Map a CryptoFinding (or duck-typed equivalent) to a persistence record.

    `finding.id` -- ECDAT's own deterministic finding identifier -- is
    preserved verbatim as the record's finding_id. No second, unrelated
    identity is generated for it.
    """
    finding_id = getattr(finding, "id", None)
    if not finding_id or not str(finding_id).strip():
        raise ValueError("CryptoFinding.id must be a non-empty string to persist a finding.")

    algorithm = getattr(finding, "algorithm", None)
    operation = getattr(finding, "operation", None)
    purpose = getattr(finding, "purpose", None)
    if not algorithm or not str(algorithm).strip():
        raise ValueError("CryptoFinding.algorithm must be a non-empty string to persist a finding.")
    if not operation or not str(operation).strip():
        raise ValueError("CryptoFinding.operation must be a non-empty string to persist a finding.")
    if not purpose or not str(purpose).strip():
        raise ValueError("CryptoFinding.purpose must be a non-empty string to persist a finding.")

    return {
        "finding_id": str(finding_id).strip(),
        "asset_id": asset_id,
        "asset_label": getattr(finding, "asset", "") or "",
        "algorithm": str(algorithm).strip(),
        "variant": getattr(finding, "variant", None),
        "operation": str(operation).strip(),
        "purpose": str(purpose).strip(),
        "file": getattr(finding, "file", "") or "",
        "line": int(getattr(finding, "line", 0)),
        "evidence_sources": dumps_list(getattr(finding, "evidence_sources", []) or []),
    }


def record_to_finding(record: Dict[str, Any]) -> CryptoFinding:
    """Reconstruct a CryptoFinding from a persisted record."""
    return CryptoFinding(
        id=record["finding_id"],
        asset=record["asset_label"],
        algorithm=record["algorithm"],
        variant=record["variant"],
        operation=record["operation"],
        purpose=record["purpose"],
        file=record["file"],
        line=record["line"],
        evidence_sources=list(loads_list(record["evidence_sources"])),
    )


def save_finding(conn: sqlite3.Connection, finding: Any, asset_id: str) -> str:
    """
    Persist a CryptoFinding, associated with the given asset.

    Upsert keyed by finding_id: re-persisting an already-known finding
    updates its mutable fields (asset_id, variant, operation, purpose,
    file, line, evidence_sources) in place rather than duplicating it --
    finding_id is deliberately independent of line number
    (analysis/normalization/id_generator.py), so a finding whose source
    line shifted between scans is still recognized as the same finding.

    Returns the persisted finding_id.
    """
    record = finding_to_record(finding, asset_id)
    now = datetime.now(timezone.utc).isoformat()

    with transaction(conn):
        conn.execute(
            """
            INSERT INTO findings (
                finding_id, asset_id, asset_label, algorithm, variant, operation,
                purpose, file, line, evidence_sources, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(finding_id) DO UPDATE SET
                asset_id = excluded.asset_id,
                asset_label = excluded.asset_label,
                variant = excluded.variant,
                operation = excluded.operation,
                purpose = excluded.purpose,
                file = excluded.file,
                line = excluded.line,
                evidence_sources = excluded.evidence_sources,
                updated_at = excluded.updated_at
            """,
            (
                record["finding_id"], record["asset_id"], record["asset_label"],
                record["algorithm"], record["variant"], record["operation"],
                record["purpose"], record["file"], record["line"],
                record["evidence_sources"], now, now,
            ),
        )
    return record["finding_id"]


def get_finding(conn: sqlite3.Connection, finding_id: str) -> Optional[CryptoFinding]:
    """Retrieve and reconstruct a CryptoFinding by its ECDAT finding_id, or None."""
    row = conn.execute("SELECT * FROM findings WHERE finding_id = ?", (finding_id,)).fetchone()
    return record_to_finding(dict(row)) if row else None


def list_findings_for_asset(conn: sqlite3.Connection, asset_id: str) -> List[CryptoFinding]:
    """List all findings for a given asset."""
    rows = conn.execute(
        "SELECT * FROM findings WHERE asset_id = ? ORDER BY finding_id", (asset_id,)
    ).fetchall()
    return [record_to_finding(dict(r)) for r in rows]


def list_findings_for_repository(conn: sqlite3.Connection, repository_id: str) -> List[CryptoFinding]:
    """List all findings across every asset of a given repository."""
    rows = conn.execute(
        """
        SELECT f.* FROM findings f
        JOIN assets a ON f.asset_id = a.id
        WHERE a.repository_id = ?
        ORDER BY f.finding_id
        """,
        (repository_id,),
    ).fetchall()
    return [record_to_finding(dict(r)) for r in rows]
