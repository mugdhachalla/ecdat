"""
Evidence persistence for ECDAT: maps EvidenceItem <-> `evidence` table rows.

Authoritative contract: analysis/intelligence/contracts/evidence_contract.py
(EvidenceItem). Evidence is stored separately from findings -- one finding
can have many evidence rows -- and confidence is never (re)calculated here;
it has already been calculated by the Confidence Engine and is persisted
separately (RiskAssessment.confidence_score / confidence_classification,
via risk.py).
"""

from datetime import datetime, timezone
import sqlite3
from typing import Any, Dict, Iterable, List

from analysis.intelligence.contracts.evidence_contract import EvidenceItem
from analysis.intelligence.persistence.database import transaction


def evidence_item_to_record(finding_id: str, item: EvidenceItem) -> Dict[str, Any]:
    """Map an EvidenceItem to a persistence record for the given finding."""
    if not finding_id or not str(finding_id).strip():
        raise ValueError("finding_id must be a non-empty string to persist evidence.")
    return {
        "finding_id": str(finding_id).strip(),
        "source": item.source,
        "type": item.type,
        "description": item.description,
        "location": item.location,
        "strength": item.strength,
    }


def record_to_evidence_item(record: Dict[str, Any]) -> EvidenceItem:
    """Reconstruct an EvidenceItem from a persisted record."""
    return EvidenceItem(
        source=record["source"],
        type=record["type"],
        description=record["description"],
        location=record["location"],
        strength=record["strength"],
    )


def save_evidence_items(
    conn: sqlite3.Connection,
    finding_id: str,
    items: Iterable[EvidenceItem],
) -> int:
    """
    Persist evidence items for a finding, as one transaction.

    Deduplicates on (finding_id, source, type, location, description) -- the
    exact same key EvidenceFusion already uses to deduplicate at fusion time
    (analysis/intelligence/evidence/fusion.py) -- so re-persisting an
    unchanged evidence bundle never creates duplicate rows.

    Returns the number of rows newly inserted (already-known duplicates are
    silently skipped, not errors).
    """
    now = datetime.now(timezone.utc).isoformat()
    items = list(items)

    def _insert_all() -> int:
        inserted = 0
        for item in items:
            record = evidence_item_to_record(finding_id, item)
            cur = conn.execute(
                """
                INSERT INTO evidence (finding_id, source, type, description, location, strength, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(finding_id, source, type, location, description) DO NOTHING
                """,
                (
                    record["finding_id"], record["source"], record["type"],
                    record["description"], record["location"], record["strength"], now,
                ),
            )
            if cur.rowcount:
                inserted += 1
        return inserted

    with transaction(conn):
        return _insert_all()


def get_evidence_for_finding(conn: sqlite3.Connection, finding_id: str) -> List[EvidenceItem]:
    """Retrieve and reconstruct all evidence items for a finding, in insertion order."""
    rows = conn.execute(
        "SELECT * FROM evidence WHERE finding_id = ? ORDER BY id", (finding_id,)
    ).fetchall()
    return [record_to_evidence_item(dict(r)) for r in rows]
