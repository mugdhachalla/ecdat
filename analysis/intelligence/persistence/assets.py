"""
Asset persistence for ECDAT.

An "asset" here is a scanned file, identified by the repository-relative
path CryptoFinding.file already carries (analysis/normalization/findings.py).
This is distinct from CryptoFinding.asset, which is Discovery's coarser
logical grouping label (e.g. "auth" for any file under auth/) -- that label
is preserved separately as findings.asset_label (see findings.py) rather
than conflated with this file-level asset table.
"""

from pathlib import Path
import sqlite3
from typing import Any, Dict, List, Optional

from analysis.intelligence.persistence.database import transaction
from analysis.intelligence.persistence.ids import compute_asset_id


def save_asset(
    conn: sqlite3.Connection,
    repository_id: str,
    path: str,
    asset_type: Optional[str] = None,
) -> str:
    """
    Persist an asset (a scanned file) belonging to a repository.

    If `asset_type` is not given, it is derived purely syntactically from
    the file's own extension (e.g. "auth/auth.py" -> "py") -- this is a
    persistence-layer convenience for filtering/display, not a language or
    cryptographic classification, and no such classification is invented.

    Idempotent: re-persisting the same (repository_id, path) pair updates
    asset_type in place rather than creating a duplicate row.
    """
    if not repository_id or not str(repository_id).strip():
        raise ValueError("repository_id must be a non-empty string.")
    if not path or not str(path).strip():
        raise ValueError("Asset path must be a non-empty string.")

    clean_path = str(path).strip()
    asset_id = compute_asset_id(repository_id, clean_path)
    if asset_type is None:
        suffix = Path(clean_path).suffix.lstrip(".")
        asset_type = suffix or None

    with transaction(conn):
        conn.execute(
            """
            INSERT INTO assets (id, repository_id, path, asset_type)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET asset_type = excluded.asset_type
            """,
            (asset_id, repository_id, clean_path, asset_type),
        )
    return asset_id


def get_asset(conn: sqlite3.Connection, asset_id: str) -> Optional[Dict[str, Any]]:
    """Retrieve an asset record by id, or None if it does not exist."""
    row = conn.execute("SELECT * FROM assets WHERE id = ?", (asset_id,)).fetchone()
    return dict(row) if row else None


def get_assets_for_repository(conn: sqlite3.Connection, repository_id: str) -> List[Dict[str, Any]]:
    """List all assets belonging to a repository."""
    rows = conn.execute(
        "SELECT * FROM assets WHERE repository_id = ? ORDER BY path", (repository_id,)
    ).fetchall()
    return [dict(r) for r in rows]
