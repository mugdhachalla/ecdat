"""
Repository persistence for ECDAT.

A "repository" here is the scanned-repository concept implied by
analysis/discovery/repository_scanner.py (RepositoryScanner.scan_repository
takes a repository path) -- Discovery itself has no persistent Repository
object, so this module defines the minimal persistence-only representation
needed to relate assets/findings back to the repository they came from.
"""

from datetime import datetime, timezone
import sqlite3
from typing import Any, Dict, List, Optional

from analysis.intelligence.persistence.database import transaction
from analysis.intelligence.persistence.ids import compute_repository_id


def save_repository(conn: sqlite3.Connection, name: str, path: str) -> str:
    """
    Persist a repository, keyed by a deterministic id derived from its path.

    Idempotent: re-scanning the same path updates last_scanned_at in place
    rather than creating a duplicate row (a repository path is not assumed
    to be globally unique across machines, but re-persisting the exact same
    path value is treated as "the same repository, scanned again").
    """
    if not name or not str(name).strip():
        raise ValueError("Repository name must be a non-empty string.")
    if not path or not str(path).strip():
        raise ValueError("Repository path must be a non-empty string.")

    repository_id = compute_repository_id(path)
    now = datetime.now(timezone.utc).isoformat()

    with transaction(conn):
        conn.execute(
            """
            INSERT INTO repositories (id, name, path, created_at, last_scanned_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET last_scanned_at = excluded.last_scanned_at
            """,
            (repository_id, str(name).strip(), str(path).strip(), now, now),
        )
    return repository_id


def get_repository(conn: sqlite3.Connection, repository_id: str) -> Optional[Dict[str, Any]]:
    """Retrieve a repository record by id, or None if it does not exist."""
    row = conn.execute("SELECT * FROM repositories WHERE id = ?", (repository_id,)).fetchone()
    return dict(row) if row else None


def list_repositories(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    """List all persisted repositories, oldest first."""
    rows = conn.execute("SELECT * FROM repositories ORDER BY created_at").fetchall()
    return [dict(r) for r in rows]
