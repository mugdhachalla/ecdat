"""Thin pass-through service for repository persistence -- no computation."""

import sqlite3
from typing import Any, Dict, List, Optional

from analysis.intelligence.persistence.queries import get_repository_overview
from analysis.intelligence.persistence.repositories import (
    get_repository,
    list_repositories,
    save_repository,
)


def list_all_repositories(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    return list_repositories(conn)


def get_repository_by_id(conn: sqlite3.Connection, repository_id: str) -> Optional[Dict[str, Any]]:
    return get_repository_overview(conn, repository_id)


def create_repository(conn: sqlite3.Connection, name: str, path: str) -> Dict[str, Any]:
    repository_id = save_repository(conn, name, path)
    return get_repository(conn, repository_id)
