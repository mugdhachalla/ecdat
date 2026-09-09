"""Thin pass-through to the persistence layer's dashboard aggregation query."""

import sqlite3
from typing import Any, Dict, Optional

from analysis.intelligence.persistence.queries import get_dashboard_summary


def get_summary(conn: sqlite3.Connection, repository_id: Optional[str] = None) -> Dict[str, Any]:
    return get_dashboard_summary(conn, repository_id=repository_id)
