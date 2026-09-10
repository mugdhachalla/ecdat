"""
FastAPI dependencies: connection lifecycle only.

This module owns exactly one responsibility -- handing each request a
schema-initialized SQLite connection and closing it afterward. It contains
no intelligence logic and no query logic of its own; every actual read/write
goes through analysis/intelligence/persistence/*.

A connection is opened per request (rather than shared globally) because
sqlite3.Connection objects are not safe to use across threads, and FastAPI
may run synchronous route handlers in a thread pool.

Runtime snapshots/observations are now persisted in this same SQLite
database (analysis/intelligence/persistence/runtime.py), so runtime routes
depend on get_connection() exactly like every other route -- there is no
separate snapshot-store dependency anymore.
"""

import os
import sqlite3
from typing import Iterator

from analysis.intelligence.persistence.database import DEFAULT_DB_PATH, create_database

# Overridable via environment variable so tests (and any future deployment)
# can point the API at an isolated database file (or ":memory:") without
# touching this module's code -- see tests/test_api_*.py.
ECDAT_DB_PATH_ENV_VAR = "ECDAT_DB_PATH"


def resolve_db_path() -> str:
    """Resolve the active database path: ECDAT_DB_PATH env var, else the persistence layer default."""
    return os.environ.get(ECDAT_DB_PATH_ENV_VAR, DEFAULT_DB_PATH)


def get_connection() -> Iterator[sqlite3.Connection]:
    """
    FastAPI dependency yielding a schema-initialized connection for one request.

    create_database() is idempotent (CREATE TABLE/INDEX IF NOT EXISTS), so
    calling it on every request never destroys existing data -- it is the
    same call the persistence layer's own tests use to open a fresh handle.
    """
    conn = create_database(resolve_db_path())
    try:
        yield conn
    finally:
        conn.close()
