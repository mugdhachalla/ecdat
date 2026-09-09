"""
SQLite connection and transaction management for the ECDAT persistence layer.

This module owns exactly: opening connections, enabling foreign key
enforcement, and providing a composable transaction helper. It contains no
knowledge of any ECDAT contract (CryptoFinding, RiskAssessment, etc.) and no
intelligence logic of any kind.
"""

from contextlib import contextmanager
import sqlite3
from pathlib import Path
from typing import Iterator, Union

# Suggested default location for the MVP (a local file, matching ECDAT's
# local-first philosophy already established by the Runtime layer's
# SnapshotStore). Callers may pass any other path, or ":memory:" for tests.
DEFAULT_DB_PATH = "data/ecdat.db"


def connect(db_path: Union[str, Path] = DEFAULT_DB_PATH) -> sqlite3.Connection:
    """
    Open a SQLite connection configured for ECDAT persistence:
    - Foreign key enforcement enabled (SQLite defaults this OFF per connection).
    - Row-based result access (sqlite3.Row), so callers can use dict(row)
      or row["column"] instead of positional tuples.

    Creates the parent directory for a file-based database path if it does
    not already exist. ":memory:" is passed through untouched (used by tests).
    """
    path_str = str(db_path)
    if path_str != ":memory:":
        Path(path_str).parent.mkdir(parents=True, exist_ok=True)

    # check_same_thread=False: FastAPI dispatches a sync generator dependency's
    # pre-yield (open) and post-yield (close) code via run_in_threadpool, and
    # the two calls are not guaranteed the same worker thread -- so a
    # request-scoped connection's own open and close can legitimately happen
    # on different OS threads even though they are never used concurrently
    # from more than one thread at a time. sqlite3's default same-thread
    # check assumes concurrent multi-thread use, which this per-request,
    # strictly-sequential lifecycle never does; disabling the check here only
    # removes that overly strict assumption; it does not introduce shared or
    # concurrent access to one connection (see analysis/api/dependencies.py's
    # get_connection(), which still opens exactly one connection per request
    # and closes it at the end of that same request).
    conn = sqlite3.connect(path_str, check_same_thread=False)
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.row_factory = sqlite3.Row
    return conn


def create_database(db_path: Union[str, Path] = DEFAULT_DB_PATH) -> sqlite3.Connection:
    """
    Open a connection and ensure the ECDAT schema exists on it.

    Safe to call repeatedly against the same file: schema creation is
    idempotent (CREATE TABLE/INDEX IF NOT EXISTS) and never destroys
    existing data.
    """
    # Local import avoids a module-level circular import (schema.py does not
    # need to import database.py, but keeping this import here documents
    # that create_database() is the single place the two are wired together).
    from analysis.intelligence.persistence.schema import create_schema

    conn = connect(db_path)
    create_schema(conn)
    return conn


# Reentrancy depth per connection, keyed by id(conn). sqlite3.Connection
# supports neither arbitrary attribute assignment nor weak references, so a
# connection's own `in_transaction` flag cannot be used to detect nesting
# either: it only flips True *after* the first write statement executes,
# which is already too late for the first call in a freshly-opened nested
# sequence. Tracking depth explicitly here is the reliable alternative.
# Entries are deleted as soon as depth returns to zero, so there is no risk
# from CPython reusing an id() after a connection is garbage collected.
_transaction_depth: dict = {}


@contextmanager
def transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """
    Transactional context manager that composes cleanly across nested calls.

    The outermost `with transaction(conn):` block for a given connection
    owns the real commit/rollback boundary (identical to `with conn:` in the
    stdlib sqlite3 module: commits on normal exit, rolls back on exception).
    Any call nested inside it -- e.g. ingest.persist_analysis_result()
    calling save_repository(), save_asset(), save_finding(), etc. in
    sequence -- simply participates in that same transaction and does not
    commit or roll back on its own exit.

    This lets every save_*() function in this package be called either
    standalone (auto-committing its own single write) or composed together
    inside one larger transaction, without double-committing or leaving
    partial state on the composed path.
    """
    key = id(conn)
    depth = _transaction_depth.get(key, 0)
    _transaction_depth[key] = depth + 1
    try:
        if depth == 0:
            with conn:
                yield conn
        else:
            yield conn
    finally:
        remaining = _transaction_depth[key] - 1
        if remaining <= 0:
            del _transaction_depth[key]
        else:
            _transaction_depth[key] = remaining
