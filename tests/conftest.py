"""
Shared pytest fixtures for the ECDAT API test suite (Phase 0.5).

Each test gets an isolated on-disk SQLite database (never the real
data/ecdat.db) via a FastAPI dependency override, and a TestClient wired to
the real `create_app()` app -- these tests exercise the actual HTTP layer,
not the services directly, so a route/schema wiring mistake is caught here.
"""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from analysis.api.app import create_app
from analysis.api.dependencies import get_connection, get_snapshot_store
from analysis.intelligence.persistence.database import create_database
from analysis.intelligence.runtime.snapshots.store import SnapshotStore

DEMO_REPOSITORY_PATH = str(Path(__file__).resolve().parent.parent / "demo_repository")


@pytest.fixture()
def api_client(tmp_path):
    """A TestClient backed by a fresh, isolated SQLite file for this test only."""
    db_path = str(tmp_path / "ecdat_test.db")

    def _override_get_connection():
        conn = create_database(db_path)
        try:
            yield conn
        finally:
            conn.close()

    snapshot_root = tmp_path / "snapshots"

    def _override_get_snapshot_store():
        return SnapshotStore(root=str(snapshot_root))

    app = create_app()
    app.dependency_overrides[get_connection] = _override_get_connection
    app.dependency_overrides[get_snapshot_store] = _override_get_snapshot_store
    with TestClient(app) as client:
        yield client
    app.dependency_overrides.clear()


@pytest.fixture()
def scanned_client(api_client):
    """api_client after a real scan of demo_repository has been persisted."""
    response = api_client.post(
        "/api/v1/scans",
        json={"repository_path": DEMO_REPOSITORY_PATH, "repository_name": "demo_repository"},
    )
    assert response.status_code == 201, response.text
    return api_client, response.json()
