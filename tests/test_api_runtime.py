"""
Runtime endpoint tests: snapshots, drift, and finding<->runtime association
(Steps 17, 18, 19, 25 -- CORROBORATED, SHADOW/STATIC_ONLY_UNVERIFIED,
NO_RUNTIME_COVERAGE).

Runtime snapshots/observations are persisted in the same SQLite database as
everything else (analysis/intelligence/persistence/runtime.py) -- fixtures
here build a real RuntimeSnapshot/RuntimeObservation (the same contract
objects the real Runtime Observer produces) and persist them with
save_runtime_snapshot(conn, snapshot) against the exact db file the test's
TestClient is wired to, instead of writing a JSON file.
"""

from analysis.intelligence.contracts.runtime_contract import RuntimeObservation, RuntimeSnapshot
from analysis.intelligence.persistence.database import create_database
from analysis.intelligence.persistence.runtime import save_runtime_snapshot


def _observation(obs_id, derived_algorithms):
    return RuntimeObservation(
        id=obs_id,
        endpoint="api.example.com:443",
        tls_version="TLSv1.3",
        cipher_suite="TLS_AES_256_GCM_SHA384",
        certificate_subject=None,
        certificate_issuer=None,
        certificate_fingerprint=None,
        certificate_not_before=None,
        certificate_not_after=None,
        key_type=None,
        key_size=None,
        signature_algorithm=None,
        derived_algorithms=derived_algorithms,
        unavailable_fields=(),
        observed_at="2026-01-01T00:00:00+00:00",
        observer_name="test",
    )


def _persist(db_path, snapshot):
    """Persist a RuntimeSnapshot into the same db file a test's TestClient reads from."""
    conn = create_database(db_path)
    try:
        save_runtime_snapshot(conn, snapshot)
    finally:
        conn.close()


def test_01_snapshots_empty_before_any_capture(api_client):
    resp = api_client.get("/api/v1/runtime/snapshots")
    assert resp.status_code == 200
    assert resp.json() == []


def test_02_snapshot_listing_is_metadata_only(tmp_path):
    from analysis.api.app import create_app
    from analysis.api.dependencies import get_connection
    from fastapi.testclient import TestClient

    db_path = str(tmp_path / "db.sqlite3")
    snapshot = RuntimeSnapshot.create([_observation("obs1", ("RSA",))], captured_at="2026-01-01T00:00:00+00:00")
    _persist(db_path, snapshot)

    def _conn_override():
        conn = create_database(db_path)
        try:
            yield conn
        finally:
            conn.close()

    app = create_app()
    app.dependency_overrides[get_connection] = _conn_override
    client = TestClient(app)

    resp = client.get("/api/v1/runtime/snapshots")
    assert resp.status_code == 200
    body = resp.json()
    assert len(body) == 1
    assert body[0]["snapshot_id"] == snapshot.snapshot_id
    assert body[0]["observation_count"] == 1
    # Metadata only: no "observations" payload field leaked into the response.
    assert "observations" not in body[0]

    detail_resp = client.get(f"/api/v1/runtime/snapshots/{snapshot.snapshot_id}")
    assert detail_resp.status_code == 200
    assert detail_resp.json()["snapshot_id"] == snapshot.snapshot_id


def test_03_finding_runtime_no_coverage_when_no_snapshot(scanned_client):
    client, _ = scanned_client
    finding_id = client.get("/api/v1/findings", params={"algorithm": "RSA"}).json()["items"][0]["finding"]["id"]
    resp = client.get(f"/api/v1/findings/{finding_id}/runtime")
    assert resp.status_code == 200
    assert resp.json()["outcome"] == "NO_RUNTIME_COVERAGE"


def test_04_finding_runtime_corroborated_with_matching_snapshot(tmp_path):
    from tests.conftest import DEMO_REPOSITORY_PATH
    from analysis.api.app import create_app
    from analysis.api.dependencies import get_connection
    from fastapi.testclient import TestClient

    db_path = str(tmp_path / "db.sqlite3")
    _persist(db_path, RuntimeSnapshot.create([_observation("obs1", ("RSA",))], captured_at="2026-01-01T00:00:00+00:00"))

    def _conn_override():
        conn = create_database(db_path)
        try:
            yield conn
        finally:
            conn.close()

    app = create_app()
    app.dependency_overrides[get_connection] = _conn_override
    client = TestClient(app)

    client.post("/api/v1/scans", json={"repository_path": DEMO_REPOSITORY_PATH})
    finding_id = client.get("/api/v1/findings", params={"algorithm": "RSA"}).json()["items"][0]["finding"]["id"]

    resp = client.get(f"/api/v1/findings/{finding_id}/runtime")
    assert resp.status_code == 200
    assert resp.json()["outcome"] == "CORROBORATED"

    # And migration guidance's runtime_status reflects the corroboration too.
    migration = client.get(f"/api/v1/findings/{finding_id}/migration").json()["migration_guidance"]
    assert migration["runtime_status"] == "CORROBORATED"


def test_05_finding_runtime_shadow_candidate_when_observations_dont_match(tmp_path):
    """A snapshot exists, but none of its observations corroborate this finding -> STATIC_ONLY_UNVERIFIED."""
    from tests.conftest import DEMO_REPOSITORY_PATH
    from analysis.api.app import create_app
    from analysis.api.dependencies import get_connection
    from fastapi.testclient import TestClient

    db_path = str(tmp_path / "db.sqlite3")
    # Observed algorithm (AES) never corroborates RSA SIGN/AUTHENTICATION.
    _persist(db_path, RuntimeSnapshot.create([_observation("obs1", ("AES",))], captured_at="2026-01-01T00:00:00+00:00"))

    def _conn_override():
        conn = create_database(db_path)
        try:
            yield conn
        finally:
            conn.close()

    app = create_app()
    app.dependency_overrides[get_connection] = _conn_override
    client = TestClient(app)

    client.post("/api/v1/scans", json={"repository_path": DEMO_REPOSITORY_PATH})
    finding_id = client.get("/api/v1/findings", params={"algorithm": "RSA"}).json()["items"][0]["finding"]["id"]

    resp = client.get(f"/api/v1/findings/{finding_id}/runtime")
    assert resp.json()["outcome"] == "STATIC_ONLY_UNVERIFIED"

    migration = client.get(f"/api/v1/findings/{finding_id}/migration").json()["migration_guidance"]
    assert migration["runtime_status"] == "SHADOW"


def test_06_drift_404_with_fewer_than_two_snapshots(api_client):
    resp = api_client.get("/api/v1/runtime/drift")
    assert resp.status_code == 404


def test_07_drift_between_two_snapshots(tmp_path):
    from analysis.api.app import create_app
    from analysis.api.dependencies import get_connection
    from fastapi.testclient import TestClient

    db_path = str(tmp_path / "db.sqlite3")
    before = RuntimeSnapshot.create([_observation("obs1", ("RSA",))], captured_at="2026-01-01T00:00:00+00:00")
    _persist(db_path, before)
    after_obs = RuntimeObservation(
        id="obs2", endpoint="api.example.com:443", tls_version="TLSv1.2",
        cipher_suite="TLS_AES_256_GCM_SHA384", certificate_subject=None, certificate_issuer=None,
        certificate_fingerprint=None, certificate_not_before=None, certificate_not_after=None,
        key_type=None, key_size=None, signature_algorithm=None, derived_algorithms=("RSA",),
        unavailable_fields=(), observed_at="2026-01-02T00:00:00+00:00", observer_name="test",
    )
    after = RuntimeSnapshot.create([after_obs], captured_at="2026-01-02T00:00:00+00:00")
    _persist(db_path, after)

    def _conn_override():
        conn = create_database(db_path)
        try:
            yield conn
        finally:
            conn.close()

    app = create_app()
    app.dependency_overrides[get_connection] = _conn_override
    client = TestClient(app)

    resp = client.get("/api/v1/runtime/drift")
    assert resp.status_code == 200
    body = resp.json()
    assert body["before_snapshot_id"] == before.snapshot_id
    assert body["after_snapshot_id"] == after.snapshot_id
    assert any(e["drift_type"] == "TLS_VERSION_CHANGED" for e in body["events"])


def test_08_snapshot_not_found(api_client):
    resp = api_client.get("/api/v1/runtime/snapshots/snap_doesnotexist")
    assert resp.status_code == 404
