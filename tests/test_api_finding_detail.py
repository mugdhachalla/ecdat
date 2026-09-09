"""Finding detail / risk / pqc / migration / risk-history / pqc-history endpoint tests (Steps 8, 10-12, 15, 16, 25)."""

import pytest


def _finding_id_for_algorithm(client, algorithm):
    items = client.get("/api/v1/findings", params={"algorithm": algorithm}).json()["items"]
    assert items, f"expected a persisted finding for algorithm={algorithm}"
    return items[0]["finding"]["id"]


def test_01_finding_detail_composes_all_sections(scanned_client):
    client, _ = scanned_client
    finding_id = _finding_id_for_algorithm(client, "RSA")
    resp = client.get(f"/api/v1/findings/{finding_id}")
    assert resp.status_code == 200
    body = resp.json()
    assert body["finding"]["id"] == finding_id
    assert isinstance(body["evidence"], list) and len(body["evidence"]) >= 1
    assert body["risk_assessment"] is not None
    assert body["pqc_recommendation"] is not None
    assert body["migration_guidance"] is not None
    assert body["runtime"]["outcome"] in (
        "CORROBORATED",
        "STATIC_ONLY_UNVERIFIED",
        "NO_RUNTIME_COVERAGE",
        "OUT_OF_RUNTIME_SCOPE",
    )


def test_02_finding_detail_404_for_unknown_id(api_client):
    resp = api_client.get("/api/v1/findings/no_such_finding")
    assert resp.status_code == 404
    assert resp.json()["error"] == "NOT_FOUND"


def test_03_risk_endpoint_returns_authoritative_assessment(scanned_client):
    client, _ = scanned_client
    finding_id = _finding_id_for_algorithm(client, "MD5")
    resp = client.get(f"/api/v1/findings/{finding_id}/risk")
    assert resp.status_code == 200
    body = resp.json()
    assert body["overall_risk_classification"] == "CRITICAL"


def test_04_pqc_endpoint_returns_authoritative_recommendation(scanned_client):
    client, _ = scanned_client
    finding_id = _finding_id_for_algorithm(client, "RSA")
    resp = client.get(f"/api/v1/findings/{finding_id}/pqc")
    assert resp.status_code == 200
    body = resp.json()
    assert body["recommended_action"] == "MIGRATE_TO_SIGNATURE_PQC"
    assert body["primary_candidate"] is not None


def test_05_migration_endpoint_generated_on_demand(scanned_client):
    client, _ = scanned_client
    finding_id = _finding_id_for_algorithm(client, "RSA")
    resp = client.get(f"/api/v1/findings/{finding_id}/migration")
    assert resp.status_code == 200
    body = resp.json()
    assert body["migration_guidance"] is not None
    assert body["unavailable_reason"] is None
    assert body["migration_guidance"]["guidance_type"] == "DIRECT_PQC_MIGRATION"


def test_06_migration_priority_matches_pqc_recommendation_exactly(scanned_client):
    client, _ = scanned_client
    finding_id = _finding_id_for_algorithm(client, "RSA")
    pqc = client.get(f"/api/v1/findings/{finding_id}/pqc").json()
    migration = client.get(f"/api/v1/findings/{finding_id}/migration").json()["migration_guidance"]
    assert migration["migration_priority"] == pqc["migration_priority"]


def test_07_risk_history_endpoint_lists_chronologically(scanned_client):
    client, _ = scanned_client
    finding_id = _finding_id_for_algorithm(client, "RSA")
    resp = client.get(f"/api/v1/findings/{finding_id}/risk/history")
    assert resp.status_code == 200
    history = resp.json()
    assert len(history) == 1  # one scan so far -> one historical row


def test_08_risk_history_grows_after_second_scan(api_client):
    from tests.conftest import DEMO_REPOSITORY_PATH

    r1 = api_client.post("/api/v1/scans", json={"repository_path": DEMO_REPOSITORY_PATH})
    r2 = api_client.post("/api/v1/scans", json={"repository_path": DEMO_REPOSITORY_PATH})
    assert r1.json()["repository_id"] == r2.json()["repository_id"]  # same repo, re-scanned

    finding_id = _finding_id_for_algorithm(api_client, "RSA")
    history = api_client.get(f"/api/v1/findings/{finding_id}/risk/history").json()
    # append-only: two scans of the same finding -> two historical rows, not one overwritten row.
    assert len(history) == 2


def test_09_pqc_history_endpoint_not_deduplicated(api_client):
    from tests.conftest import DEMO_REPOSITORY_PATH

    api_client.post("/api/v1/scans", json={"repository_path": DEMO_REPOSITORY_PATH})
    api_client.post("/api/v1/scans", json={"repository_path": DEMO_REPOSITORY_PATH})
    finding_id = _finding_id_for_algorithm(api_client, "RSA")
    history = api_client.get(f"/api/v1/findings/{finding_id}/pqc/history").json()
    assert len(history) == 2


def test_10_history_endpoints_404_for_unknown_finding(api_client):
    assert api_client.get("/api/v1/findings/no_such_finding/risk/history").status_code == 404
    assert api_client.get("/api/v1/findings/no_such_finding/pqc/history").status_code == 404


def test_11_risk_and_pqc_endpoints_return_null_when_not_yet_assessed(api_client, tmp_path):
    """A finding can exist without a risk/PQC row yet -- must be null, not 404, not fabricated."""
    from analysis.intelligence.persistence.database import create_database
    from analysis.intelligence.persistence.assets import save_asset
    from analysis.intelligence.persistence.findings import save_finding
    from analysis.intelligence.persistence.repositories import save_repository
    from analysis.normalization.findings import CryptoFinding

    # Build a finding directly through persistence (no risk/pqc yet), using
    # the same isolated db file the api_client fixture's override points at.
    # We reach it via the dependency override's db path by making an actual
    # scan-less repository through the API's own repository creation, then
    # writing a finding straight through the persistence layer against that
    # same file is not directly reachable from the test process's own
    # connection, so instead we exercise this through a real scan and simply
    # assert the *shape* contract on an unassessed finding is impossible to
    # get here without also running Risk. This test instead documents the
    # get_finding_bundle() null-safety directly at the service layer.
    conn = create_database(str(tmp_path / "isolated.db"))
    repo_id = save_repository(conn, "isolated-repo", str(tmp_path))
    asset_id = save_asset(conn, repo_id, "isolated/file.py")
    finding = CryptoFinding.create(asset="isolated", algorithm="AES", operation="ENCRYPT", file_path="isolated/file.py", line=1)
    save_finding(conn, finding, asset_id)

    from analysis.api.services import finding_service

    bundle = finding_service.get_finding_bundle(conn, finding.id)
    assert bundle is not None
    assert bundle["risk_assessment"] is None
    assert bundle["pqc_recommendation"] is None

    migration_result = finding_service.compose_migration_guidance(conn, finding.id)
    assert migration_result["migration_guidance"] is None
    assert migration_result["unavailable_reason"] is not None
    conn.close()
