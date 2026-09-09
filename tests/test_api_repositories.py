"""Repository endpoint tests (Step 25)."""

from tests.conftest import DEMO_REPOSITORY_PATH


def test_01_list_repositories_empty(api_client):
    resp = api_client.get("/api/v1/repositories")
    assert resp.status_code == 200
    assert resp.json() == []


def test_02_list_repositories_after_scan(scanned_client):
    client, scan = scanned_client
    resp = client.get("/api/v1/repositories")
    assert resp.status_code == 200
    repos = resp.json()
    assert len(repos) == 1
    assert repos[0]["id"] == scan["repository_id"]
    assert repos[0]["name"] == "demo_repository"


def test_03_get_repository_overview(scanned_client):
    client, scan = scanned_client
    resp = client.get(f"/api/v1/repositories/{scan['repository_id']}")
    assert resp.status_code == 200
    body = resp.json()
    assert body["repository"]["id"] == scan["repository_id"]
    assert body["asset_count"] == 3  # auth.py, payments.py, legacy.py
    assert body["finding_count"] == 5


def test_04_get_repository_not_found(api_client):
    resp = api_client.get("/api/v1/repositories/repo_doesnotexist")
    assert resp.status_code == 404
    assert resp.json()["error"] == "NOT_FOUND"


def test_05_create_repository_direct(api_client, tmp_path):
    resp = api_client.post("/api/v1/repositories", json={"name": "manual-repo", "path": str(tmp_path)})
    assert resp.status_code == 201
    body = resp.json()
    assert body["name"] == "manual-repo"
    assert body["path"] == str(tmp_path)


def test_06_create_repository_empty_name_rejected(api_client, tmp_path):
    resp = api_client.post("/api/v1/repositories", json={"name": "", "path": str(tmp_path)})
    # save_repository() itself raises ValueError for an empty name -- surfaced as 422.
    assert resp.status_code == 422
    assert resp.json()["error"] == "CONTRACT_VALIDATION_ERROR"
