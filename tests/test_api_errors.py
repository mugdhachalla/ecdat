"""Error handling and CORS tests (Steps 22, 23, 25)."""


def test_01_404_repository_not_found_shape(api_client):
    resp = api_client.get("/api/v1/repositories/repo_missing")
    assert resp.status_code == 404
    body = resp.json()
    assert body["error"] == "NOT_FOUND"
    assert "message" in body


def test_02_404_finding_not_found_shape(api_client):
    resp = api_client.get("/api/v1/findings/missing")
    assert resp.status_code == 404
    assert api_client.get("/api/v1/findings/missing/risk").status_code == 404
    assert api_client.get("/api/v1/findings/missing/pqc").status_code == 404
    assert api_client.get("/api/v1/findings/missing/migration").status_code == 404
    assert api_client.get("/api/v1/findings/missing/runtime").status_code == 404


def test_03_400_invalid_scan_request(api_client):
    resp = api_client.post("/api/v1/scans", json={"repository_path": "/nowhere/at/all"})
    assert resp.status_code == 400
    assert resp.json()["error"] == "INVALID_REQUEST"


def test_04_422_missing_required_field(api_client):
    resp = api_client.post("/api/v1/scans", json={})  # repository_path is required
    assert resp.status_code == 422
    assert resp.json()["error"] == "VALIDATION_ERROR"


def test_05_422_pagination_out_of_range(api_client):
    resp = api_client.get("/api/v1/findings", params={"page_size": 999})
    assert resp.status_code == 422


def test_06_unknown_and_uncertain_are_not_errors(scanned_client):
    """UNCERTAIN/UNKNOWN are normal 200 field values, never surfaced as an error status."""
    client, _ = scanned_client
    resp = client.get("/api/v1/findings", params={"page_size": 50})
    assert resp.status_code == 200
    for item in resp.json()["items"]:
        # confidence/risk classifications may legitimately include UNKNOWN,
        # POSSIBLE, or an UNCERTAIN assessment_state -- all still HTTP 200.
        assert item["latest_risk_assessment_state"] in ("ASSESSED", "UNCERTAIN")


def test_07_cors_preflight_allows_configured_origin(api_client):
    resp = api_client.options(
        "/api/v1/repositories",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert resp.status_code in (200, 204)
    assert resp.headers.get("access-control-allow-origin") == "http://localhost:5173"


def test_08_cors_rejects_unlisted_origin(api_client):
    resp = api_client.get("/api/v1/repositories", headers={"Origin": "http://evil.example.com"})
    # The request itself still succeeds (CORS is enforced by the browser, not
    # the server), but no permissive header is returned for this origin.
    assert resp.status_code == 200
    assert resp.headers.get("access-control-allow-origin") != "http://evil.example.com"
