"""Scan orchestration endpoint tests (Steps 5, 6, 25, 26)."""

from tests.conftest import DEMO_REPOSITORY_PATH


def test_01_scan_persists_all_discovered_findings(api_client):
    resp = api_client.post(
        "/api/v1/scans",
        json={"repository_path": DEMO_REPOSITORY_PATH, "repository_name": "demo_repository"},
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["findings_count"] == 5
    assert len(body["finding_ids"]) == 5
    assert body["risk_context_provided"] is False
    assert body["status"] == "COMPLETED"


def test_02_scan_nonexistent_path_rejected(api_client):
    resp = api_client.post(
        "/api/v1/scans", json={"repository_path": "/no/such/path/anywhere", "repository_name": "x"}
    )
    assert resp.status_code == 400
    assert resp.json()["error"] == "INVALID_REQUEST"


def test_03_scan_default_repository_name_from_path(api_client):
    resp = api_client.post("/api/v1/scans", json={"repository_path": DEMO_REPOSITORY_PATH})
    assert resp.status_code == 201
    assert resp.json()["repository_name"] == "demo_repository"


def test_04_scan_with_risk_context_provided(api_client):
    resp = api_client.post(
        "/api/v1/scans",
        json={
            "repository_path": DEMO_REPOSITORY_PATH,
            "repository_name": "demo_repository",
            "risk_context": {
                "protection_lifetime": 10,
                "migration_time": 2,
                "quantum_planning_horizon": 15,
                "business_criticality": "HIGH",
                "data_sensitivity": "HIGH",
                "external_exposure": "INTERNET_FACING",
            },
        },
    )
    assert resp.status_code == 201
    assert resp.json()["risk_context_provided"] is True


def test_05_scan_with_invalid_risk_context_field_rejected(api_client):
    # quantum_planning_horizon must be > 0.0 per RiskContext.__post_init__.
    resp = api_client.post(
        "/api/v1/scans",
        json={
            "repository_path": DEMO_REPOSITORY_PATH,
            "risk_context": {"quantum_planning_horizon": -5},
        },
    )
    assert resp.status_code == 422
    assert resp.json()["error"] == "CONTRACT_VALIDATION_ERROR"


def test_06_scan_without_risk_context_does_not_invent_a_default(api_client):
    """
    LOCKED DECISION 1: a scan with no risk_context must not silently assume
    LOW/INTERNAL/zero -- findings should come back with assessment_state
    reflecting genuine uncertainty, not a fabricated confident assessment.
    """
    resp = api_client.post("/api/v1/scans", json={"repository_path": DEMO_REPOSITORY_PATH})
    finding_id = resp.json()["finding_ids"][0]

    client = api_client
    detail = client.get(f"/api/v1/findings/{finding_id}").json()
    risk = detail["risk_assessment"]
    assert risk is not None
    # contextual factors were never supplied, so they must show up as unknown,
    # never coerced into a business_criticality/data_sensitivity value.
    assert risk["risk_factors"]["business_criticality"] is None
    assert risk["risk_factors"]["data_sensitivity"] is None
    assert risk["risk_factors"]["external_exposure"] is None
