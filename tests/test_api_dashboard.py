"""Dashboard summary endpoint tests (Steps 13, 14, 25)."""


def test_01_dashboard_summary_empty_before_any_scan(api_client):
    resp = api_client.get("/api/v1/dashboard/summary")
    assert resp.status_code == 200
    body = resp.json()
    assert body["total_findings"] == 0
    assert body["repository_count"] == 0
    assert body["not_yet_assessed"] == 0


def test_02_dashboard_summary_after_scan(scanned_client):
    client, _ = scanned_client
    resp = client.get("/api/v1/dashboard/summary")
    body = resp.json()
    assert body["total_findings"] == 5
    assert body["files_scanned"] == 3
    assert body["repository_count"] == 1
    assert body["not_yet_assessed"] == 0  # every demo_repository finding gets risk-assessed


def test_03_risk_bucket_counts_match_ground_truth_expectations(scanned_client):
    client, _ = scanned_client
    body = client.get("/api/v1/dashboard/summary").json()
    assert body["critical_risk"] == 1  # MD5
    assert body["high_risk"] == 3  # RSA, SHA1, TripleDES
    assert body["low_risk"] == 1  # AES-256
    assert body["medium_risk"] == 0
    assert body["critical_risk"] + body["high_risk"] + body["medium_risk"] + body["low_risk"] == 5


def test_04_quantum_and_classical_counts(scanned_client):
    client, _ = scanned_client
    body = client.get("/api/v1/dashboard/summary").json()
    assert body["quantum_vulnerable"] == 1  # RSA
    assert body["classical_weaknesses"] == 3  # MD5, SHA1, TripleDES
    assert body["pqc_migration_candidates"] == 1  # RSA


def test_05_algorithm_distribution_matches_findings(scanned_client):
    client, _ = scanned_client
    body = client.get("/api/v1/dashboard/summary").json()
    assert sum(body["algorithm_distribution"].values()) == 5
    assert body["algorithm_distribution"]["RSA"] == 1


def test_06_dashboard_scoped_to_repository_id(scanned_client):
    client, scan = scanned_client
    resp = client.get("/api/v1/dashboard/summary", params={"repository_id": scan["repository_id"]})
    assert resp.status_code == 200
    assert resp.json()["total_findings"] == 5

    resp_other = client.get("/api/v1/dashboard/summary", params={"repository_id": "repo_doesnotexist"})
    assert resp_other.json()["total_findings"] == 0


def test_07_dashboard_never_reports_hardcoded_or_mock_numbers(api_client):
    """A dashboard with zero scans must report zero everywhere, never a placeholder count."""
    body = api_client.get("/api/v1/dashboard/summary").json()
    assert body["critical_risk"] == 0
    assert body["high_risk"] == 0
    assert body["quantum_vulnerable"] == 0
    assert body["priority_findings"] == []
    assert body["algorithm_distribution"] == {}
