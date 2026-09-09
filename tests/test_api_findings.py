"""Finding list/filter/pagination/evidence endpoint tests (Steps 7, 9, 25)."""


def test_01_list_findings_returns_all_after_scan(scanned_client):
    client, scan = scanned_client
    resp = client.get("/api/v1/findings")
    assert resp.status_code == 200
    body = resp.json()
    assert body["pagination"]["total"] == 5
    assert len(body["items"]) == 5


def test_02_filter_by_algorithm(scanned_client):
    client, _ = scanned_client
    resp = client.get("/api/v1/findings", params={"algorithm": "RSA"})
    body = resp.json()
    assert body["pagination"]["total"] == 1
    assert body["items"][0]["finding"]["algorithm"] == "RSA"


def test_03_filter_by_overall_risk_classification(scanned_client):
    client, _ = scanned_client
    resp = client.get("/api/v1/findings", params={"overall_risk_classification": "CRITICAL"})
    body = resp.json()
    assert body["pagination"]["total"] == 1
    assert body["items"][0]["latest_overall_risk_classification"] == "CRITICAL"


def test_04_filter_by_quantum_vulnerability_status(scanned_client):
    client, _ = scanned_client
    resp = client.get("/api/v1/findings", params={"quantum_vulnerability_status": "QUANTUM_VULNERABLE"})
    body = resp.json()
    assert body["pagination"]["total"] == 1
    assert body["items"][0]["finding"]["algorithm"] == "RSA"


def test_05_filter_by_language_asset_type(scanned_client):
    client, _ = scanned_client
    resp = client.get("/api/v1/findings", params={"language": "py"})
    body = resp.json()
    assert body["pagination"]["total"] == 5  # every demo_repository file is .py


def test_06_search_by_file_substring(scanned_client):
    client, _ = scanned_client
    resp = client.get("/api/v1/findings", params={"search": "legacy"})
    body = resp.json()
    assert body["pagination"]["total"] == 3  # MD5, SHA1, TripleDES all in legacy.py


def test_07_pagination_page_size_and_total_pages(scanned_client):
    client, _ = scanned_client
    resp = client.get("/api/v1/findings", params={"page_size": 2, "page": 1})
    body = resp.json()
    assert len(body["items"]) == 2
    assert body["pagination"]["total"] == 5
    assert body["pagination"]["total_pages"] == 3


def test_08_pagination_is_deterministic_across_repeated_calls(scanned_client):
    client, _ = scanned_client
    first = client.get("/api/v1/findings", params={"page_size": 3, "page": 1}).json()
    second = client.get("/api/v1/findings", params={"page_size": 3, "page": 1}).json()
    ids_first = [i["finding"]["id"] for i in first["items"]]
    ids_second = [i["finding"]["id"] for i in second["items"]]
    assert ids_first == ids_second


def test_09_sort_by_algorithm_ascending(scanned_client):
    client, _ = scanned_client
    resp = client.get("/api/v1/findings", params={"sort_by": "algorithm", "sort_dir": "asc", "page_size": 50})
    algos = [i["finding"]["algorithm"] for i in resp.json()["items"]]
    assert algos == sorted(algos)


def test_10_invalid_sort_by_rejected(scanned_client):
    client, _ = scanned_client
    resp = client.get("/api/v1/findings", params={"sort_by": "not_a_real_column"})
    assert resp.status_code == 422
    assert resp.json()["error"] == "CONTRACT_VALIDATION_ERROR"


def test_11_evidence_endpoint_returns_ordered_items(scanned_client):
    client, _ = scanned_client
    finding_id = client.get("/api/v1/findings", params={"algorithm": "RSA"}).json()["items"][0]["finding"]["id"]
    resp = client.get(f"/api/v1/findings/{finding_id}/evidence")
    assert resp.status_code == 200
    items = resp.json()
    assert len(items) >= 1
    for item in items:
        assert item["source"] in ("SOURCE_CODE", "CONFIGURATION", "DEPENDENCY", "CERTIFICATE", "RUNTIME")


def test_12_evidence_endpoint_404_for_unknown_finding(api_client):
    resp = api_client.get("/api/v1/findings/no_such_finding/evidence")
    assert resp.status_code == 404
