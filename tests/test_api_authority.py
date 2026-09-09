"""
Authority tests (Step 26): prove the API layer never recalculates
intelligence -- every response value must equal exactly what the real
engine produced, and persisting/reading through the API must never mutate
the upstream contract object along the way.
"""

from analysis.intelligence.confidence.pipeline import ConfidencePipeline
from analysis.intelligence.contracts.risk_contract import RiskContext
from analysis.intelligence.evidence.evidence_pipeline import EvidencePipeline
from analysis.intelligence.pqc.pipeline import PQCEngine
from analysis.intelligence.risk.pipeline import RiskEngine
from analysis.discovery.repository_scanner import RepositoryScanner
from tests.conftest import DEMO_REPOSITORY_PATH


def _independent_ground_truth():
    """
    Independently run the exact same engines the API's scan_service uses,
    outside of any API/persistence code, as the authority to compare against.
    """
    findings = RepositoryScanner().scan_repository(DEMO_REPOSITORY_PATH)
    evidence_results = EvidencePipeline().process_findings(findings, DEMO_REPOSITORY_PATH)
    confidence_results = ConfidencePipeline().process_evidence_results(evidence_results)
    risk_assessments = RiskEngine().assess_batch(findings, confidence_results, default_context=None)
    pqc_recommendations = PQCEngine().recommend_batch(findings, risk_assessments)
    return {f.id: f for f in findings}, risk_assessments, pqc_recommendations


def test_01_risk_classification_matches_engine_exactly(scanned_client):
    client, _ = scanned_client
    findings, risk_assessments, _ = _independent_ground_truth()

    for finding_id, expected_risk in risk_assessments.items():
        api_risk = client.get(f"/api/v1/findings/{finding_id}/risk").json()
        assert api_risk["overall_risk_classification"] == expected_risk.overall_risk_classification
        assert api_risk["assessment_state"] == expected_risk.assessment_state
        assert api_risk["quantum_urgency"] == expected_risk.quantum_urgency
        assert api_risk["cryptographic_severity"] == expected_risk.cryptographic_severity


def test_02_pqc_recommendation_matches_engine_exactly(scanned_client):
    client, _ = scanned_client
    findings, risk_assessments, pqc_recommendations = _independent_ground_truth()

    for finding_id, expected_pqc in pqc_recommendations.items():
        api_pqc = client.get(f"/api/v1/findings/{finding_id}/pqc").json()
        assert api_pqc["recommended_action"] == expected_pqc.recommended_action
        assert api_pqc["primary_candidate"] == expected_pqc.primary_candidate
        assert api_pqc["migration_strategy"] == expected_pqc.migration_strategy
        assert api_pqc["migration_priority"] == expected_pqc.migration_priority
        assert api_pqc["requires_manual_review"] == expected_pqc.requires_manual_review


def test_03_migration_priority_is_exact_passthrough_of_pqc(scanned_client):
    """
    Never recomputed: MigrationGuidance.migration_priority must equal
    PQCRecommendation.migration_priority character-for-character.
    """
    client, _ = scanned_client
    for item in client.get("/api/v1/findings", params={"page_size": 50}).json()["items"]:
        finding_id = item["finding"]["id"]
        pqc = client.get(f"/api/v1/findings/{finding_id}/pqc").json()
        migration = client.get(f"/api/v1/findings/{finding_id}/migration").json()["migration_guidance"]
        assert migration is not None
        assert migration["migration_priority"] == pqc["migration_priority"]


def test_04_manual_review_flag_preserved_verbatim(scanned_client):
    client, _ = scanned_client
    for item in client.get("/api/v1/findings", params={"page_size": 50}).json()["items"]:
        finding_id = item["finding"]["id"]
        pqc = client.get(f"/api/v1/findings/{finding_id}/pqc").json()
        detail = client.get(f"/api/v1/findings/{finding_id}").json()
        assert detail["pqc_recommendation"]["requires_manual_review"] == pqc["requires_manual_review"]


def test_05_uncertain_assessment_state_preserved_not_coerced(scanned_client):
    """
    If any persisted RiskAssessment is UNCERTAIN, the API must return
    'UNCERTAIN' verbatim -- never silently promoted to 'ASSESSED'.
    """
    client, _ = scanned_client
    _, risk_assessments, _ = _independent_ground_truth()
    uncertain_ids = [fid for fid, r in risk_assessments.items() if r.assessment_state == "UNCERTAIN"]

    for finding_id in uncertain_ids:
        api_risk = client.get(f"/api/v1/findings/{finding_id}/risk").json()
        assert api_risk["assessment_state"] == "UNCERTAIN"


def test_06_scanning_does_not_mutate_the_finding_object_identity_fields(scanned_client):
    """
    A finding's id/algorithm/operation/file/line as returned by the API must
    be byte-identical to what Discovery itself produced -- the API must not
    reformat, re-derive, or "clean up" any identity field.
    """
    client, _ = scanned_client
    findings = RepositoryScanner().scan_repository(DEMO_REPOSITORY_PATH)
    by_id = {f.id: f for f in findings}

    for item in client.get("/api/v1/findings", params={"page_size": 50}).json()["items"]:
        api_finding = item["finding"]
        original = by_id[api_finding["id"]]
        assert api_finding["algorithm"] == original.algorithm
        assert api_finding["operation"] == original.operation
        assert api_finding["file"] == original.file
        assert api_finding["line"] == original.line
        assert api_finding["purpose"] == original.purpose


def test_07_dashboard_counts_are_derived_not_reclassified(scanned_client):
    """
    The dashboard's quantum_vulnerable count must equal a plain count of
    persisted PQCRecommendation.quantum_vulnerability_status values -- not a
    fresh algorithm-name-based classification performed in the API layer.
    """
    client, _ = scanned_client
    _, _, pqc_recommendations = _independent_ground_truth()
    expected_quantum_vulnerable = sum(
        1 for p in pqc_recommendations.values() if p.quantum_vulnerability_status == "QUANTUM_VULNERABLE"
    )
    dashboard = client.get("/api/v1/dashboard/summary").json()
    assert dashboard["quantum_vulnerable"] == expected_quantum_vulnerable
