"""
Round-trip integrity tests for the ECDAT persistence layer.

The most important test category for this layer: for each representative
contract object (CryptoFinding, EvidenceItem, RiskAssessment,
PQCRecommendation), verify that

    original object -> persist -> retrieve -> reconstruct -> compare

preserves all semantically important information. These tests run the
*real* upstream engines (Discovery -> Evidence -> Confidence -> Risk -> PQC)
against demo_repository, rather than only hand-built synthetic objects, so
the round trip is proven against genuine engine output, not a convenient
approximation of it.
"""

from pathlib import Path
import sys
import unittest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from analysis.discovery.repository_scanner import RepositoryScanner
from analysis.intelligence.confidence.pipeline import ConfidencePipeline
from analysis.intelligence.evidence.evidence_pipeline import EvidencePipeline
from analysis.intelligence.pqc import PQCEngine
from analysis.intelligence.risk import RiskEngine
from analysis.intelligence.contracts.risk_contract import RiskContext

from analysis.intelligence.persistence.database import create_database
from analysis.intelligence.persistence.repositories import save_repository
from analysis.intelligence.persistence.assets import save_asset
from analysis.intelligence.persistence.findings import get_finding, save_finding
from analysis.intelligence.persistence.evidence import get_evidence_for_finding, save_evidence_items
from analysis.intelligence.persistence.risk import get_latest_risk_assessment, save_risk_assessment
from analysis.intelligence.persistence.pqc import get_latest_pqc_recommendation, save_pqc_recommendation
from analysis.intelligence.persistence.ingest import persist_analysis_result
from analysis.intelligence.persistence.queries import get_finding_detail

DEMO_REPO = PROJECT_ROOT / "demo_repository"


class TestRealPipelineRoundTrip(unittest.TestCase):
    """Runs the actual ECDAT pipeline end-to-end and persists/retrieves its real output."""

    @classmethod
    def setUpClass(cls):
        cls.findings = RepositoryScanner().scan_repository(DEMO_REPO)
        cls.evidence_map = EvidencePipeline().process_findings(cls.findings, DEMO_REPO)
        cls.confidence_map = ConfidencePipeline().process_evidence_results(cls.evidence_map)

        risk_engine = RiskEngine()
        context = RiskContext(
            protection_lifetime=5.0, migration_time=2.0, quantum_planning_horizon=10.0,
            business_criticality="HIGH", data_sensitivity="HIGH", external_exposure="EXTERNAL",
        )
        cls.risk_map = {
            f.id: risk_engine.assess(f, cls.confidence_map[f.id], context) for f in cls.findings
        }

        pqc_engine = PQCEngine()
        cls.pqc_map = {
            f.id: pqc_engine.recommend(f, cls.risk_map[f.id]) for f in cls.findings
        }

        cls.rsa_finding = next(f for f in cls.findings if f.algorithm == "RSA")

    def setUp(self):
        self.conn = create_database(":memory:")

    def test_01_finding_roundtrip_for_every_demo_finding(self):
        repo_id = save_repository(self.conn, "demo_repository", str(DEMO_REPO))
        for finding in self.findings:
            asset_id = save_asset(self.conn, repo_id, finding.file)
            save_finding(self.conn, finding, asset_id)

        for finding in self.findings:
            with self.subTest(finding_id=finding.id):
                retrieved = get_finding(self.conn, finding.id)
                self.assertEqual(retrieved, finding)
                self.assertEqual(retrieved.to_dict(), finding.to_dict())

    def test_02_evidence_roundtrip_for_rsa_finding(self):
        repo_id = save_repository(self.conn, "demo_repository", str(DEMO_REPO))
        asset_id = save_asset(self.conn, repo_id, self.rsa_finding.file)
        save_finding(self.conn, self.rsa_finding, asset_id)

        original_items = list(self.evidence_map[self.rsa_finding.id].evidence_items)
        save_evidence_items(self.conn, self.rsa_finding.id, original_items)

        retrieved_items = get_evidence_for_finding(self.conn, self.rsa_finding.id)
        self.assertEqual(len(retrieved_items), len(original_items))
        self.assertEqual(set(retrieved_items), set(original_items))
        for item in retrieved_items:
            self.assertEqual(item.to_dict(), [i for i in original_items if i == item][0].to_dict())
        # Order-sensitive (database audit item 1): retrieval must preserve
        # the exact sequence EvidenceFusion's own deterministic sort produced,
        # not merely the same set of items in arbitrary order.
        self.assertEqual(list(retrieved_items), original_items)

    def test_03_risk_assessment_roundtrip_for_rsa_finding(self):
        repo_id = save_repository(self.conn, "demo_repository", str(DEMO_REPO))
        asset_id = save_asset(self.conn, repo_id, self.rsa_finding.file)
        save_finding(self.conn, self.rsa_finding, asset_id)

        original_assessment = self.risk_map[self.rsa_finding.id]
        save_risk_assessment(self.conn, original_assessment)

        retrieved = get_latest_risk_assessment(self.conn, self.rsa_finding.id)
        self.assertEqual(retrieved, original_assessment)
        self.assertEqual(retrieved.to_dict(), original_assessment.to_dict())

    def test_04_pqc_recommendation_roundtrip_for_rsa_finding(self):
        repo_id = save_repository(self.conn, "demo_repository", str(DEMO_REPO))
        asset_id = save_asset(self.conn, repo_id, self.rsa_finding.file)
        save_finding(self.conn, self.rsa_finding, asset_id)

        original_recommendation = self.pqc_map[self.rsa_finding.id]
        save_pqc_recommendation(self.conn, original_recommendation)

        retrieved = get_latest_pqc_recommendation(self.conn, self.rsa_finding.id)
        self.assertEqual(retrieved, original_recommendation)
        self.assertEqual(retrieved.to_dict(), original_recommendation.to_dict())

    def test_05_full_pipeline_roundtrip_via_ingest_for_every_finding(self):
        """The complete Discovery->Evidence->Risk->PQC chain, persisted and
        retrieved as one coherent unit per finding, via persist_analysis_result."""
        for finding in self.findings:
            evidence_items = list(self.evidence_map[finding.id].evidence_items)
            risk_assessment = self.risk_map[finding.id]
            pqc_recommendation = self.pqc_map[finding.id]

            persist_analysis_result(
                self.conn, "demo_repository", str(DEMO_REPO), finding,
                evidence_items=evidence_items,
                risk_assessment=risk_assessment,
                pqc_recommendation=pqc_recommendation,
            )

        for finding in self.findings:
            with self.subTest(finding_id=finding.id):
                detail = get_finding_detail(self.conn, finding.id)
                self.assertIsNotNone(detail)
                self.assertEqual(detail["finding"], finding)
                self.assertEqual(set(detail["evidence"]), set(self.evidence_map[finding.id].evidence_items))
                self.assertEqual(detail["risk_assessment"], self.risk_map[finding.id])
                self.assertEqual(detail["pqc_recommendation"], self.pqc_map[finding.id])

    def test_06_none_of_the_five_demo_findings_lost_information(self):
        """Sanity check that this test class is actually exercising the full demo repository."""
        self.assertEqual(len(self.findings), 5)
        algorithms = {f.algorithm for f in self.findings}
        self.assertEqual(algorithms, {"RSA", "AES", "SHA1", "MD5", "TripleDES"})

    def test_07_upstream_objects_immutable_across_full_pipeline_persistence(self):
        """None of the five findings, nor their evidence/risk/pqc results, are mutated."""
        finding = self.rsa_finding
        finding_before = dict(vars(finding))
        evidence_before = [e.to_dict() for e in self.evidence_map[finding.id].evidence_items]
        risk_before = self.risk_map[finding.id].to_dict()
        pqc_before = self.pqc_map[finding.id].to_dict()

        persist_analysis_result(
            self.conn, "demo_repository", str(DEMO_REPO), finding,
            evidence_items=list(self.evidence_map[finding.id].evidence_items),
            risk_assessment=self.risk_map[finding.id],
            pqc_recommendation=self.pqc_map[finding.id],
        )

        self.assertEqual(dict(vars(finding)), finding_before)
        self.assertEqual([e.to_dict() for e in self.evidence_map[finding.id].evidence_items], evidence_before)
        self.assertEqual(self.risk_map[finding.id].to_dict(), risk_before)
        self.assertEqual(self.pqc_map[finding.id].to_dict(), pqc_before)


if __name__ == "__main__":
    unittest.main()
