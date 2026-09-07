"""
Comprehensive Test Suite for ECDAT Step 2: Evidence Layer.

Covers:
1. SOURCE_CODE evidence generation without speculative claims.
2. Semantic CONFIGURATION matching with precise descriptions.
3. Absence of configuration does NOT imply non-usage or "unused" status.
4. DEPENDENCY evidence represents library capability, not algorithm usage.
5. Multi-source fusion into canonical EvidenceResult.
6. Deterministic evidence deduplication.
7. Distinct observations preserved.
8. Source independence preserved (no flattening).
9. Graceful error handling for missing files.
10. Strict finding_id preservation.
11. Repository-relative location formatting.
12. Canonical contract JSON serialization roundtrip.
13. End-to-end integration with demo repository findings.
"""

import json
from pathlib import Path
import sys
import tempfile
import unittest

# Ensure project root is on sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from analysis.discovery.repository_scanner import RepositoryScanner
from analysis.intelligence.contracts import EvidenceItem, EvidenceResult, EvidenceSource
from analysis.intelligence.evidence import (
    SourceCodeEvidenceCollector,
    ConfigurationEvidenceCollector,
    DependencyEvidenceCollector,
    EvidenceFusion,
    EvidencePipeline,
)
from analysis.normalization.findings import CryptoFinding


class TestEvidenceLayer(unittest.TestCase):
    """Test suite verifying the Evidence Layer implementation."""

    @classmethod
    def setUpClass(cls):
        cls.demo_repo_path = PROJECT_ROOT / "demo_repository"
        assert cls.demo_repo_path.exists(), f"Demo repository not found at {cls.demo_repo_path}"
        cls.scanner = RepositoryScanner()
        cls.findings = cls.scanner.scan_repository(cls.demo_repo_path)
        cls.findings_by_algo = {f.algorithm: f for f in cls.findings}

    def test_01_source_code_collector(self):
        """Verify SOURCE_CODE evidence uses factual description without speculative AST claims."""
        finding = self.findings_by_algo["RSA"]
        collector = SourceCodeEvidenceCollector()
        items = collector.collect(finding, self.demo_repo_path)

        self.assertEqual(len(items), 1)
        item = items[0]
        self.assertEqual(item.source, "SOURCE_CODE")
        self.assertEqual(item.type, "STATIC_CODE")
        self.assertEqual(item.strength, "STRONG")
        self.assertEqual(item.location, "auth/auth.py:29")
        self.assertIn("identified by static source analysis", item.description)
        self.assertNotIn("direct AST call", item.description)

    def test_02_configuration_collector_semantic_matching(self):
        """Verify semantic config matching and precise setting descriptions."""
        finding_rsa = self.findings_by_algo["RSA"]
        collector = ConfigurationEvidenceCollector()
        items_rsa = collector.collect(finding_rsa, self.demo_repo_path)

        self.assertGreaterEqual(len(items_rsa), 1)
        for item in items_rsa:
            self.assertEqual(item.source, "CONFIGURATION")
            self.assertEqual(item.type, "CONFIG_SETTING")
            self.assertEqual(item.strength, "MEDIUM")
            self.assertTrue(item.location.startswith("config/security.conf:"))
            self.assertIn("Configuration setting '", item.description)
            self.assertIn("in section [", item.description)

        # AES finding should match AES settings and cipher suite
        finding_aes = self.findings_by_algo["AES"]
        items_aes = collector.collect(finding_aes, self.demo_repo_path)
        self.assertGreaterEqual(len(items_aes), 2)
        locations = {i.location for i in items_aes}
        self.assertIn("config/security.conf:10", locations)  # DATA_ENCRYPTION = AES256

    def test_03_absence_of_configuration_does_not_imply_non_usage(self):
        """Verify that absence of config evidence produces 0 config items and does NOT claim non-usage."""
        finding_tdes = self.findings_by_algo["TripleDES"]
        collector = ConfigurationEvidenceCollector()
        items_tdes = collector.collect(finding_tdes, self.demo_repo_path)

        # Must produce zero configuration items
        self.assertEqual(len(items_tdes), 0, "TripleDES must not have configuration evidence in demo repo")

        # Fusion must simply omit configuration source without claiming 'unused' or 'non-execution'
        fusion = EvidenceFusion()
        result = fusion.fuse_for_finding(finding_tdes, self.demo_repo_path)
        sources = {item.source for item in result.evidence_items}
        self.assertNotIn("CONFIGURATION", sources)
        self.assertIn("SOURCE_CODE", sources)

        for item in result.evidence_items:
            self.assertNotIn("unused", item.description.lower())
            self.assertNotIn("not used", item.description.lower())
            self.assertNotIn("unexecuted", item.description.lower())

    def test_04_dependency_collector_capability_not_usage(self):
        """Verify DEPENDENCY evidence explicitly represents library capability, NOT usage."""
        finding = self.findings_by_algo["RSA"]
        collector = DependencyEvidenceCollector()
        items = collector.collect(finding, self.demo_repo_path)

        self.assertGreaterEqual(len(items), 1)
        item = items[0]
        self.assertEqual(item.source, "DEPENDENCY")
        self.assertEqual(item.type, "DEPENDENCY_CAPABILITY")
        self.assertEqual(item.strength, "WEAK")
        self.assertEqual(item.location, "requirements.txt:1")
        self.assertIn("provides capability for RSA operations", item.description)
        self.assertNotIn("actively used", item.description.lower())
        self.assertNotIn("executed", item.description.lower())

    def test_05_multi_source_fusion(self):
        """Verify EvidenceFusion aggregates multiple sources into EvidenceResult."""
        finding_rsa = self.findings_by_algo["RSA"]
        fusion = EvidenceFusion()
        result = fusion.fuse_for_finding(finding_rsa, self.demo_repo_path)

        self.assertIsInstance(result, EvidenceResult)
        self.assertEqual(result.finding_id, finding_rsa.id)
        sources = {item.source for item in result.evidence_items}
        self.assertTrue({"SOURCE_CODE", "CONFIGURATION", "DEPENDENCY"}.issubset(sources))

    def test_06_evidence_deduplication(self):
        """Verify that identical evidence items are deterministically deduplicated."""
        finding = self.findings_by_algo["SHA1"]
        duplicate_collector = SourceCodeEvidenceCollector()
        # Fusion with duplicate collectors
        fusion = EvidenceFusion(collectors=[duplicate_collector, duplicate_collector])
        result = fusion.fuse_for_finding(finding, self.demo_repo_path)

        # Even with two identical collectors, duplicate item must be deduplicated to 1
        source_items = [i for i in result.evidence_items if i.source == "SOURCE_CODE"]
        self.assertEqual(len(source_items), 1)

    def test_07_distinct_items_preserved(self):
        """Verify distinct configuration settings are both preserved."""
        finding_rsa = self.findings_by_algo["RSA"]
        fusion = EvidenceFusion()
        result = fusion.fuse_for_finding(finding_rsa, self.demo_repo_path)

        config_items = [i for i in result.evidence_items if i.source == "CONFIGURATION"]
        # security.conf has both SIGNATURE_ALGORITHM = RSA2048 (line 9) and KEY_SIZE_RSA = 2048 (line 15)
        self.assertGreaterEqual(len(config_items), 2)
        locations = {item.location for item in config_items}
        self.assertIn("config/security.conf:9", locations)
        self.assertIn("config/security.conf:15", locations)

    def test_08_source_independence_preserved(self):
        """Verify evidence sources remain distinct and are not collapsed into strings."""
        pipeline = EvidencePipeline()
        results = pipeline.process_findings(self.findings, self.demo_repo_path)

        for fid, res in results.items():
            for item in res.evidence_items:
                self.assertIn(item.source, ("SOURCE_CODE", "CONFIGURATION", "DEPENDENCY"))
                self.assertIsInstance(item, EvidenceItem)

    def test_09_graceful_missing_files_handling(self):
        """Verify collectors degrade gracefully when repository lacks config or requirements."""
        with tempfile.TemporaryDirectory() as tmpdir:
            empty_repo = Path(tmpdir)
            finding = self.findings_by_algo["RSA"]
            pipeline = EvidencePipeline()
            results = pipeline.process_findings([finding], empty_repo)

            self.assertIn(finding.id, results)
            res = results[finding.id]
            # Should have SOURCE_CODE from finding, but 0 config and 0 dependency
            self.assertEqual(len(res.evidence_items), 1)
            self.assertEqual(res.evidence_items[0].source, "SOURCE_CODE")

    def test_10_finding_id_preservation(self):
        """Verify EvidenceResult strictly preserves finding_id."""
        pipeline = EvidencePipeline()
        results = pipeline.process_findings(self.findings, self.demo_repo_path)

        for finding in self.findings:
            self.assertIn(finding.id, results)
            self.assertEqual(results[finding.id].finding_id, finding.id)

    def test_11_relative_locations(self):
        """Verify all evidence locations are repository-relative."""
        pipeline = EvidencePipeline()
        results = pipeline.process_findings(self.findings, self.demo_repo_path)

        for fid, res in results.items():
            for item in res.evidence_items:
                self.assertFalse(item.location.startswith("/"), f"Location must be relative: {item.location}")
                self.assertFalse(
                    item.location.startswith("demo_repository"),
                    f"Location must be relative to repo root: {item.location}"
                )
                self.assertIn(":", item.location, f"Location must include line number: {item.location}")

    def test_12_json_serialization_roundtrip(self):
        """Verify EvidenceResult serialization complies with shared contract."""
        pipeline = EvidencePipeline()
        results = pipeline.process_findings(self.findings, self.demo_repo_path)

        for fid, res in results.items():
            json_str = res.to_json()
            self.assertIsInstance(json_str, str)
            parsed = json.loads(json_str)
            self.assertEqual(parsed["finding_id"], fid)
            self.assertIsInstance(parsed["evidence_items"], list)

            # Deserialization roundtrip
            restored = EvidenceResult.from_json(json_str)
            self.assertEqual(restored, res)

    def test_13_demo_repository_integration(self):
        """End-to-end integration test running pipeline across all 5 demo cases."""
        pipeline = EvidencePipeline()
        results = pipeline.collect_for_repository(self.demo_repo_path)

        self.assertEqual(len(results), 5)
        rsa_finding = self.findings_by_algo["RSA"]
        rsa_res = results[rsa_finding.id]
        # RSA should have 4 items: 1 SOURCE_CODE + 2 CONFIGURATION + 1 DEPENDENCY
        self.assertEqual(len(rsa_res.evidence_items), 4)

        tdes_finding = self.findings_by_algo["TripleDES"]
        tdes_res = results[tdes_finding.id]
        # TripleDES should have 2 items: 1 SOURCE_CODE + 1 DEPENDENCY (0 CONFIGURATION)
        self.assertEqual(len(tdes_res.evidence_items), 2)


if __name__ == "__main__":
    unittest.main()

