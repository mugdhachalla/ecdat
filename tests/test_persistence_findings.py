"""
Unit tests for ECDAT persistence: findings (CryptoFinding <-> `findings` table).
"""

from pathlib import Path
import sys
import unittest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from analysis.normalization.findings import CryptoFinding
from analysis.intelligence.persistence.database import create_database
from analysis.intelligence.persistence.repositories import save_repository
from analysis.intelligence.persistence.assets import save_asset
from analysis.intelligence.persistence.findings import (
    get_finding,
    list_findings_for_asset,
    list_findings_for_repository,
    save_finding,
)


class TestFindingPersistence(unittest.TestCase):
    def setUp(self):
        self.conn = create_database(":memory:")
        self.repo_id = save_repository(self.conn, "demo", "/repos/demo")
        self.asset_id = save_asset(self.conn, self.repo_id, "auth/auth.py")

    def _rsa_finding(self, line=29):
        return CryptoFinding.create(
            asset="auth", algorithm="RSA", operation="SIGN",
            file_path="auth/auth.py", line=line, variant="2048",
        )

    def test_01_save_and_get_finding(self):
        finding = self._rsa_finding()
        save_finding(self.conn, finding, self.asset_id)
        retrieved = get_finding(self.conn, finding.id)
        self.assertEqual(retrieved, finding)

    def test_02_finding_id_preserved_verbatim(self):
        """The ECDAT-generated finding.id is the primary key -- no second identity is invented."""
        finding = self._rsa_finding()
        persisted_id = save_finding(self.conn, finding, self.asset_id)
        self.assertEqual(persisted_id, finding.id)
        row = self.conn.execute(
            "SELECT finding_id FROM findings WHERE finding_id = ?", (finding.id,)
        ).fetchone()
        self.assertIsNotNone(row)

    def test_03_finding_id_unaffected_by_line_number(self):
        """Re-persisting the same finding at a different line updates in place, not duplicated."""
        finding_line_10 = self._rsa_finding(line=10)
        finding_line_50 = self._rsa_finding(line=50)
        self.assertEqual(finding_line_10.id, finding_line_50.id)

        save_finding(self.conn, finding_line_10, self.asset_id)
        save_finding(self.conn, finding_line_50, self.asset_id)

        count = self.conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        self.assertEqual(count, 1)
        retrieved = get_finding(self.conn, finding_line_10.id)
        self.assertEqual(retrieved.line, 50)

    def test_04_variant_none_preserved(self):
        finding = CryptoFinding.create(
            asset="legacy", algorithm="SHA1", operation="HASH", file_path="legacy/legacy.py", line=18,
        )
        save_finding(self.conn, finding, self.asset_id)
        retrieved = get_finding(self.conn, finding.id)
        self.assertIsNone(retrieved.variant)

    def test_05_evidence_sources_list_roundtrip(self):
        finding = self._rsa_finding()
        self.assertEqual(finding.evidence_sources, ["SOURCE_CODE"])
        save_finding(self.conn, finding, self.asset_id)
        retrieved = get_finding(self.conn, finding.id)
        self.assertEqual(retrieved.evidence_sources, ["SOURCE_CODE"])

    def test_06_multiple_findings_per_asset(self):
        rsa = self._rsa_finding()
        sha256 = CryptoFinding.create(
            asset="auth", algorithm="SHA256", operation="HASH", file_path="auth/auth.py", line=40,
        )
        save_finding(self.conn, rsa, self.asset_id)
        save_finding(self.conn, sha256, self.asset_id)
        findings = list_findings_for_asset(self.conn, self.asset_id)
        self.assertEqual(len(findings), 2)
        self.assertEqual({f.algorithm for f in findings}, {"RSA", "SHA256"})

    def test_07_list_findings_for_repository_across_assets(self):
        asset2 = save_asset(self.conn, self.repo_id, "payments/payments.py")
        aes = CryptoFinding.create(
            asset="payments", algorithm="AES", operation="ENCRYPT",
            file_path="payments/payments.py", line=25, variant="256",
        )
        save_finding(self.conn, self._rsa_finding(), self.asset_id)
        save_finding(self.conn, aes, asset2)

        findings = list_findings_for_repository(self.conn, self.repo_id)
        self.assertEqual(len(findings), 2)
        self.assertEqual({f.algorithm for f in findings}, {"RSA", "AES"})

    def test_08_empty_algorithm_rejected(self):
        from types import SimpleNamespace
        finding = SimpleNamespace(id="crypto_x", asset="auth", algorithm="", variant=None,
                                   operation="SIGN", purpose="AUTH", file="a.py", line=1, evidence_sources=[])
        with self.assertRaises(ValueError):
            save_finding(self.conn, finding, self.asset_id)

    def test_09_empty_finding_id_rejected(self):
        from types import SimpleNamespace
        finding = SimpleNamespace(id="", asset="auth", algorithm="RSA", variant=None,
                                   operation="SIGN", purpose="AUTH", file="a.py", line=1, evidence_sources=[])
        with self.assertRaises(ValueError):
            save_finding(self.conn, finding, self.asset_id)

    def test_10_get_nonexistent_finding_returns_none(self):
        self.assertIsNone(get_finding(self.conn, "crypto_nonexistent"))

    def test_11_finding_not_mutated_by_persistence(self):
        finding = self._rsa_finding()
        before = dict(vars(finding))
        save_finding(self.conn, finding, self.asset_id)
        self.assertEqual(dict(vars(finding)), before)

    def test_12_asset_label_preserved(self):
        """CryptoFinding.asset (Discovery's logical grouping label) is preserved distinctly from the assets table."""
        finding = self._rsa_finding()
        save_finding(self.conn, finding, self.asset_id)
        retrieved = get_finding(self.conn, finding.id)
        self.assertEqual(retrieved.asset, "auth")

    def test_13_empty_purpose_rejected(self):
        """Optional consistency fix (database audit item 5): purpose is now
        validated the same way algorithm and operation already are."""
        from types import SimpleNamespace
        finding = SimpleNamespace(id="crypto_x", asset="auth", algorithm="RSA", variant=None,
                                   operation="SIGN", purpose="", file="a.py", line=1, evidence_sources=[])
        with self.assertRaises(ValueError):
            save_finding(self.conn, finding, self.asset_id)


if __name__ == "__main__":
    unittest.main()
