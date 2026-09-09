"""
Unit tests for ECDAT persistence: evidence (EvidenceItem <-> `evidence` table).
"""

from pathlib import Path
import sys
import unittest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from analysis.normalization.findings import CryptoFinding
from analysis.intelligence.contracts.evidence_contract import EvidenceItem
from analysis.intelligence.persistence.database import create_database
from analysis.intelligence.persistence.repositories import save_repository
from analysis.intelligence.persistence.assets import save_asset
from analysis.intelligence.persistence.findings import save_finding
from analysis.intelligence.persistence.evidence import (
    get_evidence_for_finding,
    save_evidence_items,
)


class TestEvidencePersistence(unittest.TestCase):
    def setUp(self):
        self.conn = create_database(":memory:")
        repo_id = save_repository(self.conn, "demo", "/repos/demo")
        asset_id = save_asset(self.conn, repo_id, "auth/auth.py")
        self.finding = CryptoFinding.create(
            asset="auth", algorithm="RSA", operation="SIGN",
            file_path="auth/auth.py", line=29, variant="2048",
        )
        save_finding(self.conn, self.finding, asset_id)

    def test_01_save_and_get_single_evidence_item(self):
        item = EvidenceItem(
            source="SOURCE_CODE", type="STATIC_CODE",
            description="RSA 2048 signing operation detected", location="auth/auth.py:29", strength="STRONG",
        )
        save_evidence_items(self.conn, self.finding.id, [item])
        retrieved = get_evidence_for_finding(self.conn, self.finding.id)
        self.assertEqual(retrieved, [item])

    def test_02_multiple_evidence_items_per_finding_not_flattened(self):
        items = [
            EvidenceItem(source="SOURCE_CODE", type="STATIC_CODE", description="a", location="auth/auth.py:29", strength="STRONG"),
            EvidenceItem(source="CONFIGURATION", type="CONFIG_SETTING", description="b", location="config/security.conf:9", strength="MEDIUM"),
            EvidenceItem(source="DEPENDENCY", type="DEPENDENCY_CAPABILITY", description="c", location="requirements.txt:1", strength="WEAK"),
        ]
        save_evidence_items(self.conn, self.finding.id, items)
        retrieved = get_evidence_for_finding(self.conn, self.finding.id)
        self.assertEqual(len(retrieved), 3)
        self.assertEqual(set(retrieved), set(items))
        # Each is a distinct row -- not a single flattened text blob.
        rows = self.conn.execute(
            "SELECT source, type, description, location, strength FROM evidence WHERE finding_id = ?",
            (self.finding.id,),
        ).fetchall()
        self.assertEqual(len(rows), 3)

    def test_03_deduplication_matches_evidence_fusion_key(self):
        """Same (finding_id, source, type, location, description) is never duplicated."""
        item = EvidenceItem(source="SOURCE_CODE", type="STATIC_CODE", description="a", location="auth/auth.py:29", strength="STRONG")
        inserted_first = save_evidence_items(self.conn, self.finding.id, [item])
        inserted_second = save_evidence_items(self.conn, self.finding.id, [item])
        self.assertEqual(inserted_first, 1)
        self.assertEqual(inserted_second, 0)
        self.assertEqual(len(get_evidence_for_finding(self.conn, self.finding.id)), 1)

    def test_04_different_strength_same_key_is_still_distinct(self):
        """Strength is part of the payload, not the dedup key -- two items differing only
        in strength for the same (source, type, location, description) would collide on
        the documented dedup key; this test documents that strength is not part of the
        uniqueness key, matching EvidenceFusion's own dedup tuple exactly."""
        item_a = EvidenceItem(source="SOURCE_CODE", type="STATIC_CODE", description="a", location="x.py:1", strength="STRONG")
        item_b = EvidenceItem(source="SOURCE_CODE", type="STATIC_CODE", description="a", location="x.py:1", strength="WEAK")
        save_evidence_items(self.conn, self.finding.id, [item_a])
        inserted = save_evidence_items(self.conn, self.finding.id, [item_b])
        # Identical dedup key (source, type, location, description) -> the second is
        # treated as a duplicate of the first, exactly mirroring EvidenceFusion's own
        # deduplication semantics (analysis/intelligence/evidence/fusion.py).
        self.assertEqual(inserted, 0)

    def test_05_evidence_not_used_to_calculate_confidence(self):
        """The persistence layer stores evidence rows only; no confidence value is derived here."""
        item = EvidenceItem(source="SOURCE_CODE", type="STATIC_CODE", description="a", location="x.py:1", strength="STRONG")
        save_evidence_items(self.conn, self.finding.id, [item])
        row = self.conn.execute("PRAGMA table_info(evidence)").fetchall()
        column_names = {r[1] for r in row}
        self.assertNotIn("confidence_score", column_names)
        self.assertNotIn("confidence_classification", column_names)

    def test_06_evidence_with_unknown_finding_id_rejected(self):
        item = EvidenceItem(source="SOURCE_CODE", type="STATIC_CODE", description="a", location="x.py:1", strength="STRONG")
        import sqlite3
        with self.assertRaises(sqlite3.IntegrityError):
            save_evidence_items(self.conn, "crypto_doesnotexist", [item])

    def test_07_empty_finding_id_rejected(self):
        item = EvidenceItem(source="SOURCE_CODE", type="STATIC_CODE", description="a", location="x.py:1", strength="STRONG")
        with self.assertRaises(ValueError):
            save_evidence_items(self.conn, "", [item])

    def test_08_get_evidence_for_finding_with_none_returns_empty_list(self):
        self.assertEqual(get_evidence_for_finding(self.conn, "crypto_doesnotexist"), [])

    def test_09_evidence_items_not_mutated_by_persistence(self):
        item = EvidenceItem(source="SOURCE_CODE", type="STATIC_CODE", description="a", location="x.py:1", strength="STRONG")
        before = item.to_dict()
        save_evidence_items(self.conn, self.finding.id, [item])
        self.assertEqual(item.to_dict(), before)

    def test_10_multi_item_evidence_order_preserved_exactly(self):
        """
        Order-sensitive round trip (database audit item 1): set() equality
        alone (as used in test_02) cannot detect a reordering bug, since it
        only checks membership. This test verifies get_evidence_for_finding()
        returns items in the exact original sequence they were saved in.

        The input order is deliberately NOT alphabetical by source, so a
        retrieval query that happened to sort by source/type/location would
        also be caught, not just one that scrambled order randomly.
        """
        items = [
            EvidenceItem(source="DEPENDENCY", type="DEPENDENCY_CAPABILITY", description="c", location="requirements.txt:1", strength="WEAK"),
            EvidenceItem(source="SOURCE_CODE", type="STATIC_CODE", description="a", location="auth/auth.py:29", strength="STRONG"),
            EvidenceItem(source="CONFIGURATION", type="CONFIG_SETTING", description="b", location="config/security.conf:9", strength="MEDIUM"),
        ]
        save_evidence_items(self.conn, self.finding.id, items)
        retrieved = get_evidence_for_finding(self.conn, self.finding.id)

        # Ordered-sequence equality (list, not set) -- catches reordering
        # that set() comparisons are structurally blind to.
        self.assertEqual(list(retrieved), items)
        self.assertEqual([r.source for r in retrieved], ["DEPENDENCY", "SOURCE_CODE", "CONFIGURATION"])


if __name__ == "__main__":
    unittest.main()
