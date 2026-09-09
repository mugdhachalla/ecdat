"""
Unit tests for ECDAT persistence: repositories and assets.
"""

from pathlib import Path
import sys
import unittest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from analysis.intelligence.persistence.database import create_database
from analysis.intelligence.persistence.repositories import (
    get_repository,
    list_repositories,
    save_repository,
)
from analysis.intelligence.persistence.assets import (
    get_asset,
    get_assets_for_repository,
    save_asset,
)


class TestRepositoryPersistence(unittest.TestCase):
    def setUp(self):
        self.conn = create_database(":memory:")

    def test_01_save_and_get_repository(self):
        repo_id = save_repository(self.conn, "ecdat-demo", "/repos/ecdat-demo")
        record = get_repository(self.conn, repo_id)
        self.assertIsNotNone(record)
        self.assertEqual(record["name"], "ecdat-demo")
        self.assertEqual(record["path"], "/repos/ecdat-demo")
        self.assertIsNotNone(record["created_at"])
        self.assertIsNotNone(record["last_scanned_at"])

    def test_02_repository_id_is_stable_across_saves(self):
        id1 = save_repository(self.conn, "demo", "/repos/demo")
        id2 = save_repository(self.conn, "demo", "/repos/demo")
        self.assertEqual(id1, id2)
        # Re-saving must not create a second row.
        self.assertEqual(len(list_repositories(self.conn)), 1)

    def test_03_repository_path_not_assumed_globally_unique_by_name(self):
        """Two different paths with the same display name are distinct repositories."""
        id1 = save_repository(self.conn, "demo", "/repos/demo-a")
        id2 = save_repository(self.conn, "demo", "/repos/demo-b")
        self.assertNotEqual(id1, id2)
        self.assertEqual(len(list_repositories(self.conn)), 2)

    def test_04_rescanning_updates_last_scanned_at(self):
        repo_id = save_repository(self.conn, "demo", "/repos/demo")
        first = get_repository(self.conn, repo_id)
        save_repository(self.conn, "demo", "/repos/demo")
        second = get_repository(self.conn, repo_id)
        self.assertEqual(first["created_at"], second["created_at"])
        self.assertIsNotNone(second["last_scanned_at"])

    def test_05_empty_name_rejected(self):
        with self.assertRaises(ValueError):
            save_repository(self.conn, "", "/repos/demo")

    def test_06_empty_path_rejected(self):
        with self.assertRaises(ValueError):
            save_repository(self.conn, "demo", "")

    def test_07_get_nonexistent_repository_returns_none(self):
        self.assertIsNone(get_repository(self.conn, "repo_nonexistent"))

    def test_08_list_repositories(self):
        save_repository(self.conn, "a", "/repos/a")
        save_repository(self.conn, "b", "/repos/b")
        names = {r["name"] for r in list_repositories(self.conn)}
        self.assertEqual(names, {"a", "b"})


class TestAssetPersistence(unittest.TestCase):
    def setUp(self):
        self.conn = create_database(":memory:")
        self.repo_id = save_repository(self.conn, "demo", "/repos/demo")

    def test_09_save_and_get_asset(self):
        asset_id = save_asset(self.conn, self.repo_id, "auth/auth.py")
        record = get_asset(self.conn, asset_id)
        self.assertIsNotNone(record)
        self.assertEqual(record["repository_id"], self.repo_id)
        self.assertEqual(record["path"], "auth/auth.py")

    def test_10_asset_type_derived_from_extension_when_not_given(self):
        asset_id = save_asset(self.conn, self.repo_id, "auth/auth.py")
        record = get_asset(self.conn, asset_id)
        self.assertEqual(record["asset_type"], "py")

    def test_11_asset_type_explicit_override(self):
        asset_id = save_asset(self.conn, self.repo_id, "auth/auth.py", asset_type="python_source")
        record = get_asset(self.conn, asset_id)
        self.assertEqual(record["asset_type"], "python_source")

    def test_12_asset_id_stable_and_idempotent(self):
        id1 = save_asset(self.conn, self.repo_id, "auth/auth.py")
        id2 = save_asset(self.conn, self.repo_id, "auth/auth.py")
        self.assertEqual(id1, id2)
        self.assertEqual(len(get_assets_for_repository(self.conn, self.repo_id)), 1)

    def test_13_multiple_assets_per_repository(self):
        save_asset(self.conn, self.repo_id, "auth/auth.py")
        save_asset(self.conn, self.repo_id, "payments/payments.py")
        save_asset(self.conn, self.repo_id, "legacy/legacy.py")
        assets = get_assets_for_repository(self.conn, self.repo_id)
        self.assertEqual(len(assets), 3)
        self.assertEqual({a["path"] for a in assets}, {"auth/auth.py", "payments/payments.py", "legacy/legacy.py"})

    def test_14_empty_path_rejected(self):
        with self.assertRaises(ValueError):
            save_asset(self.conn, self.repo_id, "")

    def test_15_empty_repository_id_rejected(self):
        with self.assertRaises(ValueError):
            save_asset(self.conn, "", "auth/auth.py")

    def test_16_get_nonexistent_asset_returns_none(self):
        self.assertIsNone(get_asset(self.conn, "asset_nonexistent"))

    def test_17_asset_without_extension_has_none_type(self):
        asset_id = save_asset(self.conn, self.repo_id, "Dockerfile")
        record = get_asset(self.conn, asset_id)
        self.assertIsNone(record["asset_type"])


if __name__ == "__main__":
    unittest.main()
