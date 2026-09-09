"""
Unit tests for ECDAT persistence: database connection, schema creation,
transaction composition, serialization determinism, and error handling.

Uses temporary/in-memory SQLite databases exclusively -- never a user's
actual data/ecdat.db.
"""

from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from analysis.intelligence.persistence.database import connect, create_database, transaction
from analysis.intelligence.persistence.schema import SCHEMA_STATEMENTS, create_schema
from analysis.intelligence.persistence.serialization import dumps_dict, dumps_list, loads_dict, loads_list
from analysis.intelligence.persistence.repositories import save_repository, get_repository
from analysis.intelligence.persistence.assets import save_asset
from analysis.intelligence.persistence.findings import save_finding
from analysis.normalization.findings import CryptoFinding


EXPECTED_TABLES = {
    "repositories", "assets", "findings", "evidence",
    "risk_assessments", "recommendations",
}


class TestDatabaseCreation(unittest.TestCase):
    def test_01_create_database_in_memory(self):
        conn = create_database(":memory:")
        self.assertIsInstance(conn, sqlite3.Connection)

    def test_02_create_database_creates_parent_directory(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "nested" / "dir" / "ecdat.db"
            self.assertFalse(db_path.parent.exists())
            conn = create_database(db_path)
            self.assertTrue(db_path.parent.exists())
            self.assertTrue(db_path.exists())
            conn.close()

    def test_03_foreign_keys_enabled(self):
        conn = connect(":memory:")
        row = conn.execute("PRAGMA foreign_keys").fetchone()
        self.assertEqual(row[0], 1)

    def test_04_row_factory_is_sqlite_row(self):
        conn = connect(":memory:")
        self.assertEqual(conn.row_factory, sqlite3.Row)


class TestSchemaCreation(unittest.TestCase):
    def setUp(self):
        self.conn = connect(":memory:")

    def _table_names(self):
        rows = self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
        return {r[0] for r in rows}

    def test_05_schema_creates_all_expected_tables(self):
        create_schema(self.conn)
        self.assertTrue(EXPECTED_TABLES.issubset(self._table_names()))

    def test_06_repeated_schema_initialization_is_safe(self):
        create_schema(self.conn)
        save_repository(self.conn, "demo", "/tmp/demo")
        create_schema(self.conn)
        create_schema(self.conn)
        # Existing data survives repeated schema initialization.
        repos = self.conn.execute("SELECT COUNT(*) FROM repositories").fetchone()[0]
        self.assertEqual(repos, 1)

    def test_07_schema_statements_are_all_idempotent_ddl(self):
        for statement in SCHEMA_STATEMENTS:
            self.assertTrue(
                "IF NOT EXISTS" in statement,
                f"Schema statement is not idempotent: {statement.strip()[:60]}",
            )


class TestForeignKeyEnforcement(unittest.TestCase):
    def setUp(self):
        self.conn = create_database(":memory:")

    def test_08_asset_with_unknown_repository_rejected(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute(
                "INSERT INTO assets (id, repository_id, path, asset_type) VALUES (?, ?, ?, ?)",
                ("asset_x", "nonexistent_repo", "a.py", "py"),
            )
            self.conn.commit()

    def test_09_finding_with_unknown_asset_rejected(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute(
                """INSERT INTO findings (finding_id, asset_id, asset_label, algorithm, variant,
                   operation, purpose, file, line, evidence_sources, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                ("crypto_x", "nonexistent_asset", "auth", "RSA", None, "SIGN", "AUTH", "a.py", 1, "[]", "now", "now"),
            )
            self.conn.commit()

    def test_10_evidence_with_unknown_finding_rejected(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute(
                """INSERT INTO evidence (finding_id, source, type, description, location, strength, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                ("nonexistent_finding", "SOURCE_CODE", "STATIC_CODE", "x", "a.py:1", "STRONG", "now"),
            )
            self.conn.commit()

    def test_11_risk_assessment_with_unknown_finding_rejected(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute(
                """INSERT INTO risk_assessments (finding_id, model_version, cryptographic_severity,
                   quantum_urgency, quantum_exposure_ratio, contextual_priority_score,
                   contextual_priority_classification, overall_risk_classification, confidence_score,
                   confidence_classification, assessment_state, risk_factors, unknown_factors,
                   explanation, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                ("nonexistent_finding", "ECDAT_RISK_V1", "HIGH", "MODERATE", 0.7, 0.5, "HIGH",
                 "HIGH", 0.9, "CONFIRMED", "ASSESSED", "{}", "[]", "x", "now"),
            )
            self.conn.commit()


class TestTransactionComposition(unittest.TestCase):
    def setUp(self):
        self.conn = create_database(":memory:")

    def test_12_standalone_save_commits_immediately(self):
        save_repository(self.conn, "demo", "/tmp/demo")
        # A brand new connection to the same in-memory db would not see this
        # (in-memory DBs are connection-scoped), but we can verify the write
        # is durable within this connection without an explicit extra commit.
        row = self.conn.execute("SELECT COUNT(*) FROM repositories").fetchone()
        self.assertEqual(row[0], 1)

    def test_13_composed_calls_share_one_transaction(self):
        with transaction(self.conn):
            repo_id = save_repository(self.conn, "demo", "/tmp/demo")
            asset_id = save_asset(self.conn, repo_id, "a.py")
            self.assertTrue(self.conn.in_transaction)
        self.assertFalse(self.conn.in_transaction)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0], 1)

    def test_14_transaction_rolls_back_on_exception(self):
        repo_id = save_repository(self.conn, "demo", "/tmp/demo")
        with self.assertRaises(ValueError):
            with transaction(self.conn):
                save_asset(self.conn, repo_id, "a.py")
                # Triggers the persistence layer's own validation error.
                save_asset(self.conn, repo_id, "")
        # The valid asset from the same transaction must NOT have been committed.
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0], 0)

    def test_15_ingest_rolls_back_entirely_on_failure(self):
        from analysis.intelligence.persistence.ingest import persist_analysis_result

        finding = CryptoFinding.create(
            asset="auth", algorithm="RSA", operation="SIGN", file_path="auth/auth.py", line=1, variant="2048"
        )
        with self.assertRaises(AttributeError):
            persist_analysis_result(
                self.conn, "demo", "/tmp/demo", finding,
                evidence_items=[object()],  # not an EvidenceItem -> fails loudly, not silently
            )
        # Nothing from this failed call should be visible: repository/asset/
        # finding all rolled back together.
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM repositories").fetchone()[0], 0)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0], 0)


class TestEmptyDatabaseBehavior(unittest.TestCase):
    def setUp(self):
        self.conn = create_database(":memory:")

    def test_16_get_repository_on_empty_database_returns_none(self):
        self.assertIsNone(get_repository(self.conn, "repo_doesnotexist"))

    def test_17_list_repositories_on_empty_database_returns_empty_list(self):
        from analysis.intelligence.persistence.repositories import list_repositories
        self.assertEqual(list_repositories(self.conn), [])

    def test_18_get_finding_on_empty_database_returns_none(self):
        from analysis.intelligence.persistence.findings import get_finding
        self.assertIsNone(get_finding(self.conn, "crypto_doesnotexist"))


class TestDeterministicSerialization(unittest.TestCase):
    def test_19_dumps_list_preserves_order(self):
        self.assertEqual(dumps_list(["b", "a", "c"]), '["b", "a", "c"]')

    def test_20_dumps_list_roundtrip(self):
        original = ("SLH-DSA", "ML-KEM")
        self.assertEqual(loads_list(dumps_list(original)), original)

    def test_21_loads_list_empty_string_yields_empty_tuple(self):
        self.assertEqual(loads_list(""), ())

    def test_22_dumps_dict_is_deterministic_regardless_of_key_order(self):
        d1 = {"b": 1, "a": 2}
        d2 = {"a": 2, "b": 1}
        self.assertEqual(dumps_dict(d1), dumps_dict(d2))

    def test_23_dumps_dict_roundtrip(self):
        original = {"quantum_urgency": "MODERATE", "normalized_quantum_urgency": 0.33}
        self.assertEqual(loads_dict(dumps_dict(original)), original)

    def test_24_serialization_never_uses_repr_or_pickle(self):
        # A regression guard: the JSON text must be parseable JSON, not a
        # Python repr() or pickle byte-stream.
        import json
        text = dumps_list(["ML-DSA"])
        parsed = json.loads(text)  # raises if it's not valid JSON
        self.assertEqual(parsed, ["ML-DSA"])


if __name__ == "__main__":
    unittest.main()
