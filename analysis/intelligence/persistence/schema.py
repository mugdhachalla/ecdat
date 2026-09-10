"""
SQLite schema definition for the ECDAT persistence layer.

Authoritative source of truth for table shapes: docs/database_persistence_specification.md.

This module contains only DDL (data definition). It contains no
intelligence logic, no CRUD, and no knowledge of any specific ECDAT
contract object -- it defines column shapes only.

Design notes (see docs/database_persistence_specification.md for full
rationale):
- No ON DELETE CASCADE anywhere: deleting a repository/asset/finding that
  still has dependent rows fails loudly (SQLite's default NO ACTION
  behavior) rather than silently destroying historical intelligence.
- `findings` is keyed directly by ECDAT's own deterministic finding_id
  (never a second, unrelated identity) and is upserted: re-scanning an
  unchanged finding updates its mutable fields (e.g. line) in place, since
  finding_id is deliberately independent of line number.
- `risk_assessments` and `recommendations` are append-only history tables
  (surrogate autoincrement primary key, finding_id as a plain indexed
  column): every engine run inserts a new row rather than overwriting the
  previous result, per docs/risk_model_specification.md Section 17 ("a
  simple insert per analysis run is acceptable").
- `evidence` deduplicates on (finding_id, source, type, location,
  description) -- the exact same key EvidenceFusion already uses internally
  (analysis/intelligence/evidence/fusion.py) -- so re-persisting an
  unchanged evidence bundle never creates duplicate rows.
- No `scan_id` / analysis-run table: no existing ECDAT pipeline currently
  has this concept, and introducing one is explicitly out of scope for this
  MVP (see docs/database_persistence_specification.md, "Analysis Run / Scan
  ID" section). created_at timestamps plus the finding_id relationship
  already provide sufficient MVP history semantics; a nullable scan_id
  column can be added later without breaking this schema.
"""

import sqlite3
from typing import List

SCHEMA_STATEMENTS: List[str] = [
    # -------------------------------------------------------------------
    # repositories: a scanned repository. Stable id derived from its path
    # (see ids.compute_repository_id) so re-scanning the same path never
    # creates a duplicate row.
    # -------------------------------------------------------------------
    """
    CREATE TABLE IF NOT EXISTS repositories (
        id              TEXT PRIMARY KEY,
        name            TEXT NOT NULL,
        path            TEXT NOT NULL,
        created_at      TEXT NOT NULL,
        last_scanned_at TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_repositories_name ON repositories(name)",

    # -------------------------------------------------------------------
    # assets: a file discovered during scanning. Stable id derived from
    # (repository_id, path).
    # -------------------------------------------------------------------
    """
    CREATE TABLE IF NOT EXISTS assets (
        id            TEXT PRIMARY KEY,
        repository_id TEXT NOT NULL REFERENCES repositories(id),
        path          TEXT NOT NULL,
        asset_type    TEXT,
        UNIQUE (repository_id, path)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_assets_repository_id ON assets(repository_id)",

    # -------------------------------------------------------------------
    # findings: normalized CryptoFinding objects. Primary key IS the
    # ECDAT-generated finding_id itself -- no second surrogate identity.
    # -------------------------------------------------------------------
    """
    CREATE TABLE IF NOT EXISTS findings (
        finding_id       TEXT PRIMARY KEY,
        asset_id         TEXT NOT NULL REFERENCES assets(id),
        asset_label      TEXT NOT NULL,
        algorithm        TEXT NOT NULL,
        variant          TEXT,
        operation        TEXT NOT NULL,
        purpose          TEXT NOT NULL,
        file             TEXT NOT NULL,
        line             INTEGER NOT NULL,
        evidence_sources TEXT NOT NULL,
        created_at       TEXT NOT NULL,
        updated_at       TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_findings_asset_id ON findings(asset_id)",
    "CREATE INDEX IF NOT EXISTS idx_findings_algorithm ON findings(algorithm)",

    # -------------------------------------------------------------------
    # evidence: EvidenceItem rows supporting a finding. EvidenceItem has no
    # id field of its own, so this uses a surrogate autoincrement key.
    # -------------------------------------------------------------------
    """
    CREATE TABLE IF NOT EXISTS evidence (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        finding_id  TEXT NOT NULL REFERENCES findings(finding_id),
        source      TEXT NOT NULL,
        type        TEXT NOT NULL,
        description TEXT NOT NULL,
        location    TEXT NOT NULL,
        strength    TEXT NOT NULL,
        created_at  TEXT NOT NULL,
        UNIQUE (finding_id, source, type, location, description)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_evidence_finding_id ON evidence(finding_id)",

    # -------------------------------------------------------------------
    # risk_assessments: RiskAssessment history for a finding (append-only).
    # Stores exactly what the Risk Engine produced; no recalculation here.
    # -------------------------------------------------------------------
    """
    CREATE TABLE IF NOT EXISTS risk_assessments (
        id                                  INTEGER PRIMARY KEY AUTOINCREMENT,
        finding_id                          TEXT NOT NULL REFERENCES findings(finding_id),
        model_version                       TEXT NOT NULL,
        cryptographic_severity              TEXT NOT NULL,
        quantum_urgency                     TEXT NOT NULL,
        quantum_exposure_ratio              REAL,
        contextual_priority_score           REAL NOT NULL,
        contextual_priority_classification  TEXT NOT NULL,
        overall_risk_classification         TEXT NOT NULL,
        confidence_score                    REAL NOT NULL,
        confidence_classification           TEXT NOT NULL,
        assessment_state                    TEXT NOT NULL,
        risk_factors                        TEXT NOT NULL,
        unknown_factors                     TEXT NOT NULL,
        explanation                         TEXT NOT NULL,
        created_at                          TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_risk_assessments_finding_id ON risk_assessments(finding_id)",

    # -------------------------------------------------------------------
    # recommendations: PQCRecommendation history for a finding (append-only).
    # Stores exactly what the PQC Engine produced; no mapping logic here.
    # -------------------------------------------------------------------
    """
    CREATE TABLE IF NOT EXISTS recommendations (
        id                            INTEGER PRIMARY KEY AUTOINCREMENT,
        finding_id                    TEXT NOT NULL REFERENCES findings(finding_id),
        model_version                 TEXT NOT NULL,
        input_algorithm               TEXT NOT NULL,
        input_variant                 TEXT,
        input_operation               TEXT NOT NULL,
        quantum_vulnerability_status  TEXT NOT NULL,
        recommended_action            TEXT NOT NULL,
        primary_candidate             TEXT,
        alternate_candidates          TEXT NOT NULL,
        migration_strategy            TEXT NOT NULL,
        migration_priority            TEXT NOT NULL,
        risk_assessment_state         TEXT NOT NULL,
        confidence_score              REAL NOT NULL,
        confidence_classification     TEXT NOT NULL,
        requires_manual_review        INTEGER NOT NULL,
        policy_references             TEXT NOT NULL,
        unknown_factors                TEXT NOT NULL,
        explanation                    TEXT NOT NULL,
        created_at                     TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_recommendations_finding_id ON recommendations(finding_id)",

    # -------------------------------------------------------------------
    # runtime_snapshots / runtime_observations: RuntimeSnapshot and its
    # RuntimeObservations (analysis/intelligence/contracts/runtime_contract.py).
    # Stores exactly what the Runtime Observer/pipeline produced; no
    # comparison, corroboration, or drift logic exists anywhere in this
    # file. Keyed directly by the contract's own deterministic
    # snapshot_id/observation id (SHA-256 prefixes of content, excluding
    # timestamp) -- never a second, unrelated identity -- so re-observing
    # an unchanged TLS/certificate state upserts onto the same row instead
    # of accumulating duplicates, while a genuinely different observation
    # (a changed cipher, cert, or TLS version) naturally gets a new id and
    # a new row, per docs/runtime_model_specification.md's id derivation.
    # -------------------------------------------------------------------
    """
    CREATE TABLE IF NOT EXISTS runtime_snapshots (
        id           TEXT PRIMARY KEY,
        captured_at  TEXT NOT NULL,
        model_version TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_runtime_snapshots_captured_at ON runtime_snapshots(captured_at)",

    """
    CREATE TABLE IF NOT EXISTS runtime_observations (
        id                        TEXT PRIMARY KEY,
        snapshot_id               TEXT NOT NULL REFERENCES runtime_snapshots(id),
        endpoint                  TEXT NOT NULL,
        tls_version                TEXT,
        cipher_suite               TEXT,
        certificate_subject        TEXT,
        certificate_issuer         TEXT,
        certificate_fingerprint    TEXT,
        certificate_not_before     TEXT,
        certificate_not_after      TEXT,
        key_type                   TEXT,
        key_size                   INTEGER,
        signature_algorithm        TEXT,
        derived_algorithms         TEXT NOT NULL,
        unavailable_fields         TEXT NOT NULL,
        observed_at                TEXT NOT NULL,
        observer_name              TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_runtime_observations_snapshot_id ON runtime_observations(snapshot_id)",
]


def create_schema(conn: sqlite3.Connection) -> None:
    """
    Idempotently create all ECDAT persistence tables and indexes.

    Running this multiple times against the same database is safe and
    never destroys existing data (every statement is IF NOT EXISTS).
    """
    with conn:
        for statement in SCHEMA_STATEMENTS:
            conn.execute(statement)
