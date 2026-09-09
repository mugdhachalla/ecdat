# ECDAT Database and Persistence Layer Specification

**ECDAT — Enterprise Cryptographic Discovery & Analysis Tool (SIH 2026 PS 164)**

---

## 1. Purpose

The Database and Persistence Layer stores the outputs of the existing
ECDAT intelligence pipeline (Discovery → Evidence → Confidence → Risk →
PQC) so the Dashboard and future Migration Guidance work can consume
persistent data, instead of re-running the full pipeline on every read.

The governing architectural rule, applied throughout this layer:

> **INTELLIGENCE CALCULATES. DATABASE STORES. DASHBOARD READS.**

This layer is a persistence layer, not another intelligence engine. It
consumes `CryptoFinding`, `EvidenceItem`, `RiskAssessment`, and
`PQCRecommendation` objects strictly **read-only**, and never recalculates,
reinterprets, or overrides any value those engines produced.

---

## 2. Architecture

```mermaid
flowchart TD
    A[Discovery] --> B[Evidence]
    B --> C[Confidence]
    C --> D[Risk Engine]
    D -->|RiskAssessment| P[Persistence Layer]
    E[PQC Engine] -->|PQCRecommendation| P
    F[CryptoFinding] -.->|read-only| P
    G[EvidenceItem] -.->|read-only| P
    P[(SQLite<br/>data/ecdat.db)] --> Q[Dashboard]
    P --> R[Future Migration Guidance]

    style P fill:#eef,stroke:#448
    style Q fill:#f5f5f5,stroke:#999,stroke-dasharray: 5 5
    style R fill:#f5f5f5,stroke:#999,stroke-dasharray: 5 5
```

Package location: `analysis/intelligence/persistence/`, sibling to the
other intelligence layers, but architecturally distinct from all of them —
it is the only layer in this tree whose modules contain no decision logic.

```
analysis/intelligence/persistence/
├── __init__.py       -- public API re-exports
├── database.py         -- connection management, PRAGMA foreign_keys, transaction() composition
├── schema.py            -- DDL (CREATE TABLE / INDEX), create_schema()
├── ids.py                -- deterministic id generation for repositories/assets
├── serialization.py       -- deterministic JSON helpers (never pickle, never repr())
├── repositories.py         -- save_repository, get_repository, list_repositories
├── assets.py                -- save_asset, get_asset, get_assets_for_repository
├── findings.py                -- save_finding, get_finding, list_findings_for_{asset,repository}
├── evidence.py                 -- save_evidence_items, get_evidence_for_finding
├── risk.py                      -- save_risk_assessment, get_latest_risk_assessment, list_risk_assessments_for_finding
├── pqc.py                        -- save_pqc_recommendation, get_latest_pqc_recommendation, list_pqc_recommendations_for_finding
├── ingest.py                      -- persist_analysis_result(): one composed transaction
└── queries.py                      -- get_finding_detail, get_repository_overview (Dashboard-readiness)
```

---

## 3. Why SQLite Is Sufficient for the MVP

ECDAT is explicitly a **local-first** tool (`README.md` §60: *"ECDAT comes to
the data, not the data to ECDAT"*), and the Runtime layer already
established this precedent with its own local, file-based
`SnapshotStore` (`analysis/intelligence/runtime/snapshots/store.py`). A
single-user, single-machine MVP has no requirement for concurrent writers,
network access, or horizontal scaling — the entire dataset (a handful of
repositories, their findings, and layered intelligence results) comfortably
fits in one local file. SQLite gives us:

- Zero setup (no server process, no credentials, no network port).
- A single portable file (`data/ecdat.db`) that can be copied, inspected
  with any SQLite browser, or deleted and rebuilt from scratch.
- Full ACID transactions and foreign key enforcement, which is all the
  correctness this MVP needs.
- Python's `sqlite3` in the standard library — zero new dependencies.

PostgreSQL, MySQL, MongoDB, Redis, and any ORM (SQLAlchemy, Alembic,
Prisma) would add operational complexity (a server to run, credentials to
manage, a migration framework to learn) that this MVP does not need and
that nothing in the current codebase already requires. If ECDAT later needs
multi-user access, remote deployment, or heavy concurrent write load, that
is a deliberate, separate architectural decision — not a default this
layer should reach for prematurely.

---

## 4. Why the Database Does Not Contain Intelligence Logic

Every table in this schema stores the **result** of a decision an upstream
engine already made, never the decision itself. Concretely, nowhere in
`analysis/intelligence/persistence/` does any code branch on the *meaning*
of a stored value — there is no `if severity == "HIGH"`, no
`if algorithm == "RSA": candidate = "ML-DSA"`, no `if confidence > 0.8`.
Every `save_*()` function's job is limited to: validate that the required
identifying fields are non-empty, serialize structured fields
deterministically, and execute a parameterized SQL statement. Every
`get_*()`/`record_to_*()` function's job is limited to: read a row and
reconstruct the exact contract object it came from.

This is enforced both by design and by test:
`tests/test_persistence_risk.py::test_09_no_risk_math_in_persistence_layer`
and `tests/test_persistence_pqc.py::test_10_no_pqc_decision_logic_in_persistence_layer`
scan the actual module source for exactly this kind of conditional and
assert it is absent.

---

## 5. Schema

### 5.1 Entity-Relationship Overview

```mermaid
erDiagram
    repositories ||--o{ assets : "1 -> many"
    assets ||--o{ findings : "1 -> many"
    findings ||--o{ evidence : "1 -> many"
    findings ||--o{ risk_assessments : "1 -> many (history)"
    findings ||--o{ recommendations : "1 -> many (history)"
```

### 5.2 Tables

| Table | Primary key | Notes |
| :--- | :--- | :--- |
| `repositories` | `id` (`repo_<sha256[:12]>`, derived from path) | One row per unique scanned path. |
| `assets` | `id` (`asset_<sha256[:12]>`, derived from `repository_id:path`) | One row per unique scanned file within a repository. `UNIQUE(repository_id, path)`. |
| `findings` | `finding_id` (ECDAT's own deterministic id, preserved verbatim) | **No second identity is generated.** Upserted: a re-scan updates mutable fields in place. |
| `evidence` | surrogate `id` (autoincrement) | `EvidenceItem` has no id of its own. `UNIQUE(finding_id, source, type, location, description)` for deduplication. |
| `risk_assessments` | surrogate `id` (autoincrement) | **Append-only** — one row per Risk Engine run. |
| `recommendations` | surrogate `id` (autoincrement) | **Append-only** — one row per PQC Engine run. |

Full column-level DDL lives in
[`analysis/intelligence/persistence/schema.py`](../analysis/intelligence/persistence/schema.py)
and is not duplicated here; that file is the single source of truth for
column names and types.

### 5.3 Design Decisions Worth Explaining

- **No `ON DELETE CASCADE` anywhere.** Deleting a repository/asset/finding
  that still has dependent rows fails loudly (SQLite's default `NO ACTION`
  behavior) rather than silently destroying historical intelligence — this
  directly implements the specification's "prefer preserving historical
  intelligence" requirement.
- **`findings` is upserted, not append-only.** A `CryptoFinding`'s identity
  (`finding_id`) is already deterministic and, crucially, **independent of
  line number** (`analysis/normalization/id_generator.py`). Re-scanning an
  unchanged piece of code yields the same `finding_id`; the persistence
  layer therefore treats a repeat `save_finding()` call as an update (e.g.
  refreshing `line` if the code shifted) rather than a duplicate. This is
  distinct from `risk_assessments`/`recommendations`, which are genuinely
  historical — the same finding can be re-evaluated by Risk or PQC many
  times as models or context evolve, and each evaluation is preserved.
- **`evidence` deduplicates on the exact same key `EvidenceFusion` already
  uses** (`analysis/intelligence/evidence/fusion.py`:
  `(source, type, location, description)`), so re-persisting an unchanged
  evidence bundle for a finding never creates duplicate rows.
- **No `scan_id` / analysis-run table.** No existing ECDAT pipeline
  (`RepositoryScanner`, `EvidencePipeline`, `ConfidencePipeline`,
  `RiskEngine`, `PQCEngine`) currently has an analysis-run concept —
  each is a stateless, on-demand pipeline. Introducing a run/scan
  abstraction purely for this persistence layer would be new architecture
  the rest of ECDAT does not share, which the specification explicitly
  warns against ("do not create unnecessary complexity"). The
  `created_at` timestamp on every row plus the `finding_id` relationship
  already give sufficient MVP history semantics (see §5.2's
  history example in §6 below). A nullable `scan_id` column can be
  added to `findings`, `risk_assessments`, and `recommendations` later
  without any schema-breaking change, if/when a real pipeline-execution
  concept is introduced elsewhere in ECDAT.
- **Two distinct "asset" concepts, both preserved.** `CryptoFinding.asset`
  is Discovery's coarse logical grouping label (e.g. `"auth"` for anything
  under `auth/`); the `assets` table is about individual scanned **files**
  (e.g. `"auth/auth.py"`). Conflating them would lose information, so both
  are kept: the file-level concept as the `assets` table (per the
  specification's own field list), and the logical-grouping label as
  `findings.asset_label` (a plain preserved column, not a foreign key,
  since it is descriptive metadata rather than its own entity).
- **`asset_type` is derived, not invented.** When not explicitly given, it
  is the scanned file's own extension (e.g. `"auth/auth.py"` → `"py"`) —
  a purely syntactic derivation from the already-persisted path, not a
  language or cryptographic classification. This satisfies the
  specification's required `asset_type` field without inventing a new
  classification system.

---

## 6. Contract Mappings

Every mapping is implemented as an explicit pair of functions —
`<contract>_to_record()` and `record_to_<contract>()` — so the boundary
between "ECDAT contract object" and "SQLite row" is never implicit.

| Contract | → Record function | ← Reconstruct function | Module |
| :--- | :--- | :--- | :--- |
| `CryptoFinding` | `finding_to_record()` | `record_to_finding()` | `findings.py` |
| `EvidenceItem` | `evidence_item_to_record()` | `record_to_evidence_item()` | `evidence.py` |
| `RiskAssessment` | `risk_assessment_to_record()` | `record_to_risk_assessment()` | `risk.py` |
| `PQCRecommendation` | `pqc_recommendation_to_record()` | `record_to_pqc_recommendation()` | `pqc.py` |

Example (`RiskAssessment`):

```
RiskAssessment
    ↓ risk_assessment_to_record()
{finding_id, model_version, cryptographic_severity, ..., risk_factors: "<json>", ...}
    ↓ INSERT INTO risk_assessments (...)
SQLite row
    ↓ SELECT * FROM risk_assessments WHERE finding_id = ? ORDER BY id DESC LIMIT 1
row (sqlite3.Row)
    ↓ record_to_risk_assessment()
RiskAssessment (equal to the original, field for field)
```

Round-trip integrity (`object → database → object` preserving all
semantically important information) is the explicit subject of
`tests/test_persistence_roundtrip.py`, which runs the **real** Discovery →
Evidence → Confidence → Risk → PQC pipeline against `demo_repository/` and
verifies every one of its five real findings, their real evidence, real
`RiskAssessment`, and real `PQCRecommendation` survive persistence and
retrieval unchanged (`retrieved == original`, using each contract's own
generated dataclass equality).

---

## 7. Persistence API

| Function | Purpose |
| :--- | :--- |
| `create_database(path)` | Open a connection and ensure the schema exists (idempotent). |
| `create_schema(conn)` | Create all tables/indexes if they don't already exist. |
| `save_repository(conn, name, path) -> id` | Idempotent upsert keyed by path. |
| `get_repository(conn, id)` / `list_repositories(conn)` | Read. |
| `save_asset(conn, repository_id, path, asset_type=None) -> id` | Idempotent upsert keyed by (repository_id, path). |
| `get_asset(conn, id)` / `get_assets_for_repository(conn, repository_id)` | Read. |
| `save_finding(conn, finding, asset_id) -> finding_id` | Upsert keyed by `finding.id`. |
| `get_finding(conn, finding_id)` / `list_findings_for_asset(...)` / `list_findings_for_repository(...)` | Read, reconstructing real `CryptoFinding` objects. |
| `save_evidence_items(conn, finding_id, items) -> int` | Insert, deduplicating; returns count newly inserted. |
| `get_evidence_for_finding(conn, finding_id)` | Read, reconstructing real `EvidenceItem` objects. |
| `save_risk_assessment(conn, assessment) -> row id` | Append-only insert. |
| `get_latest_risk_assessment(conn, finding_id)` / `list_risk_assessments_for_finding(...)` | Read. |
| `save_pqc_recommendation(conn, recommendation) -> row id` | Append-only insert. |
| `get_latest_pqc_recommendation(conn, finding_id)` / `list_pqc_recommendations_for_finding(...)` | Read. |
| `persist_analysis_result(conn, repo_name, repo_path, finding, evidence_items, risk_assessment, pqc_recommendation)` | Composed, single-transaction persistence of one finding's complete result (§8). |
| `get_finding_detail(conn, finding_id)` | Dashboard-ready composed read: finding + evidence + latest risk + latest PQC. |
| `get_repository_overview(conn, repository_id)` | Dashboard-ready composed read: repository + asset count + finding count. |

No CRUD method exists that the MVP does not actually need (e.g. there is
no `delete_finding()`, `update_evidence()`, or generic query builder).

---

## 8. Transaction Behavior

`database.transaction(conn)` is a context manager that composes correctly
across nested calls, using an explicit reentrancy-depth counter (keyed by
`id(conn)`) rather than relying on `sqlite3.Connection.in_transaction` —
that flag only turns `True` *after* the first write statement executes,
which is too late to detect nesting reliably for the *first* statement in a
composed sequence. Only the **outermost** `transaction(conn)` call actually
commits or rolls back; everything nested inside it participates in that one
transaction.

This means every `save_*()` function works correctly both:
- **standalone** — e.g. a test calling `save_repository()` alone commits
  immediately, or
- **composed** — `ingest.persist_analysis_result()` wraps
  `save_repository → save_asset → save_finding → save_evidence_items →
  save_risk_assessment → save_pqc_recommendation` in one transaction; if
  any step raises, nothing from the whole call is committed.

Verified by `tests/test_persistence_database.py::TestTransactionComposition`
and `tests/test_persistence_database.py::test_15_ingest_rolls_back_entirely_on_failure`.

---

## 9. Serialization

Structured contract fields (tuples, nested dataclasses) are stored as JSON
text in `TEXT` columns — never `pickle`, never `repr()`.
`analysis/intelligence/persistence/serialization.py` provides exactly two
pairs of helpers:

- `dumps_list()` / `loads_list()` — order-**preserving** (never sorted;
  order is semantically meaningful for e.g. `alternate_candidates`).
- `dumps_dict()` / `loads_dict()` — `sort_keys=True` for a canonical text
  form (key order carries no meaning for e.g. `risk_factors`).

Enums are stored as their plain string value (`"HIGH"`, `"CONFIRMED"`,
`"ML-DSA"`), exactly as every ECDAT contract already represents them
internally (`str, Enum` throughout) — never a Python-specific enum
serialization that would be unreadable outside Python. `requires_manual_review`
(the one boolean field in these contracts) is stored as SQLite's native
`INTEGER` `0`/`1` and explicitly cast back to `bool` on read.

---

## 10. Versioning

`model_version` (`ECDAT_RISK_V1`, `ECDAT_PQC_V1`) is stored verbatim on
every `risk_assessments`/`recommendations` row — never dropped, never
normalized away. Because both tables are append-only, a database can hold
rows produced under different model versions side by side (e.g. after a
future `ECDAT_RISK_V2` ships), and nothing in this layer collapses or
overwrites that history. A future `ECDAT_MIGRATION_V1` result would follow
the identical append-only pattern (§12).

---

## 11. Security

- **Parameterized SQL exclusively.** Every statement in this package uses
  `?` placeholders; no SQL string is ever built by concatenating a
  caller-supplied value.
- **No arbitrary SQL execution.** This layer exposes typed functions only —
  there is no "run this SQL string" entry point anywhere in the public API.
- **No private key material, decrypted payloads, or sensitive runtime
  payloads are stored anywhere in this schema.** The Runtime layer's own
  contract (`analysis/intelligence/contracts/runtime_contract.py`) is
  already metadata-only by design (TLS version, cipher suite, certificate
  fields — never a decrypted payload or a private key), and this
  persistence layer does not currently persist Runtime data at all (§13).

---

## 12. Non-Goals

This layer explicitly does **not** implement: PostgreSQL/MySQL/MongoDB/
Redis or any other external database; database clustering or distributed
persistence; an ORM or a migration-management system (Alembic/Prisma-style);
database-driven Risk, PQC, or Confidence calculation; automatic migration
execution; Migration Guidance logic; Dashboard UI; or any analytics/data
warehouse functionality. See `analysis/intelligence/persistence/__init__.py`'s
module docstring for the same list in code.

---

## 13. Runtime Compatibility (Deferred, By Design)

The Runtime layer (`analysis/intelligence/runtime/`) already owns its own
persistence: `SnapshotStore`
(`analysis/intelligence/runtime/snapshots/store.py`) saves/loads
`RuntimeSnapshot` objects as local JSON files under `.ecdat/snapshots/`,
matching the exact `to_json()`/`from_json()` convention every ECDAT
contract already implements. This is a clean, already-working, independent
persistence mechanism — replacing it with a SQLite table would duplicate
working functionality for no benefit and risk diverging from the Runtime
team's own snapshot format.

Per the task's explicit instruction ("If Runtime already owns snapshot
persistence, do not replace it... Runtime persistence can remain deferred
unless a clean integration is already available"), this layer does **not**
add `runtime_observations` or `drift_events` tables. If a future task wants
Runtime results queryable alongside Risk/PQC results in the same database
(e.g. for a unified Dashboard query), the natural extension point is a
`runtime_observations` table keyed by `finding_id` (nullable, since
observations reference an `endpoint`, not necessarily a specific finding)
or `endpoint` — but that is a deliberate future design decision, not
guessed at here.

---

## 14. Future Migration Guidance Compatibility

Migration Guidance V1 is being implemented separately and does not yet
exist in this repository (no `migration_guidance` contract, module, or
tests were found during inspection). Per the task's explicit instruction,
**no `migration_guidance` table is created by this task** — guessing its
final contract shape would risk a schema that has to be redesigned once the
real contract lands.

The schema is nonetheless structured so that adding it later requires no
redesign of the existing tables:

- `migration_guidance` would follow the exact same pattern as
  `risk_assessments`/`recommendations`: a surrogate autoincrement primary
  key, `finding_id TEXT NOT NULL REFERENCES findings(finding_id)`, a
  `model_version` column (presumably `ECDAT_MIGRATION_V1`), append-only
  inserts, and structured fields (`alternate_targets`, `recommended_actions`,
  `pre_migration_checks`, `compatibility_considerations`, `validation_steps`,
  `unknown_factors`, `policy_references`) stored via the same
  `dumps_list()`/`loads_list()` helpers already in `serialization.py`.
- `queries.get_finding_detail()` is already written to return a plain dict;
  adding a `"migration_guidance": get_latest_migration_guidance(...)` key
  to it is a one-line, non-breaking addition once that module exists.
- No existing table, column, or function in this layer would need to
  change — this is purely additive.

---

## 15. Testing

93 tests across seven files, all using temporary (`:memory:` or
`tempfile`-backed) databases — never a user's real `data/ecdat.db`:

| File | Focus |
| :--- | :--- |
| `tests/test_persistence_database.py` | Connection/schema creation, repeated init safety, foreign key enforcement, transaction composition and rollback, empty-database behavior, deterministic serialization. |
| `tests/test_persistence_repositories.py` | Repository and asset persistence, idempotency, path-uniqueness semantics. |
| `tests/test_persistence_findings.py` | Finding persistence, finding_id stability independent of line number, multiple findings per asset/repository. |
| `tests/test_persistence_evidence.py` | Evidence persistence, deduplication matching `EvidenceFusion`'s own key, multiple items per finding. |
| `tests/test_persistence_risk.py` | RiskAssessment persistence, JSON field round-trip, historical multi-row behavior, absence of risk math in the module source. |
| `tests/test_persistence_pqc.py` | PQCRecommendation persistence, enum/boolean round-trip, historical multi-row behavior, absence of PQC decision logic in the module source. |
| `tests/test_persistence_roundtrip.py` | End-to-end round trip using the **real** Discovery→Evidence→Confidence→Risk→PQC pipeline against `demo_repository/`, for all five real findings. |

Every one of the 21 test categories the specification enumerates
(database creation, schema creation, repeated initialization, each
contract's persistence, foreign key enforcement, relationship retrieval,
JSON/enum serialization, round-trip reconstruction, multiple
findings/evidence/assessments, empty-database behavior, invalid foreign
keys, transaction rollback, and deterministic serialization) has at least
one executable test.
