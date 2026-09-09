# ECDAT Backend Application Layer -- API Specification

**Phase:** Backend Application Layer Phase 0.5
**Status:** Implemented on branch `backend-api-layer`, not yet committed, not yet merged, not yet reviewed.
**Supersedes nothing:** `docs/frontend_backend_contract.md` (Phase 0) documented that zero HTTP endpoints existed. This document describes the HTTP layer built on top of that same, unmodified intelligence/persistence code.

## 0. Architectural boundary (unchanged from Phase 0)

```
Repository -> Discovery -> Evidence -> Confidence -> Risk -> PQC -> Migration Guidance -> Persistence -> API -> Frontend
```

> INTELLIGENCE CALCULATES. DATABASE STORES. API EXPOSES. FRONTEND DISPLAYS AND INTERACTS.

The API layer (`analysis/api/`) is a thin adapter: HTTP Route -> Application Service -> existing Intelligence/Persistence -> Response DTO. It contains **no** risk, confidence, PQC, migration, or runtime-matching logic of its own. Every non-trivial decision returned by any endpoint below was produced by an existing, unmodified engine (`RiskEngine`, `PQCEngine`, `MigrationPipeline`, `ComparisonEngine`, `ConfidencePipeline`) or an existing persistence function.

Not modified by this phase: Discovery, Evidence, Confidence, Risk, PQC, Migration Guidance, Runtime intelligence, or any frozen contract (`CryptoFinding`, `EvidenceItem`/`EvidenceResult`/`ConfidenceResult`, `RiskContext`/`RiskAssessment`/`RiskFactors`, `PQCRecommendation`, `MigrationGuidance`, `RuntimeObservation`/`RuntimeSnapshot`/`RuntimeComparisonResult`/`DriftEvent`/`DriftReport`). One persistence file was extended (`analysis/intelligence/persistence/queries.py`, two new functions -- see Section 9); no persistence file's existing functions, tables, or semantics were changed.

## 1. Application structure

```
analysis/api/
    app.py            FastAPI app factory: routers, CORS, error handlers, OpenAPI metadata
    dependencies.py   Per-request SQLite connection + SnapshotStore, both env-var overridable
    errors.py         Uniform error envelope + exception handlers
    schemas/          Pydantic request/response models -- field-for-field mirrors of contract to_dict()s
    routes/           HTTP handlers -- parse request, call one service function, shape the response
    services/         The only layer allowed to call intelligence/persistence code
```

Every route handler follows: parse/validate request -> call exactly one service function -> wrap the result in a response schema -> return. No route contains a conditional that branches on a risk/confidence/PQC/migration *value* to decide what to compute -- only on whether an object is `None` (not yet assessed) to decide what to omit.

## 2. Versioning

All routes are mounted under `/api/v1` (`analysis/api/app.py:API_V1_PREFIX`). There are no unversioned routes other than FastAPI's own `/docs`, `/redoc`, `/openapi.json`.

## 3. Endpoint list

| Method | Path | Purpose | Priority |
|---|---|---|---|
| GET | `/api/v1/repositories` | List all scanned repositories | P0 |
| GET | `/api/v1/repositories/{repository_id}` | Repository overview (asset/finding counts) | P0 |
| POST | `/api/v1/repositories` | Register a repository record directly (no scan) | P0 |
| POST | `/api/v1/scans` | Run Discovery->Evidence->Confidence->Risk->PQC and persist | P0 |
| GET | `/api/v1/findings` | Paginated/filterable/sortable finding inventory | P0 |
| GET | `/api/v1/findings/{finding_id}` | Full composed investigation view | P0 |
| GET | `/api/v1/findings/{finding_id}/evidence` | Evidence items for one finding, insertion order | P0 |
| GET | `/api/v1/findings/{finding_id}/risk` | Latest RiskAssessment (or `null`) | P0 |
| GET | `/api/v1/findings/{finding_id}/pqc` | Latest PQCRecommendation (or `null`) | P0 |
| GET | `/api/v1/findings/{finding_id}/migration` | On-demand MigrationGuidance | P0 |
| GET | `/api/v1/dashboard/summary` | Aggregated dashboard metrics | P0 |
| GET | `/api/v1/findings/{finding_id}/risk/history` | Full RiskAssessment history, oldest first | P1 |
| GET | `/api/v1/findings/{finding_id}/pqc/history` | Full PQCRecommendation history, oldest first | P1 |
| GET | `/api/v1/findings/{finding_id}/runtime` | RuntimeComparisonResult for this finding | P1 |
| GET | `/api/v1/runtime/snapshots` | Snapshot metadata list (id, timestamp, count) | P1 |
| GET | `/api/v1/runtime/snapshots/{snapshot_id}` | One snapshot's metadata | P1 |
| GET | `/api/v1/runtime/drift` | Drift between the two most recent snapshots | P1 |

**Not implemented in this phase** (per explicit instruction): CBOM export, Knowledge Graph, a graph database, scan progress streaming. These remain documented as future work in `docs/frontend_api_gaps.md` (P2 section); nothing about the current architecture makes any of them necessary yet -- `POST /api/v1/scans` currently runs synchronously against demo-repository-sized inputs in well under a second (see Section 5), so streaming has no concrete justification yet.

## 4. Error handling

Every non-2xx response is `{"error": "<CODE>", "message": "<human text>", "details": {...} | null}` (`analysis/api/errors.py`).

| HTTP status | `error` code | When |
|---|---|---|
| 400 | `INVALID_REQUEST` | A route-level check fails (e.g. `repository_path` does not exist) |
| 404 | `NOT_FOUND` | A repository/finding/snapshot id does not exist, or drift needs 2 snapshots and fewer exist |
| 422 | `VALIDATION_ERROR` | FastAPI's own request schema validation rejects the body/query |
| 422 | `CONTRACT_VALIDATION_ERROR` | An ECDAT contract's own `__post_init__` raised `ValueError` on a request-supplied value (e.g. `quantum_planning_horizon <= 0`, an empty repository name, an invalid `sort_by`) |
| 500 | `INTERNAL_ERROR` | Anything unexpected -- no raw exception, traceback, or file path is ever returned |

**UNKNOWN and UNCERTAIN are never errors.** `RiskAssessment.assessment_state = "UNCERTAIN"`, `QuantumVulnerabilityStatus.UNKNOWN`, `ConfidenceClassification.UNKNOWN`, a `null` `risk_assessment`/`pqc_recommendation` on `GET /findings/{id}` -- all of these are ordinary `200` response content, verified explicitly by `tests/test_api_authority.py` and `tests/test_api_errors.py::test_06_unknown_and_uncertain_are_not_errors`.

## 5. Scan orchestration (`POST /api/v1/scans`)

No end-to-end orchestrator existed anywhere in ECDAT before this phase -- every engine only had its own single-stage CLI `main()` (`RepositoryScanner.main`, `EvidencePipeline.main`, `ConfidencePipeline.main`; `RiskEngine`/`PQCEngine`/`MigrationPipeline` have no CLI at all). `analysis/api/services/scan_service.py:run_scan()` is the thinnest orchestration layer that composes them:

```
RepositoryScanner().scan_repository(path)
  -> EvidencePipeline().process_findings(findings, path)
    -> ConfidencePipeline().process_evidence_results(evidence_results)
      -> RiskEngine().assess_batch(findings, confidence_results, default_context=risk_context)
        -> PQCEngine().recommend_batch(findings, risk_assessments)
          -> persist_analysis_result(...) per finding, inside one outer transaction
```

Migration Guidance is **deliberately not run during a scan** (LOCKED DECISION 3) -- it is generated on demand by `finding_service.compose_migration_guidance()` / `get_finding_detail()`, never persisted.

Every arrow above is a call to an existing public method; `run_scan()` makes zero decisions about severity, urgency, priority, PQC mechanism, or migration action. The whole scan is wrapped in one outer `transaction(conn)` (the persistence layer's own reentrant context manager, see `analysis/intelligence/persistence/database.py`) so a mid-scan failure leaves nothing committed, rather than a half-persisted repository.

**Request:**
```json
{
  "repository_path": "demo_repository",
  "repository_name": "demo_repository",
  "risk_context": {
    "protection_lifetime": 10,
    "migration_time": 2,
    "quantum_planning_horizon": 15,
    "business_criticality": "HIGH",
    "data_sensitivity": "HIGH",
    "external_exposure": "INTERNET_FACING"
  }
}
```
`repository_name` and `risk_context` are both optional. `repository_name` defaults to the final path segment (a display-label fallback, not an intelligence decision). Every `risk_context` field defaults to `None`.

**Response (201):**
```json
{
  "repository_id": "repo_5dfb72378f5f",
  "repository_name": "demo_repository",
  "findings_count": 5,
  "finding_ids": ["crypto_...", "..."],
  "risk_context_provided": false,
  "status": "COMPLETED"
}
```

## 6. RiskContext behavior (LOCKED DECISION 1)

`RiskContextSchema` (`analysis/api/schemas/scans.py`) mirrors `RiskContext` field-for-field, every field optional and defaulting to `None`. When `risk_context` is omitted from a scan request, the route passes `risk_context=None` straight through to `scan_service.run_scan()`, which passes it as `default_context=None` to `RiskEngine.assess_batch()`. That method's own fallback (`analysis/intelligence/risk/pipeline.py`) is `fallback_ctx = default_context or RiskContext()` -- an empty `RiskContext()`, every field `None`. `DeterministicRiskStrategy.assess()` (`analysis/intelligence/risk/strategies/deterministic.py`) does the same (`ctx = context or RiskContext()`). **No code in the API layer invents a default value for any `RiskContext` field.** This was verified directly: `tests/test_api_scans.py::test_06_scan_without_risk_context_does_not_invent_a_default` asserts `risk_factors.business_criticality/data_sensitivity/external_exposure` come back `null`, not a coerced `"LOW"`/`"INTERNAL"`.

The database schema stores no per-repository `RiskContext` (adding one would be a schema redesign, out of scope per the locked decision's own fallback instruction) -- `risk_context` is accepted only as an explicit, per-scan request body field, exactly as instructed: *"If the current database schema cannot store RiskContext without a schema redesign, document the limitation and use an explicit request body for scan context instead."*

An invalid `risk_context` field (e.g. `quantum_planning_horizon: -5`) is rejected with `422 CONTRACT_VALIDATION_ERROR` -- the *real* `RiskContext.__post_init__` validation raises `ValueError`, which the API surfaces rather than swallows or silently clamps.

## 7. Runtime association (LOCKED DECISION 2)

`analysis/api/services/runtime_service.py` invents no matching algorithm. `get_runtime_status_for_finding(finding)`:

1. Loads the most recently captured `RuntimeSnapshot` from the existing `SnapshotStore` (its own `list_snapshots()` ordering -- lexicographic by ISO-8601 filename prefix), or an empty observation set if none exists yet.
2. Calls the existing `ComparisonEngine().compare(findings=[finding], observations=...)` -- the exact same engine `RuntimePipeline` itself uses.
3. Returns the single `RuntimeComparisonResult` the engine produced for that `finding_id`.

`ComparisonEngine.compare()` always yields exactly one result per input finding, and the outcome is always one of the engine's own four per-finding values: `CORROBORATED`, `STATIC_ONLY_UNVERIFIED`, `NO_RUNTIME_COVERAGE`, `OUT_OF_RUNTIME_SCOPE`. Nothing about "no coverage" is invented at the API layer -- it is the engine's own `NO_RUNTIME_COVERAGE` outcome, produced by passing it an empty observation tuple, exactly as it already handles that case for a real, non-empty repository scan with zero collected observations.

**Known, documented limitation:** `ComparisonOutcome.RUNTIME_ONLY_UNMAPPED` (an observed algorithm with no corresponding static finding at all) is inherently an *observation*-centric outcome -- it always carries `finding_id=None`. A per-finding lookup can therefore never surface it for a specific finding, by construction, not by omission. A repository-wide runtime view (comparing every finding against every observation at once, as `RuntimePipeline.compare_repository()` already does) would be needed to expose unmapped observations -- that endpoint is not part of this phase's P0/P1 surface and is noted in `docs/frontend_api_gaps.md`.

`MISMATCH` (a Migration-layer `RuntimeStatus`) has no automatic derivation from any `ComparisonOutcome` anywhere in the existing Runtime/Migration code (see `docs/frontend_backend_contract.md` Section 10) -- this phase does not invent one. `GET /findings/{id}/runtime` can only ever return a `RuntimeComparisonResult`'s own outcome vocabulary, never `MISMATCH`.

No Runtime intelligence file was modified. `SnapshotStore` and `ComparisonEngine` are used exactly as they already exist, via their existing public methods.

**Response** (`RuntimeComparisonResultSchema`, field-for-field mirror of `RuntimeComparisonResult.to_dict()`):
```json
{
  "finding_id": "crypto_...",
  "observation_id": null,
  "outcome": "NO_RUNTIME_COVERAGE",
  "matched_algorithms": [],
  "explanation": "No runtime observations were collected; no evidence either way.",
  "model_version": "ECDAT_RUNTIME_V1"
}
```

Runtime metadata-only rule: `GET /runtime/snapshots` and `GET /runtime/snapshots/{id}` return only `{snapshot_id, captured_at, observation_count}` -- never the observations list itself (LOCKED DECISION 2: "Runtime remains metadata only... do not expose payload contents").

## 8. Migration Guidance (LOCKED DECISION 3)

`GET /findings/{id}/migration` calls `finding_service.compose_migration_guidance()`, which:

1. Fetches the finding's latest persisted `RiskAssessment` and `PQCRecommendation` (via `get_finding_bundle()`).
2. If either is missing, returns `{"migration_guidance": null, "unavailable_reason": "Migration guidance requires an upstream ..."}` -- **not** a 404, and not a fabricated guidance object; the finding exists, guidance simply cannot be produced without its real upstream inputs yet.
3. Otherwise, computes the finding's `RuntimeComparisonResult` (Section 7) and calls the real `MigrationPipeline().generate_guidance(finding, confidence=None, risk_assessment=..., pqc_recommendation=..., runtime_status=<the RuntimeComparisonResult object>)`.

`confidence=None` is intentional and safe: `DeterministicMigrationStrategy.generate_guidance()` (`analysis/intelligence/migration/guidance.py`) already falls back to reading `confidence_score`/`confidence_classification` straight off the `PQCRecommendation` when no separate `ConfidenceResult` is supplied -- since `ConfidenceResult` itself is never persisted (see `docs/frontend_backend_contract.md` Section 4), this avoids fabricating one rather than reusing the engine's own designed fallback.

`MigrationGuidance` is **never persisted** -- no `migration_guidance` table exists, per the locked decision. It is recomputed on every request. `migration_priority` is never touched by the API layer; it is `MigrationGuidance.migration_priority` exactly as the engine produced it, itself a verbatim pass-through of `PQCRecommendation.migration_priority` (verified in `tests/test_api_authority.py::test_03_migration_priority_is_exact_passthrough_of_pqc`).

## 9. Persistence queries added

Two functions were added to the existing `analysis/intelligence/persistence/queries.py` (no other persistence file was touched):

- **`list_findings_paginated()`**: filters (repository, algorithm, latest overall_risk_classification, latest confidence_classification, latest quantum_vulnerability_status, evidence source via `EXISTS`, asset-extension "language", free-text search over file/algorithm/asset/variant), deterministic pagination and sorting (an allow-listed column set, since SQLite cannot bind `ORDER BY` targets as parameters -- ties always broken by `finding_id`). "Latest per finding" is resolved the same way `get_latest_risk_assessment()`/`get_latest_pqc_recommendation()` already do (`MAX(id)` per `finding_id`), just joined across every finding in one query via a correlated subquery, instead of one finding at a time.
- **`get_dashboard_summary()`**: `COUNT`/`GROUP BY` aggregation over the same latest-per-finding join. A finding with no `RiskAssessment` yet is counted in `total_findings` but in none of the four risk buckets -- its count is reported separately as `not_yet_assessed`, never folded into `"LOW"` (LOCKED "Unknown != Low" principle, applied at the aggregate level, not just the per-finding level).

Both functions perform SQL-level filtering/aggregation (never "load every row into Python and count in application code"), and neither one assigns, infers, or reclassifies a severity/urgency/confidence/PQC value of its own -- every value grouped or counted is copied, unmodified, from a column `risk.py`/`pqc.py` already wrote verbatim from the real engines.

### Dashboard metric -> source table

| API field | Source | Query | Contract field |
|---|---|---|---|
| `total_findings` | `findings` | `COUNT(*)` (joined, scoped) | -- (row count) |
| `files_scanned` | `assets` | `COUNT(*)` scoped to repository | -- (row count) |
| `repository_count` | `repositories` | `COUNT(*)`, or 1/0 when scoped | -- (row count) |
| `critical_risk`/`high_risk`/`medium_risk`/`low_risk` | `risk_assessments` (latest per finding) | `GROUP BY overall_risk_classification` | `RiskAssessment.overall_risk_classification` |
| `not_yet_assessed` | `findings` LEFT JOIN latest `risk_assessments` | count where latest is `NULL` | -- (absence of a row) |
| `confidence_distribution` | `risk_assessments` (latest per finding) | `GROUP BY confidence_classification` | `RiskAssessment.confidence_classification` |
| `quantum_vulnerable` | `recommendations` (latest per finding) | count where `quantum_vulnerability_status = 'QUANTUM_VULNERABLE'` | `PQCRecommendation.quantum_vulnerability_status` |
| `classical_weaknesses` | `recommendations` (latest per finding) | count where `= 'CLASSICAL_WEAKNESS_ONLY'` | `PQCRecommendation.quantum_vulnerability_status` |
| `quantum_urgent` | `risk_assessments` (latest per finding) | count where `quantum_urgency IN ('HIGH','CRITICAL')` | `RiskAssessment.quantum_urgency` |
| `pqc_migration_candidates` | `recommendations` (latest per finding) | count where `recommended_action IN (MIGRATE_TO_KEY_ESTABLISHMENT_PQC, MIGRATE_TO_SIGNATURE_PQC, ROLE_AMBIGUOUS_MULTIPLE_CANDIDATES)` | `PQCRecommendation.recommended_action` |
| `algorithm_distribution` | `findings` | `GROUP BY algorithm` | `CryptoFinding.algorithm` |
| `priority_findings` | joined | latest `overall_risk_classification = 'CRITICAL'`, limit 10 | -- (composition) |

## 10. Filtering, pagination, sorting (`GET /findings`)

Query params: `repository_id`, `algorithm`, `overall_risk_classification`, `confidence_classification`, `quantum_vulnerability_status`, `evidence_source`, `language`, `search`, `page` (>=1), `page_size` (1-200), `sort_by` (`finding_id` | `algorithm` | `file` | `overall_risk_classification`), `sort_dir` (`asc`|`desc`). An invalid `sort_by`/`sort_dir`/out-of-range page/page_size raises `ValueError` in the persistence layer, surfaced as `422 CONTRACT_VALIDATION_ERROR`.

Response: `{"items": [FindingListItemSchema, ...], "pagination": {"page", "page_size", "total", "total_pages"}}`. Each item's `latest_*` fields are `null` when the finding has no risk/PQC history yet -- never a default classification.

## 11. CORS (Step 22)

`analysis/api/app.py` configures `CORSMiddleware` with an environment-driven allow-list: `ECDAT_CORS_ORIGINS` (comma-separated), defaulting to the standard local Vite/CRA dev origins (`http://localhost:3000`, `http://127.0.0.1:3000`, `http://localhost:5173`, `http://127.0.0.1:5173`) when unset. Credentials are allowed; methods are restricted to `GET`/`POST` (the only methods this API ever exposes). No wildcard origin is used. Verified by `tests/test_api_errors.py::test_07/08`: a configured origin gets `Access-Control-Allow-Origin` echoed back; an unlisted origin does not.

## 12. Persistence behavior recap (unchanged from Phase 0 / the database layer)

`findings`/`assets`/`repositories` are upserted by natural key; `risk_assessments`/`recommendations` are append-only (every scan inserts a new row per finding, never overwrites). The API layer never bypasses these functions with raw SQL, and never mutates a fetched contract object before returning it (`tests/test_api_authority.py::test_06`).

## 13. Frontend contract summary

Everything a React frontend needs to render the flow `RSA 2048 -> Evidence -> Confidence -> Risk -> PQC -> Migration -> Runtime` for one finding is available from a single call: `GET /api/v1/findings/{finding_id}`. See `analysis/api/schemas/findings.py:FindingDetailResponse` for the exact shape. Dashboard metrics come from one call: `GET /api/v1/dashboard/summary`. Every enum value returned anywhere in this API is a value from an existing, frozen ECDAT contract enum -- the frontend should treat every string field as an opaque value to display or branch display logic on, never as something to recompute.
