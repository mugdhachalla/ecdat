# ECDAT Frontend API Gaps

**Phase 0 output — gap analysis only. Nothing in this document is implemented.**

See `docs/frontend_backend_contract.md` for the full contract mapping this
gap list is derived from. As established there, **no HTTP API exists in
this repository at all today** — every endpoint below is a proposal to be
built in a future phase, not a description of existing code. Endpoints are
categorized:

- **P0** — required for the core demo flow (a user scans a repository and
  sees findings, risk, PQC, and migration guidance for it).
- **P1** — required for a complete MVP (history views, runtime/drift,
  confidence detail).
- **P2** — useful, explicitly out of scope for MVP (CBOM, knowledge graph,
  settings persistence).

For every gap: proposed endpoint, purpose, required input, response
contract, source data, and whether backend aggregation logic (beyond a
straight passthrough of a stored object) is needed.

---

## P0 — Required for Core Demo Flow

### 1. `POST /api/scans`

- **Purpose**: Trigger a full analysis run for a repository path — the
  single action the "New Scan" screen needs.
- **Required input**: `{ "repository_path": str, "repository_name": str, "risk_context": {...optional...} }`
- **Response contract**: `{ "repository_id": str, "findings_count": int, "status": "COMPLETED" | "FAILED", ... }`
- **Source data**: Chains `RepositoryScanner.scan_repository()` →
  `EvidencePipeline.process_findings()` →
  `ConfidencePipeline.process_evidence_results()` → `RiskEngine.assess()`
  (per finding) → `PQCEngine.recommend()` (per finding) →
  `MigrationPipeline.generate_guidance()` (per finding) →
  `persistence.ingest.persist_analysis_result()` (per finding).
- **Backend aggregation needed?** No aggregation, but **a brand-new
  orchestration function is needed** — confirmed during Phase 0 inspection
  that no such end-to-end coordinator exists anywhere in the codebase
  today (every engine has its own single-stage CLI `main()`, none chained).
  This is the single largest concrete backend gap found in this phase.
- **Open question for backend team**: what `RiskContext` (business
  criticality, data sensitivity, external exposure, protection lifetime,
  migration time, planning horizon) should a scan use by default when the
  frontend doesn't supply one? The Risk Engine explicitly refuses to
  assume defaults for unknown context (`Unknown ≠ Low`) — this is a real
  product decision, not something this document should silently resolve.

### 2. `GET /api/repositories`

- **Purpose**: List all scanned repositories (a repository picker / the
  base of the Dashboard and Cryptographic Inventory screens).
- **Required input**: none (or pagination params if the list grows large).
- **Response contract**: array of `{ id, name, path, created_at, last_scanned_at }` — direct mirror of the `repositories` table row shape.
- **Source data**: `persistence.repositories.list_repositories()` — **already exists in-process**, only an HTTP wrapper is missing.
- **Backend aggregation needed?** No.

### 3. `GET /api/repositories/{repository_id}`

- **Purpose**: Repository overview (asset count, finding count) for a Dashboard/Inventory header.
- **Required input**: `repository_id` path param.
- **Response contract**: `{ repository: {...}, asset_count: int, finding_count: int }`.
- **Source data**: `persistence.queries.get_repository_overview()` — **already exists in-process**, only an HTTP wrapper is missing.
- **Backend aggregation needed?** No — the function already does the counting.

### 4. `GET /api/findings`

- **Purpose**: Paginated, filterable, sortable finding list (Cryptographic Inventory / Findings screens).
- **Required input**: query params — `repository_id` (optional filter), `algorithm` (optional filter, exact match against the indexed column), `operation` (optional filter), `page`, `page_size`, `sort_by` (e.g. `algorithm`, `file`, or — once available — latest `overall_risk_classification`), `sort_dir`.
- **Response contract**: `{ items: [CryptoFinding-shaped dict, ...], total: int, page: int, page_size: int }`. Each item should probably also carry the *latest* `overall_risk_classification` and `recommended_action` as denormalized display fields for the table row (a `FindingListRow` view per `docs/frontend_backend_contract.md` §17), since fetching risk/PQC per-row separately would be an N+1 pattern.
- **Source data**: `persistence.findings.list_findings_for_repository()` / `list_findings_for_asset()` exist but neither supports pagination, sorting, or joining the latest risk/PQC row — **new query logic is needed**, not just an HTTP wrapper.
- **Backend aggregation needed?** Yes — a new query joining `findings` to the *latest* row per `finding_id` in `risk_assessments` and `recommendations` (a `MAX(id) GROUP BY finding_id` pattern or equivalent), which does not exist today.

### 5. `GET /api/findings/{finding_id}`

- **Purpose**: Finding Detail screen's core data (finding + evidence + confidence + risk + pqc).
- **Required input**: `finding_id` path param.
- **Response contract**: per `docs/frontend_backend_contract.md` §14's proposed `FindingDetailResponse` shape.
- **Source data**: `persistence.queries.get_finding_detail()` **already exists in-process** and covers 4 of the needed pieces efficiently. Migration Guidance and Runtime status are not included (see gaps #6 and P1 #9 below).
- **Backend aggregation needed?** No, for the part that already exists. The full composed response (with Migration + Runtime) needs new glue code, documented in the contract doc's §14.

### 6. `GET /api/findings/{finding_id}/migration-guidance`

- **Purpose**: Migration Guidance panel of Finding Detail, and the dedicated Migration Guidance screen.
- **Required input**: `finding_id` path param.
- **Response contract**: `MigrationGuidance.to_dict()` shape (§7 of the contract doc).
- **Source data**: **Not persisted anywhere** (confirmed by inspecting `schema.py` directly). Must call `MigrationPipeline.generate_guidance()` live, using the finding's already-persisted evidence/risk/pqc (available via `get_finding_detail()`) plus a Runtime status lookup (see P1 #9).
- **Backend aggregation needed?** No aggregation, but this endpoint cannot simply "read a row" — it must re-run a (deterministic, side-effect-free) computation on every request until a `migration_guidance` table exists. Documented as a backend consideration, not resolved here.

### 7. `GET /api/dashboard/summary`

- **Purpose**: The Dashboard screen's headline metrics.
- **Required input**: optional `repository_id` filter.
- **Response contract**: `{ total_findings, files_scanned, repositories_count, risk_counts: {LOW,MEDIUM,HIGH,CRITICAL}, quantum_vulnerable_count, quantum_urgent_count, classical_weakness_count, pqc_migration_candidate_count, algorithm_distribution: {...} }` — see `docs/frontend_backend_contract.md` §15 for the exact source table/column for each field.
- **Source data**: new `GROUP BY`/aggregate queries against `findings`, and against the *latest* row per finding in `risk_assessments`/`recommendations`.
- **Backend aggregation needed?** Yes, entirely new — nothing like this exists today. This must not be computed by fetching every finding to the frontend and counting in JavaScript.

---

## P1 — Required for Complete MVP

### 8. `GET /api/findings/{finding_id}/risk/history` and `GET /api/findings/{finding_id}/pqc/history`

- **Purpose**: "View history" affordance on the Risk and PQC Migration screens.
- **Required input**: `finding_id` path param.
- **Response contract**: array of `RiskAssessment.to_dict()` / `PQCRecommendation.to_dict()`, ordered oldest-first.
- **Source data**: `persistence.risk.list_risk_assessments_for_finding()` /
  `persistence.pqc.list_pqc_recommendations_for_finding()` — **already exist in-process**, only HTTP wrappers are missing.
- **Backend aggregation needed?** No.

### 9. `GET /api/findings/{finding_id}/runtime`

- **Purpose**: Runtime Status section of Finding Detail; input to the Migration Guidance endpoint (#6).
- **Required input**: `finding_id` path param.
- **Response contract**: `RuntimeComparisonResult.to_dict()` shape, or `null`/a `NO_RUNTIME_COVERAGE`-shaped placeholder if none exists.
- **Source data**: **No index from `finding_id` to a `RuntimeComparisonResult` exists anywhere.** Runtime's `ComparisonReport` bundles results by repository/snapshot, not queryable by finding. A new lookup function is needed, and if performance matters, a small persisted index (not necessarily a full Runtime-data duplication — see the contract doc §10's explicit warning not to duplicate `SnapshotStore`).
- **Backend aggregation needed?** A lookup/join capability that does not exist today, though not a numeric aggregation.

### 10. `GET /api/runtime/snapshots`

- **Purpose**: Runtime screen's snapshot list/timeline.
- **Required input**: optional `endpoint` filter.
- **Response contract**: array of `{ snapshot_id, captured_at, observation_count }` (a lightweight summary, not the full nested observation list for a list view).
- **Source data**: `SnapshotStore.list_snapshots()` + `SnapshotStore.load()` — already exists in-process (JSON files), only an HTTP wrapper is missing.
- **Backend aggregation needed?** No.

### 11. `GET /api/runtime/drift`

- **Purpose**: Drift screen.
- **Required input**: `before_snapshot_id`, `after_snapshot_id` (or default to `SnapshotStore.latest_two()`).
- **Response contract**: `DriftReport.to_dict()` shape.
- **Source data**: `analysis.intelligence.runtime.drift.engine` — already computes this in-process on demand; only an HTTP wrapper is missing. Confirmed no persistence exists for drift history, so every request recomputes from the two selected snapshots.
- **Backend aggregation needed?** No.

### 12. `GET /api/findings/{finding_id}/confidence`

- **Purpose**: A dedicated Confidence detail panel showing the Dempster-Shafer explanation, not just the pass-through score/classification already visible on Risk/PQC responses.
- **Required input**: `finding_id` path param.
- **Response contract**: `ConfidenceResult.to_dict()` shape.
- **Source data**: **Not persisted** (§4 of the contract doc). Would need either (a) a new `confidence_results` table, mirroring the append-only pattern of `risk_assessments`, or (b) a live re-run of `ConfidencePipeline` against the finding's already-persisted evidence. Option (a) is more consistent with the rest of the persistence layer's design; this is flagged as an open backend decision, not resolved here.
- **Backend aggregation needed?** No, but a real persistence/architecture decision is needed first.

---

## P2 — Useful, Not Required for MVP

### 13. CBOM export (`GET /api/cbom/export?repository_id=...`)

- **Purpose**: CBOM screen.
- **Status**: `README.md` §57 explicitly states this is not implemented in the MVP. No CycloneDX-related code exists anywhere in the repository. This is a from-scratch future capability, not a gap in an otherwise-complete area.

### 14. Knowledge Graph (`GET /api/graph?repository_id=...`)

- **Purpose**: Knowledge Graph screen.
- **Status**: No graph data structure or traversal logic exists anywhere in the backend. The only "relationships" that exist today are simple SQL foreign keys (`repository → asset → finding → {evidence, risk, pqc}`), which are not equivalent to a queryable graph (e.g. no shared-dependency, shared-certificate, or shared-endpoint edges are modeled). This would be a new backend capability, not an API wrapper around existing logic.

### 15. Settings (`GET/PUT /api/settings`)

- **Purpose**: Settings screen — e.g. default `RiskContext` values per organization, a `PQCConfiguration` override (SLH-DSA threshold, hybrid-vs-pure default), display preferences.
- **Status**: No configuration-persistence concept exists anywhere. `RiskContext` and `PQCConfiguration` are currently always constructed in-memory, per call, by whatever Python code invokes the pipelines — there is no "saved settings" row anywhere in the schema. This would require a new table and a real product decision about what should be configurable per-organization vs. per-scan.

### 16. Scan progress streaming

- **Purpose**: If a scan (P0 #1) takes long enough to need a progress indicator rather than a single blocking response.
- **Status**: Not evaluated in this phase — the orchestrator itself (#1) doesn't exist yet, so its performance characteristics (and therefore whether streaming/polling is actually needed) are unknown. Flagged for revisiting once #1 exists.

---

## Summary Table

| # | Endpoint | Priority | New backend logic required beyond an HTTP wrapper? |
| :-: | :--- | :-: | :--- |
| 1 | `POST /api/scans` | P0 | Yes — full orchestrator, does not exist |
| 2 | `GET /api/repositories` | P0 | No |
| 3 | `GET /api/repositories/{id}` | P0 | No |
| 4 | `GET /api/findings` | P0 | Yes — pagination/sort/filter + latest-risk join |
| 5 | `GET /api/findings/{id}` | P0 | Partial — core exists, Migration/Runtime glue does not |
| 6 | `GET /api/findings/{id}/migration-guidance` | P0 | Yes — live computation, no persistence |
| 7 | `GET /api/dashboard/summary` | P0 | Yes — new aggregation queries |
| 8 | `GET /api/findings/{id}/risk\|pqc/history` | P1 | No |
| 9 | `GET /api/findings/{id}/runtime` | P1 | Yes — no finding_id→runtime index exists |
| 10 | `GET /api/runtime/snapshots` | P1 | No |
| 11 | `GET /api/runtime/drift` | P1 | No |
| 12 | `GET /api/findings/{id}/confidence` | P1 | Yes — persistence/architecture decision needed first |
| 13 | CBOM export | P2 | Yes — entirely new capability |
| 14 | Knowledge Graph | P2 | Yes — entirely new capability |
| 15 | Settings | P2 | Yes — entirely new capability |
| 16 | Scan progress streaming | P2 | Unevaluated, depends on #1 |

No endpoint in this list has been implemented. This table is the Phase 1
backlog input, not a status report on completed work.
