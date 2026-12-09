# ECDAT Frontend ↔ Backend Contract

**ECDAT — Enterprise Cryptographic Discovery & Analysis Tool (SIH 2026 PS 164)**
**Phase 0 — Discovery, Mapping, and Contract Definition (no UI implementation)**

---

## 0. Status of This Document

> **Current status (verified 9 December 2026 against commit `34601e6`).**
> This is a historical Phase 0 analysis. Much of what it reports as missing
> has since been built:
> - **Backend API: implemented.** `analysis/api/` exposes 17 routes under
>   `/api/v1`; see `docs/api_specification.md` for the current reference.
> - **Frontend: implemented (partial).** `frontend/` (React + Vite) has
>   Dashboard, Inventory, Findings, Finding Detail, Runtime, Drift, PQC and
>   Migration pages. Graph, CBOM and Settings are placeholders.
> - **Runtime persistence: now in SQLite.** Snapshots captured by
>   `python3 -m analysis.intelligence.runtime.pipeline observe ...` are saved
>   to the same SQLite database the API reads
>   (`analysis/intelligence/persistence/runtime.py`). The JSON
>   `SnapshotStore` (Section 10) is now used only by the CLI `compare`/`drift`
>   subcommands, which read snapshot files.
> - **Still true:** `MigrationGuidance` is computed on demand and not persisted
>   (intentional); `ConfidenceResult` explanation/breakdown is not persisted
>   as its own table; drift reports are computed on demand and not persisted.
>
> Sections 1–19 (and the Phase 0.5 notes in Section 20) are kept as found so the original inspection
> stays traceable. Where they disagree with the notes above, the notes, the
> code and `README.md` are authoritative.

This document was produced by inspecting the actual repository as it exists
today (branch `frontend-phase0`, containing all of `main` through the
Migration Guidance merge). Every field, enum value, and behavior described
here was read directly from the source files cited — nothing is inferred
from naming conventions or assumed from the task description. Where the
description in the originating task prompt did not match the actual
repository, the actual repository is treated as authoritative, and the
mismatch is called out explicitly.

**The single most important finding of this phase**: **no API layer and no
frontend exist yet anywhere in this repository.** There is no FastAPI
application, no route file, no `frontend/` directory. Every "API Exists?"
column in this document and in `docs/frontend_api_gaps.md` reflects that
reality — nothing is invented to make the tables look more complete than
the codebase actually is.

> **Phase 0.5 update (branch `backend-api-layer`, not yet merged):** the
> statement above is no longer current. A FastAPI application layer now
> exists at `analysis/api/`, exposing 16 endpoints under `/api/v1`. It is a
> pure adapter over the exact same intelligence/persistence code this
> document describes — no contract, engine, or table documented in Sections
> 2–11 below was changed to build it. See `docs/api_specification.md` for
> the full endpoint list, request/response shapes, and per-decision
> rationale (RiskContext, Runtime association, Migration Guidance,
> dashboard aggregation). Section 12 ("API Inventory") and Section 13
> ("Frontend Screen ↔ Backend Data Matrix") below are Phase 0 snapshots and
> are now superseded by `docs/api_specification.md` Sections 3 and 13
> respectively — they are left unedited here as a historical record of what
> Phase 0 actually found, per this document's own stated inspection
> methodology, rather than silently rewritten.

---

## 1. Architecture Boundary

Current architecture (December 2026):

```mermaid
flowchart TD
    A[Discovery] --> B[Evidence]
    B --> C[Confidence]
    C --> D[Risk Engine<br/>ECDAT_RISK_V1]
    D --> E[PQC Decision Engine<br/>ECDAT_PQC_V1]
    D --> H[(SQLite Persistence)]
    E --> H
    A -.->|CryptoFinding| H
    B -.->|EvidenceItem| H
    G[Runtime observe CLI<br/>ECDAT_RUNTIME_V1] -->|RuntimeSnapshot| H
    H --> I[Backend API<br/>analysis/api, /api/v1]
    I -->|on demand| F[Migration Guidance<br/>ECDAT_MIGRATION_V1]
    I -->|on demand| K[Comparison / Drift engines]
    I --> J[Frontend<br/>frontend/, React + Vite]
```

Phase 0 architecture, as originally recorded (historical):

```mermaid
flowchart TD
    A[Discovery] --> B[Evidence]
    B --> C[Confidence]
    C --> D[Risk Engine<br/>ECDAT_RISK_V1]
    D --> E[PQC Decision Engine<br/>ECDAT_PQC_V1]
    E --> F[Migration Guidance<br/>ECDAT_MIGRATION_V1]
    G[Runtime<br/>ECDAT_RUNTIME_V1] -.->|runtime_status input| F
    D --> H[(SQLite Persistence)]
    E --> H
    A -.->|CryptoFinding| H
    B -.->|EvidenceItem| H
    H --> I[Backend API<br/>NOT YET IMPLEMENTED]
    F -.->|not yet persisted| I
    G -.->|SnapshotStore JSON files, separate from SQLite| I
    I --> J[Frontend<br/>NOT YET IMPLEMENTED]

    style I fill:#fee,stroke:#c33,stroke-dasharray: 5 5
    style J fill:#fee,stroke:#c33,stroke-dasharray: 5 5
```

**INTELLIGENCE CALCULATES → DATABASE STORES → API EXPOSES → FRONTEND DISPLAYS AND INTERACTS.**

The frontend, once built, must never independently calculate cryptographic
severity, quantum urgency, QER, contextual priority, overall risk,
confidence, PQC migration target/strategy/priority, or Migration Guidance.
Every one of these values is produced exactly once, by exactly one
authoritative backend module, and the frontend's only job is to render
whatever that module returned — including its `UNKNOWN`, `UNCERTAIN`, and
"requires manual review" states, without silently resolving them to
something more comfortable to display.

**Ownership map** (module → what it decides, never to be re-derived elsewhere):

| Question | Owner | Contract |
| :--- | :--- | :--- |
| What cryptography exists? | Discovery (`analysis/discovery/`) | `CryptoFinding` |
| What observations support it? | Evidence (`analysis/intelligence/evidence/`) | `EvidenceItem` / `EvidenceResult` |
| How strongly is it supported? | Confidence (`analysis/intelligence/confidence/`) | `ConfidenceResult` |
| How dangerous/urgent is it? | Risk (`analysis/intelligence/risk/`) | `RiskAssessment` |
| What PQC migration target applies? | PQC (`analysis/intelligence/pqc/`) | `PQCRecommendation` |
| What should the org actually do? | Migration Guidance (`analysis/intelligence/migration/`) | `MigrationGuidance` |
| What did we observe live? | Runtime (`analysis/intelligence/runtime/`) | `RuntimeObservation` / `RuntimeComparisonResult` / `DriftEvent` |
| Where is all of this stored? | Persistence (`analysis/intelligence/persistence/`) | SQLite tables (§9) |

---

## 2. Finding Contract

**Source**: `analysis/normalization/findings.py`, class `CryptoFinding` — a
plain (not frozen) `@dataclass`, produced by Discovery, normalized once,
never recalculated downstream.

| Field | Type | Required | Frontend Usage | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `id` | `str` | Yes | Primary key for all navigation/detail lookups | Deterministic SHA-256-derived id (`crypto_<hex12>`), **independent of line number** — stable across re-scans of unchanged code |
| `asset` | `str` | Yes | Logical grouping label (e.g. `"auth"`) | Discovery's coarse top-level-directory grouping, distinct from the persistence layer's file-level `assets` table (§9) |
| `algorithm` | `str` | Yes | Primary display value everywhere (badges, filters, grouping) | Canonical values today: `RSA, ECDSA, ECDH, AES, DES, TripleDES, MD5, SHA1, SHA256` (`CANONICAL_ALGORITHMS`); any other string is possible from a raw/unrecognized scan and must be displayed as-is, never hidden |
| `variant` | `Optional[str]` | No | Display alongside algorithm (e.g. "RSA 2048") | `None` for algorithms with no meaningful variant (e.g. hash functions) — must render as "—" or similar, never `"None"` as text or `0` |
| `operation` | `str` | Yes | Drives PQC/Migration role display, filterable | Canonical: `SIGN, VERIFY, ENCRYPT, DECRYPT, HASH, KEY_AGREEMENT, KEY_GENERATION, UNKNOWN` |
| `purpose` | `str` | Yes | Secondary descriptive text | Canonical: `AUTHENTICATION, ENCRYPTION, HASHING, KEY_AGREEMENT, UNKNOWN` — this is a **heuristic inference** from Discovery, not independently verified; display as informational, not as an authoritative security judgment |
| `file` | `str` | Yes | Location display, links to source view (if built) | Repository-relative path, forward-slash normalized |
| `line` | `int` | Yes | Location display | 1-indexed. **Never used for identity** — two scans of the same logical finding at different lines share the same `id` |
| `evidence_sources` | `List[str]` | Yes (defaults to `["SOURCE_CODE"]`) | Small badge list | Subset of `{SOURCE_CODE, CONFIGURATION, DEPENDENCY, CERTIFICATE, RUNTIME}`; this is a coarse summary — the full `EvidenceItem` list (§3) carries the actual detail |

**Serialization**: `to_dict()` (plain dict, JSON-serializable) / `to_json()`. No `from_dict`/`from_json` classmethod tests it round-trips fully — this is fine, it's a plain dataclass so field access is trivial.

**Model version**: none — `CryptoFinding` is frozen/stabilized by convention (Discovery is a stated "frozen" layer) but carries no explicit `model_version` field of its own.

---

## 3. Evidence Contract

**Source**: `analysis/intelligence/contracts/evidence_contract.py`.

### `EvidenceItem` (frozen dataclass)

| Field | Type | Required | Frontend Usage | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `source` | `str` | Yes | Badge/icon | One of `EvidenceSource`: `SOURCE_CODE, CONFIGURATION, DEPENDENCY, CERTIFICATE, RUNTIME` |
| `type` | `str` | Yes | Secondary label | Free-form but conventionally `STATIC_CODE`, `CONFIG_SETTING`, `DEPENDENCY_CAPABILITY` — not a closed enum in the contract itself |
| `description` | `str` | Yes | Main evidence text, display verbatim | Deterministic, factual, generated by the collector — never speculative language |
| `location` | `str` | Yes | Link/reference text | e.g. `"auth/auth.py:29"` or `"requirements.txt:1"` |
| `strength` | `str` | Yes | Badge (`STRONG`/`MEDIUM`/`WEAK`) | **This is the strength of this one observation only — it is NOT the finding's overall confidence.** Never sum, average, or otherwise combine multiple `strength` values on the frontend to produce a confidence-like number; that fusion is Confidence Engine territory (Dempster-Shafer, §4). |

### `EvidenceResult` (frozen dataclass)

| Field | Type | Notes |
| :--- | :--- | :--- |
| `finding_id` | `str` | Joins to `CryptoFinding.id` |
| `evidence_items` | `Tuple[EvidenceItem, ...]` | Deterministically sorted by `(source, location, type, description)` by `EvidenceFusion` — **order is meaningful and must be preserved on display**, not re-sorted by the frontend |

**Important semantic rule** (from `docs/contracts/evidence_confidence_contract.md`): absence of a particular evidence source (e.g. no `CONFIGURATION` evidence) must **never** be displayed or implied as "not used" / "unused" / "disproven." It means only that this particular source was not observed — the frontend must not synthesize a negative claim from an empty list.

**Persistence**: individual `EvidenceItem` rows, keyed by `finding_id` — see §9. There is currently **no persisted `EvidenceResult` object** (i.e., no stored Dempster-Shafer input bundle) — only the flat list of items per finding.

---

## 4. Confidence Contract

**Source**: `analysis/intelligence/contracts/evidence_contract.py`, class `ConfidenceResult`.

| Field | Type | Required | Frontend Usage | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `finding_id` | `str` | Yes | Join key | |
| `confidence_score` | `float` (`[0.0, 1.0]`) | Yes | Numeric display / progress-bar-style widget | **This is `Belief(H)` from Dempster-Shafer evidence theory, not a calibrated statistical probability.** Never label it "% probability" or "% chance this is real" in the UI — display it as "confidence score" or "belief score" verbatim. |
| `classification` | `str` | Yes | Primary badge | One of `CONFIRMED, PROBABLE, POSSIBLE, UNKNOWN` (`ConfidenceClassification`) — display the backend's classification directly; **do not** derive your own tier from `confidence_score` via a frontend threshold (that would silently duplicate `analysis/intelligence/confidence/classification.py`'s logic and could disagree with it, especially around the conflict-demotion rule) |
| `supporting_evidence` | `Tuple[str, ...]` | Yes | List of source badges | Distinct `EvidenceSource` values that survived Dempster-Shafer combination — **not** simply "every evidence source this finding has an item for"; it is the Confidence Engine's own judgment of which sources meaningfully corroborated the result |
| `explanation` | `str` | Yes | Expandable text | Deterministic, auditable prose (belief/plausibility/uncertainty/conflict narrative) — display verbatim, do not truncate mid-sentence in a way that changes its meaning |

**Explicitly required framing for the frontend** (from the task and from `docs/confidence_model.md`): *the confidence score is not a calibrated probability.* The frontend must display the backend value rather than interpreting it statistically — no "there is an 88% chance this is a real vulnerability" language; the correct framing is "the available evidence yields a belief score of 0.88 (CONFIRMED)."

**Persistence gap**: `ConfidenceResult.explanation` and `.supporting_evidence` are **not currently persisted as their own row anywhere**. Only `confidence_score` and `confidence_classification` survive, embedded as pass-through fields inside the persisted `RiskAssessment`/`PQCRecommendation`/`MigrationGuidance` rows (§9). A Confidence-specific screen showing the DS-fusion explanation text would need either a new persistence table or a live (non-persisted) re-run of the Confidence pipeline — see `docs/frontend_api_gaps.md`.

---

## 5. Risk Contract

**Source**: `analysis/intelligence/contracts/risk_contract.py`. Model version: `ECDAT_RISK_V1`.

### `RiskAssessment` (frozen dataclass)

| Field | Type | Required | Frontend Usage | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `finding_id` | `str` | Yes | Join key | |
| `model_version` | `str` | Yes (fixed) | Small metadata footer | Always exactly `"ECDAT_RISK_V1"` — display for audit traceability, never hide it |
| `cryptographic_severity` | `str` | Yes | Badge | `LOW, MEDIUM, HIGH, CRITICAL, UNKNOWN` |
| `quantum_urgency` | `str` | Yes | Badge | `LOW, MODERATE, HIGH, CRITICAL, UNKNOWN` |
| `quantum_exposure_ratio` | `Optional[float]` | Yes (nullable) | Numeric/gauge display | `(X+Y)/Z` continuous ratio; **`0.00` (non-quantum-vulnerable) and `None` (unknown/unquantified) are different states and must render differently** — `0.00` is "not applicable, confirmed safe from Shor's algorithm," `None` is "we don't have enough information to compute this at all." Never coerce `None` to `0`. |
| `contextual_priority_score` | `float` (`[0.0, 1.0]`) | Yes | Numeric/gauge | Weighted business-context score |
| `contextual_priority_classification` | `str` | Yes | Badge | `LOW, MODERATE, HIGH, CRITICAL` |
| `overall_risk_classification` | `str` | Yes | **The primary risk badge shown everywhere** | `LOW, MEDIUM, HIGH, CRITICAL` — **no `UNKNOWN`/`MINIMAL` value exists in this field's domain**; see the Unknown-severity caveat below |
| `confidence_score` | `float` | Yes | Pass-through display | Identical value to `ConfidenceResult.confidence_score` — echoed, not recomputed |
| `confidence_classification` | `str` | Yes | Pass-through display | Identical value to `ConfidenceResult.classification` |
| `assessment_state` | `str` | Yes | **Must always be shown alongside the risk badge** | `ASSESSED` or `UNCERTAIN` — see below |
| `explanation` | `str` | Yes | Expandable text | Deterministic 9-part audit narrative |
| `risk_factors` | `RiskFactors` (nested) | Yes | Breakdown panel | See below |
| `unknown_factors` | `Tuple[str, ...]` | Yes | Warning list | Names of inputs the Risk Engine could not determine |

### `RiskFactors` (nested frozen dataclass)

| Field | Type | Notes |
| :--- | :--- | :--- |
| `quantum_urgency` | `Optional[str]` | Raw qualitative value used in the weighted sum |
| `business_criticality` | `Optional[str]` | `LOW, MODERATE, HIGH, CRITICAL, UNKNOWN` |
| `data_sensitivity` | `Optional[str]` | Same domain |
| `external_exposure` | `Optional[str]` | `INTERNAL, LIMITED, EXTERNAL, INTERNET_FACING` (no `UNKNOWN` value — see contract note below) |
| `normalized_quantum_urgency` | `Optional[float]` | `0.00/0.33/0.67/1.00` mapping, for a breakdown chart |
| `normalized_business_criticality` | `Optional[float]` | Same |
| `normalized_data_sensitivity` | `Optional[float]` | Same |
| `normalized_external_exposure` | `Optional[float]` | Same |

**`UNKNOWN` and `UNCERTAIN` — exact implemented behavior, verified against `analysis/intelligence/risk/`:**

- **`Unknown ≠ Low` is enforced in code, not just documentation.** `SeverityEvaluator` (`analysis/intelligence/risk/severity.py`) returns `CryptographicSeverity.UNKNOWN` — never `LOW` — for any algorithm not in the versioned policy registry (`policies/severity_policy.py`).
- **There is a currently-unresolved, explicitly-documented ambiguity** (`docs/risk_engine_implementation.md` §10, still true in the current codebase): the frozen 4×4 Severity Floor Matrix has no row for `cryptographic_severity = UNKNOWN`. The implementation uses an isolated, clearly-labeled **provisional** fallback (`UNKNOWN_INTRINSIC_CONTEXT_MAPPING` in `decision.py`) that projects contextual priority directly onto `overall_risk_classification` for this one case. **The frontend must not treat this fallback as equivalent to the fully-modeled matrix cells** — if useful, the UI may visually distinguish "severity: UNKNOWN, provisional risk mapping used" from a normal assessed cell, but it must not silently normalize `UNKNOWN` severity into a numeric tier as if it were fully known.
- **`assessment_state = "UNCERTAIN"`** is set whenever any contextual factor is unknown, any quantum input is missing, the algorithm itself is unrecognized, or evidential confidence is `UNKNOWN`/`POSSIBLE` (or conflicted). **The frontend must display `UNCERTAIN` explicitly next to the risk badge** (e.g., "HIGH (UNCERTAIN — business criticality unknown)") — never silently show only `overall_risk_classification` as if the assessment were fully confirmed.
- **`quantum_urgency = "UNKNOWN"`** pairs with **`quantum_exposure_ratio = None`** — always together, never one without the other, per the contract's own `__post_init__` validation.

---

## 6. PQC Contract

**Source**: `analysis/intelligence/contracts/pqc_contract.py`. Model version: `ECDAT_PQC_V1`.

| Field | Type | Required | Frontend Usage | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `finding_id` | `str` | Yes | Join key | |
| `model_version` | `str` | Yes (fixed) | Metadata footer | Always `"ECDAT_PQC_V1"` |
| `input_algorithm` | `str` | Yes | Context display | Echo of `CryptoFinding.algorithm` actually consumed |
| `input_variant` | `Optional[str]` | Yes (nullable) | Context display | |
| `input_operation` | `str` | Yes | Context display, explains *why* this recommendation applies | This is the field that makes the recommendation operation-driven, not algorithm-name-driven — **surface it prominently**, e.g. "RSA used for SIGN" next to the recommendation, not just "RSA" |
| `quantum_vulnerability_status` | `str` | Yes | Badge | `QUANTUM_VULNERABLE, NOT_QUANTUM_VULNERABLE, CLASSICAL_WEAKNESS_ONLY, UNKNOWN` |
| `recommended_action` | `str` | Yes | Primary badge/heading | One of 9 values (§6.1 below) |
| `primary_candidate` | `Optional[str]` | Yes (nullable) | Primary recommendation text | e.g. `"ML-DSA"`, `"ML-KEM"`; `None` when no single candidate applies (ambiguous/unknown/unsupported/no-migration cases) — render as "No target selected," never blank or "N/A" without context |
| `alternate_candidates` | `Tuple[str, ...]` | Yes | Secondary list, **order-preserving** | e.g. `("SLH-DSA",)` for a high-priority signature finding, or `("ML-KEM", "ML-DSA")` for the role-ambiguous RSA KEY_GENERATION case — **do not sort, dedupe-and-reorder, or otherwise change this tuple's order**, it is deliberately sequenced |
| `migration_strategy` | `str` | Yes | Badge | `PURE_PQC, HYBRID_TRANSITIONAL, NOT_APPLICABLE` |
| `migration_priority` | `str` | Yes | **Priority badge — inherited verbatim from Risk, never recalculated** | `LOW, MEDIUM, HIGH, CRITICAL, NOT_APPLICABLE` (this 5th value exists only on this contract, not on Risk's own `overall_risk_classification`) |
| `risk_assessment_state` | `str` | Yes | Echoed alongside priority | `ASSESSED` / `UNCERTAIN`, copied from `RiskAssessment.assessment_state` |
| `confidence_score` | `float` | Yes | Echoed | |
| `confidence_classification` | `str` | Yes | Echoed | |
| `requires_manual_review` | `bool` | Yes | **Prominent flag/banner** | `True` for exactly 4 action values (§6.1) — this is an explicit output, never an exception or a log line the frontend has to infer |
| `policy_references` | `Tuple[str, ...]` | Yes | Citation list | e.g. `("FIPS 204", "NIST IR 8547")` — may legitimately be **empty** for unknown/unsupported/classical-DES cases; an empty list is not an error |
| `unknown_factors` | `Tuple[str, ...]` | Yes | Warning list | |
| `explanation` | `str` | Yes | Expandable text | Deterministic 10-part narrative |

### 6.1 `recommended_action` — exact enum (`PQCRecommendedAction`)

`MIGRATE_TO_KEY_ESTABLISHMENT_PQC`, `MIGRATE_TO_SIGNATURE_PQC`,
`ROLE_AMBIGUOUS_MULTIPLE_CANDIDATES`, `NO_PQC_MIGRATION_REQUIRED`,
`SYMMETRIC_KEY_LENGTH_REVIEW`, `NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY`,
`UNKNOWN_ALGORITHM`, `UNKNOWN_OPERATION`, `UNSUPPORTED_COMBINATION`.
`requires_manual_review = True` for exactly the last 4 of these
(`ROLE_AMBIGUOUS_MULTIPLE_CANDIDATES`, `UNKNOWN_ALGORITHM`,
`UNKNOWN_OPERATION`, `UNSUPPORTED_COMBINATION`) — verified directly in
`analysis/intelligence/pqc/policies/pqc_policy.py`.

**Migration priority pass-through rule** (`analysis/intelligence/pqc/mapping.py`, `resolve_migration_priority`):
`migration_priority` equals `RiskAssessment.overall_risk_classification`
**verbatim** for every action *except* `NO_PQC_MIGRATION_REQUIRED`,
`SYMMETRIC_KEY_LENGTH_REVIEW`, and
`NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY` — those three always show
`NOT_APPLICABLE` regardless of the underlying risk level. Notably,
`UNKNOWN_ALGORITHM`, `UNKNOWN_OPERATION`, `UNSUPPORTED_COMBINATION`, and
`ROLE_AMBIGUOUS_MULTIPLE_CANDIDATES` **still carry the real risk priority**
— the PQC recommendation being unresolved does not mean the underlying
finding is low priority, and the frontend must not treat
`requires_manual_review = True` as implying `migration_priority` should be
hidden or deprioritized.

---

## 7. Migration Guidance Contract

**Source**: `analysis/intelligence/migration/models.py`, class `MigrationGuidance`. Model version: `ECDAT_MIGRATION_V1`. Fully implemented (not a stub) — verified via `analysis/intelligence/migration/guidance.py` and its 7-file test suite.

| Field | Type | Required | Frontend Usage | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `finding_id` | `str` | Yes | Join key | |
| `model_version` | `str` | Yes (fixed) | Metadata | Always `"ECDAT_MIGRATION_V1"` |
| `current_algorithm` | `str` | Yes | Context | Echo of the finding |
| `current_variant` | `Optional[str]` | Yes (nullable) | Context | |
| `current_operation` | `str` | Yes | Context | |
| `current_purpose` | `str` | Yes | Context | Defaults to `"UNKNOWN"` if the source finding's purpose was empty |
| `current_location` | `str` | Yes | Location | Built as `"file:line"`, or just `file`, depending on what's available |
| `guidance_type` | `str` | Yes | Primary badge | `DIRECT_PQC_MIGRATION, HYBRID_TRANSITION, SYMMETRIC_KEY_REVIEW, CLASSICAL_REMEDIATION, MANUAL_REVIEW, NO_ACTION, UNSUPPORTED` (`GuidanceType`) |
| `recommended_target` | `Optional[str]` | Yes (nullable) | Primary recommendation | Mirrors PQC's `primary_candidate` for resolved cases; `None` for ambiguous/manual-review/unsupported/no-action cases |
| `alternate_targets` | `Tuple[str, ...]` | Yes | Secondary list, order-preserving | **Copied verbatim from `PQCRecommendation.alternate_candidates` with exactly one documented policy exception**: RSA + `KEY_GENERATION` always yields `("ML-KEM", "ML-DSA")` here regardless of what PQC returned, per the Migration Engine's own stated invariant #3 (`guidance.py` module docstring) |
| `migration_strategy` | `str` | Yes | Badge | `DIRECT_REPLACEMENT, HYBRID, NOT_APPLICABLE` — **note this is a different vocabulary than PQC's `migration_strategy`** (`PURE_PQC`/`HYBRID_TRANSITIONAL`/`NOT_APPLICABLE`) — do not conflate the two enums when displaying both on one screen |
| `migration_priority` | `str` | Yes | **Priority badge — inherited verbatim from PQC, never recalculated** | `CRITICAL, HIGH, MEDIUM, LOW, NOT_APPLICABLE` — identical value to `PQCRecommendation.migration_priority`, confirmed as a strict pass-through (`guidance.py`, "Strict Migration Priority Pass-through (NEVER recalculated)") |
| `recommended_actions` | `Tuple[str, ...]` | Yes | Numbered action list | Human-readable next steps, deterministic, deduplicated |
| `pre_migration_checks` | `Tuple[str, ...]` | Yes | Checklist | |
| `compatibility_considerations` | `Tuple[str, ...]` | Yes | Warning/info list | |
| `validation_steps` | `Tuple[str, ...]` | Yes | Checklist | May be appended to based on runtime status (§8) |
| `runtime_status` | `str` | Yes | Badge | `NOT_AVAILABLE, CORROBORATED, SHADOW, RUNTIME_ONLY, MISMATCH, UNKNOWN` (`RuntimeStatus`) — this is Migration's **own** vocabulary, adapted from Runtime's `ComparisonOutcome` (§8) |
| `manual_review_required` | `bool` | Yes | Prominent flag | Set `True` by many independent policy branches (unknown algorithm/operation, unsupported combination, RSA KEY_GENERATION ambiguity, low/uncertain confidence, `UNCERTAIN` risk state, `RUNTIME_ONLY`/`MISMATCH` runtime status) |
| `confidence_score` | `float` | Yes | Echoed | |
| `confidence_classification` | `str` | Yes | Echoed | |
| `risk_assessment_state` | `str` | Yes | Echoed | `ASSESSED`/`UNCERTAIN`, reused from Risk's own enum, not redefined |
| `unknown_factors` | `Tuple[str, ...]` | Yes | Warning list, deduplicated + sorted | Superset of PQC's own `unknown_factors`, with Migration-specific additions like `"evidential_confidence"`, `"risk_assessment_state"`, `"runtime_discrepancy"`, `"static_code_mapping"` |
| `policy_references` | `Tuple[str, ...]` | Yes | Citation list | |
| `explanation` | `str` | Yes | Expandable text | Deterministic 8-section narrative (per `docs/migration_guidance_specification.md` §12) |

**This is advisory guidance, not an automated migration mechanism** — stated
explicitly in the module docstring ("Does NOT perform code modification,
key generation, or automated migration") and enforced structurally: nothing
in `MigrationGuidance` is executable, and there is no "apply this
migration" action anywhere in the engine. **The frontend must present this
as a checklist/recommendation for a human engineer to act on, never as a
one-click "migrate now" button that performs any cryptographic change.**

---

## 8. Runtime Contract

**Source**: `analysis/intelligence/contracts/runtime_contract.py`. Model version: `ECDAT_RUNTIME_V1`.

### `RuntimeObservation` (frozen dataclass)

| Field | Type | Notes |
| :--- | :--- | :--- |
| `id` | `str` | Deterministic (`runtime_<hex12>`), independent of `observed_at` |
| `endpoint` | `str` | e.g. `"example.com:443"` |
| `tls_version`, `cipher_suite` | `Optional[str]` | |
| `certificate_subject`, `certificate_issuer`, `certificate_fingerprint`, `certificate_not_before`, `certificate_not_after` | `Optional[str]` | Certificate **metadata only** — the Runtime contract's module docstring explicitly forbids decrypted payloads or private key material anywhere in this object; there is nothing sensitive for the frontend to worry about accidentally over-displaying here |
| `key_type` | `Optional[str]` | `RSA, EC, DSA, UNKNOWN` |
| `key_size` | `Optional[int]` | |
| `signature_algorithm` | `Optional[str]` | |
| `derived_algorithms` | `Tuple[str, ...]` | Algorithms the observer projected from the handshake |
| `unavailable_fields` | `Tuple[str, ...]` | Fields the observer genuinely could not determine — subset of `{TLS_VERSION, CIPHER_SUITE, CERTIFICATE, KEY_TYPE, SIGNATURE_ALGORITHM}` or the sentinel `"ALL"` — **never silently omit these from display; an unavailable field is different from a field that was checked and found absent** |
| `observed_at` | `str` (ISO-8601) | |
| `observer_name` | `str` | |

### `RuntimeComparisonResult` — the canonical static-vs-runtime verdict (`ComparisonOutcome`, 5 values, not 3)

| Value | Meaning | Frontend framing |
| :--- | :--- | :--- |
| `CORROBORATED` | Static finding observed live | "Confirmed in runtime" |
| `STATIC_ONLY_UNVERIFIED` | The real shadow-crypto candidate state | "Shadow — found in code, not observed live" |
| `RUNTIME_ONLY_UNMAPPED` | Observed live with no matching static finding | "Runtime-only — no matching code finding" |
| `NO_RUNTIME_COVERAGE` | No observation exists at all for this finding | "No runtime data collected" — **not** "safe," **not** "unused" |
| `OUT_OF_RUNTIME_SCOPE` | This observer type could never see this algorithm (e.g. a hash function has no TLS handshake signal) | "Not observable by this method" — **not** "safe," **not** "unused" |

This 5-way split exists specifically so "we have no evidence" is never
conflated with "it's unused" (module docstring, `ComparisonOutcome`). **The
frontend must preserve this exact distinction** — collapsing
`NO_RUNTIME_COVERAGE` and `OUT_OF_RUNTIME_SCOPE` into one generic "No
Runtime Data" label is acceptable for a simple badge, but the underlying
value must remain retrievable (e.g. in a tooltip) since they mean
meaningfully different things to a security reviewer.

### `DriftEvent` / `DriftReport`

`DriftType` (7 values): `ALGORITHM_CHANGED, KEY_TYPE_CHANGED,
CERTIFICATE_CHANGED, TLS_VERSION_CHANGED, CIPHER_SUITE_CHANGED,
ENDPOINT_APPEARED, ENDPOINT_DISAPPEARED`. `ENDPOINT_APPEARED`/`DISAPPEARED`
are explicitly documented as *uncertain* states, not "added"/"removed"
claims — a missing endpoint may simply have been unreachable during that
particular scan, not actually decommissioned. `DriftEvent` fields: `id,
endpoint, drift_type, before_snapshot_id, after_snapshot_id, before_value,
after_value, explanation, changed_fields, detected_at, model_version`.
`DriftReport` bundles `endpoint_scope, before_snapshot_id,
after_snapshot_id, events, generated_at, model_version` plus a
`has_drift` convenience property.

### How Migration Guidance adapts Runtime — verified in `analysis/intelligence/migration/runtime_adapter.py`

Migration Guidance does **not** consume `ComparisonOutcome` directly in its
public contract — it exposes its **own** `RuntimeStatus` vocabulary
(`NOT_AVAILABLE, CORROBORATED, SHADOW, RUNTIME_ONLY, MISMATCH, UNKNOWN`),
translated by this exact table (`_OUTCOME_TO_STATUS`):

| Upstream `ComparisonOutcome` | Migration `RuntimeStatus` |
| :--- | :--- |
| `CORROBORATED` | `CORROBORATED` |
| `STATIC_ONLY_UNVERIFIED` | `SHADOW` |
| `RUNTIME_ONLY_UNMAPPED` | `RUNTIME_ONLY` |
| `NO_RUNTIME_COVERAGE` | `NOT_AVAILABLE` |
| `OUT_OF_RUNTIME_SCOPE` | `NOT_AVAILABLE` |

**Two important, precisely-verified facts for frontend implementers:**
1. This adapter **collapses** `NO_RUNTIME_COVERAGE` and
   `OUT_OF_RUNTIME_SCOPE` into a single `NOT_AVAILABLE` at the Migration
   Guidance layer — the finer 5-way distinction from §8 above is **only**
   available if the frontend separately queries Runtime's own
   `RuntimeComparisonResult` (once an API exists for it), not from
   `MigrationGuidance.runtime_status` alone.
2. **`MISMATCH` currently has no automatic derivation path.** There is no
   `ComparisonOutcome` value that maps to it in `_OUTCOME_TO_STATUS`, and
   no code path anywhere in the current Runtime or Migration pipelines
   passes the literal string `"MISMATCH"` into `generate_guidance()`. It
   exists in the `RuntimeStatus` enum and is fully handled if it does
   arrive (§7's `validation_steps`/`unknown_factors` logic), but under the
   system's current wiring, **the frontend should not expect to see
   `MISMATCH` in practice yet** — flagged here rather than silently
   assumed to be reachable, and listed as a backend consideration in
   `docs/frontend_api_gaps.md`.

---

## 9. Persistence Contract

**Source**: `analysis/intelligence/persistence/` (SQLite, stdlib `sqlite3`, no ORM). Full detail in `docs/database_persistence_specification.md` — summarized here for frontend relevance only.

| Table | Primary key | Foreign keys | Append-only or upsert | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `repositories` | `id` (`repo_<hash>`, derived from path) | — | Upsert (idempotent re-scan) | |
| `assets` | `id` (`asset_<hash>`, derived from repo+path) | `repository_id → repositories.id` | Upsert | File-level entity, distinct from `CryptoFinding.asset`'s logical label (which is stored as `findings.asset_label`) |
| `findings` | `finding_id` (**ECDAT's own id, never a second identity**) | `asset_id → assets.id` | Upsert (keyed by `finding_id`, which is line-independent) | |
| `evidence` | surrogate autoincrement `id` | `finding_id → findings.finding_id` | Insert with dedup on `(finding_id, source, type, location, description)` | |
| `risk_assessments` | surrogate autoincrement `id` | `finding_id → findings.finding_id` | **Append-only** (full history preserved) | `get_latest_risk_assessment()` for "current," `list_risk_assessments_for_finding()` for history |
| `recommendations` | surrogate autoincrement `id` | `finding_id → findings.finding_id` | **Append-only** (full history preserved) | Same latest/history split for PQC |

Structured fields (`evidence_sources`, `risk_factors`, `unknown_factors`,
`alternate_candidates`, `policy_references`) are stored as deterministic
JSON text and reconstructed into real tuples/dataclasses on read — the
frontend never sees raw JSON strings if it goes through the Python
persistence API; if a future HTTP API is built on top, it must perform this
same reconstruction server-side, never ship raw SQLite JSON text to the
browser to parse.

**No table currently exists for**: `MigrationGuidance` (see §11),
`ConfidenceResult` as its own entity (see §4's persistence gap),
`RuntimeObservation`/`RuntimeSnapshot`/`DriftEvent` (see §10).

> [!IMPORTANT]
> **The frontend MUST NOT access SQLite directly.** There is currently no
> HTTP API in front of this database at all (§ Step 4 findings below) — this
> is the most significant Phase 0 finding. All frontend database access
> must go through a backend API that does not yet exist.
>
> *Superseded (December 2026):* the backend API now exists (`analysis/api/`)
> and the rule above is enforced through it. Runtime snapshots and
> observations now also have SQLite tables (see Section 10's note).

---

## 10. Runtime Persistence Boundary

> *Superseded (December 2026):* runtime snapshots captured by the `observe`
> CLI are now persisted in SQLite (`analysis/intelligence/persistence/runtime.py`),
> and the API's runtime routes read from there. `SnapshotStore` JSON files
> remain in use only for the CLI `compare` and `drift` subcommands. Drift
> reports are still computed on demand (between the two most recent
> persisted snapshots) and are not persisted. The text below is the
> original Phase 0 finding.

Runtime **already owns its own persistence**:
`analysis/intelligence/runtime/snapshots/store.py`, class `SnapshotStore`,
saves/loads `RuntimeSnapshot` objects as local JSON files (default root
`.ecdat/snapshots/`), using the same `to_json()`/`from_json()` convention
every ECDAT contract implements. This is confirmed as the **only**
persistence mechanism anywhere under `analysis/intelligence/runtime/` — no
SQL table exists for it, and per the Database Audit already performed on
this codebase (`docs/database_persistence_specification.md` §13), this is
an intentional, reviewed decision, not an oversight. **Do not propose
duplicating Runtime persistence in SQLite or in the frontend** — if a
unified query surface is ever needed, the correct fix is a backend API
endpoint that reads `SnapshotStore` directly, not a new storage layer.

`DriftEvent`/`DriftReport` objects are **not persisted anywhere** — Runtime
computes drift on-demand by comparing the two most recent snapshots
(`SnapshotStore.latest_two()`) each time it's asked. There is no drift
history table or file store today.

---

## 11. Migration Persistence Boundary

**`MigrationGuidance` is currently NOT persisted anywhere.** Verified by
inspecting `analysis/intelligence/persistence/schema.py` directly — its six
tables are exactly `repositories, assets, findings, evidence,
risk_assessments, recommendations`; there is no `migration_guidance` table,
and no code anywhere in `analysis/intelligence/persistence/` imports or
references `MigrationGuidance`. This matches the explicit scope decision
recorded during the Database Audit (`docs/database_persistence_specification.md`
§14): the persistence layer's `risk_assessments`/`recommendations` tables
were deliberately designed so a future `migration_guidance` table can be
added later, append-only, in the identical shape, **without redesigning
anything already built** — but that table does not exist yet, and this
document does not invent one.

**Consequence for the frontend**: any screen that wants to show
`MigrationGuidance` today would need the backend to run
`MigrationPipeline.generate_guidance()` live, on demand, per request — it
cannot be read back from a stored row. This is listed as a P0 API gap in
`docs/frontend_api_gaps.md`.

---

## 12. API Inventory (Existing Endpoints)

> *Superseded:* the API now exists (17 routes under `/api/v1`). See
> `docs/api_specification.md` for the current endpoint list. The text below is the original Phase 0 finding.

**Finding: zero HTTP endpoints exist.** A repository-wide search for
`fastapi`, `FastAPI`, `APIRouter`, and `@app.get`/`@app.post` decorators
found no matches outside the Python virtual environment's own installed
packages (i.e., FastAPI is not even a declared dependency anywhere in this
project). There is no `main.py`, no `api/` directory, no route file, no
request/response Pydantic models. `README.md` §59 states the intended
backend technology is "Python, FastAPI," and explicitly notes: *"The
current repository may contain backend scaffolding, but the complete
backend integration is not yet the primary implemented workflow"* — this
document confirms, as of this inspection, that **no scaffolding exists
either**, not even a skeleton app.

The closest things to a "read API" today are:
1. **The Python persistence package itself**
   (`analysis/intelligence/persistence/`) — a real, callable, in-process
   read/write API, but it is a Python module, not an HTTP surface a browser
   can reach.
2. **`validate_scenarios.py`** — a CLI script that runs Discovery + Evidence
   through each `demo_scenarios/` fixture and prints a pass/fail report. It
   is a test/validation tool, not a data API, and is not meant to be
   adapted into one.
3. **Each engine's own CLI `main()`** (`repository_scanner.py`,
   `evidence_pipeline.py`, confidence/risk/pqc `pipeline.py` files) — each
   takes a repository path and prints JSON to stdout for *that one stage
   only*. None of them persist their output, none of them chain into the
   next stage automatically, and there is **no single orchestrator script**
   anywhere in the repository that runs Discovery → Evidence → Confidence →
   Risk → PQC → Migration Guidance → Persistence end-to-end in one call.
   This is a real, concrete gap for the "New Scan" screen (§13, §Backend
   Issues below).

| Screen / Feature | Endpoint | Method | Response | Status |
| :--- | :--- | :--- | :--- | :--- |
| *(every row)* | *(none exist)* | — | — | **MISSING** |

Every capability the frontend needs is therefore, without exception,
**MISSING** at the HTTP layer today. `docs/frontend_api_gaps.md` enumerates
exactly what needs to be built, prioritized, without implementing any of it
in this phase.

---

## 13. Frontend Screen ↔ Backend Data Matrix

| Frontend Screen | Backend Endpoint Needed | Contracts Consumed | Required Data | API Exists? |
| :--- | :--- | :--- | :--- | :--- |
| **Dashboard** | `GET /api/dashboard/summary` (aggregation) | `CryptoFinding`, `RiskAssessment`, `PQCRecommendation` (aggregated, not per-row) | Counts by risk tier, algorithm, quantum-vulnerability status; see §15 | MISSING |
| **Cryptographic Inventory** | `GET /api/findings?filter=...&sort=...&page=...` | `CryptoFinding` (+ asset/repository join) | Paginated finding list with algorithm/operation/file/asset columns | MISSING |
| **Findings** (same as above, possibly a synonym in the intended screen list) | `GET /api/findings` | `CryptoFinding` | Same as Inventory | MISSING |
| **Finding Detail** | `GET /api/findings/{finding_id}` (composed) | `CryptoFinding`, `EvidenceItem[]`, `ConfidenceResult`, `RiskAssessment`, `PQCRecommendation`, `MigrationGuidance`, Runtime status | Full composed detail view — see §14 | MISSING (though `persistence.queries.get_finding_detail()` already assembles finding+evidence+risk+pqc in-process — Migration and Runtime are not included in it today) |
| **Evidence** | `GET /api/findings/{finding_id}/evidence` | `EvidenceItem[]` | List of evidence rows for one finding | MISSING (`persistence.evidence.get_evidence_for_finding()` exists in-process) |
| **Risk** | `GET /api/findings/{finding_id}/risk` (latest) + `GET /api/findings/{finding_id}/risk/history` | `RiskAssessment` | Latest + historical risk assessments | MISSING (`persistence.risk.get_latest_risk_assessment()` / `list_risk_assessments_for_finding()` exist in-process) |
| **PQC Migration** | `GET /api/findings/{finding_id}/pqc` (latest) + history variant | `PQCRecommendation` | Latest + historical PQC recommendations | MISSING (`persistence.pqc.*` exist in-process) |
| **Migration Guidance** | `GET /api/findings/{finding_id}/migration-guidance` | `MigrationGuidance` | Guidance for one finding | MISSING **and not persisted** (§11) — would need a live pipeline run per request until a table exists |
| **Runtime** | `GET /api/runtime/snapshots`, `GET /api/runtime/comparison?repository=...` | `RuntimeSnapshot`, `RuntimeComparisonResult` | Snapshot list, comparison outcomes | MISSING; underlying data exists only in local JSON files (`SnapshotStore`), never in SQLite |
| **Drift** | `GET /api/runtime/drift?before=...&after=...` | `DriftReport`/`DriftEvent` | Computed on demand from two snapshots | MISSING; not persisted anywhere, always computed fresh |
| **Knowledge Graph** | *(none)* | — | — | **MISSING at every level** — no graph data structure, no relationship traversal beyond simple foreign keys, exists anywhere in the backend today. This is the least-supported screen in the intended list. |
| **CBOM** | *(none)* | — | — | **MISSING at every level** — `README.md` §57 explicitly states *"CBOM generation is not currently implemented in the MVP"* and no CycloneDX-related code exists anywhere in the repository |
| **Settings** | *(none)* | — | — | No configuration-persistence concept exists (e.g. no stored `RiskContext`/`PQCConfiguration` per user or per repository) — every pipeline call today takes its configuration as an in-memory Python argument, not a stored setting |
| **New Scan** | `POST /api/scans` (orchestration) | All of the above, chained | Trigger Discovery→Evidence→Confidence→Risk→PQC→Migration→Persist for a given repository path | MISSING, **and no backend orchestrator exists to call even in-process** — this is the single most important backend gap for the demo flow (see Backend Issues below) |

---

## 14. Finding Detail Data Flow

**Intended conceptual flow** (from the task and from the architecture
itself):

```
CryptoFinding → Evidence → Confidence → Risk → PQC Recommendation → Migration Guidance → Runtime Status
```

**Current backend capability, verified directly against the code:**

- `analysis.intelligence.persistence.queries.get_finding_detail(conn, finding_id)`
  **already exists** and returns, in one Python call:
  `{"finding": CryptoFinding, "evidence": [EvidenceItem, ...], "risk_assessment": RiskAssessment | None, "pqc_recommendation": PQCRecommendation | None}`.
  This covers 4 of the 7 conceptual stages efficiently (no N+1 — it issues
  a small, fixed number of targeted queries, not one per evidence item).
- **Not included, and would need to be added**: `ConfidenceResult` itself
  (only its two pass-through scalars are visible, embedded inside the
  returned `RiskAssessment`/`PQCRecommendation` — see §4's persistence
  gap), `MigrationGuidance` (not persisted at all — §11), and Runtime
  status (Runtime data lives in separate JSON snapshot files, never joined
  to a `finding_id` by any existing code path).

**What the exact API/read model would need to look like** (documented
here, **not implemented**):

1. A new backend function, conceptually
   `get_full_finding_detail(finding_id) -> FindingDetailResponse`, that:
   - Calls the existing `get_finding_detail()` for the first 4 stages
     (already efficient).
   - Separately re-runs (or reads a not-yet-existing persisted row for)
     `MigrationGuidance` — this requires `MigrationPipeline.generate_guidance()`
     to be invoked with the finding, its confidence, its risk assessment,
     and its PQC recommendation, all already in hand from step 1.
   - Separately looks up whether any `RuntimeComparisonResult` exists for
     this finding, by scanning the relevant `SnapshotStore` output (there is
     currently no index from `finding_id` to a runtime comparison — this
     lookup does not exist as a function anywhere today and would need to
     be written).
2. This is a **composition problem, not a missing intelligence problem** —
   every one of the 7 stages' logic already exists and is correct; what's
   missing is the glue that assembles them into one response for a single
   finding, plus the Migration/Runtime pieces of that glue specifically.

---

## 15. Dashboard Data Requirements

For every candidate metric, whether it can be derived safely from
already-returned data, or needs a dedicated backend aggregation:

| Metric | Source | API Availability | Derivable from existing return data? | Recommendation |
| :--- | :--- | :--- | :--- | :--- |
| Total findings | `findings` table `COUNT(*)` | MISSING | No — would require fetching every finding row and counting client-side, which does not scale and is not "deriving," it's replicating a query | **Backend aggregation endpoint required** |
| Files scanned | `assets` table `COUNT(*)` per repository | MISSING (`get_repository_overview()` exists in-process and already does this exact count) | N/A — already a backend-computed count | Expose the existing `get_repository_overview()` function via API |
| Repositories | `repositories` table `COUNT(*)`/list | MISSING | Trivial list, but still a backend query | **Backend endpoint required** (simple) |
| Critical/High/Medium/Low risk counts | `risk_assessments.overall_risk_classification` (latest per finding) | MISSING | Not safely — "latest per finding" requires a `GROUP BY`/window-function-style query; naively counting all historical rows would double-count re-evaluated findings | **Backend aggregation endpoint required**, using "latest per finding_id" semantics |
| Quantum vulnerable / quantum urgent counts | `risk_assessments.quantum_urgency` or `recommendations.quantum_vulnerability_status` (latest) | MISSING | Same "latest per finding" caveat as above | **Backend aggregation endpoint required** |
| Classical weaknesses count | `recommendations.recommended_action = NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY` (latest) | MISSING | Same caveat | **Backend aggregation endpoint required** |
| PQC migration candidates count | `recommendations.recommended_action IN (MIGRATE_TO_*)` (latest) | MISSING | Same caveat | **Backend aggregation endpoint required** |
| Confidence distribution | `risk_assessments.confidence_classification` or a dedicated confidence store (§4 gap) | MISSING | Same caveat, plus the underlying confidence explanation isn't persisted at all | **Backend aggregation endpoint required** |
| Algorithm distribution | `findings.algorithm` `GROUP BY` | MISSING | Technically derivable if the full finding list is already being fetched for the Inventory screen, but a dedicated `GROUP BY` query is far cheaper than transferring every row to count client-side | **Backend aggregation endpoint preferred** |
| "Priority findings" (e.g. top N by risk) | `risk_assessments` (latest) `ORDER BY` a priority rank | MISSING | **Cannot be derived client-side without inventing a sort order for LOW/MEDIUM/HIGH/CRITICAL** — that ordinal ranking must be defined once, on the backend, not duplicated as a frontend `{LOW:0, MEDIUM:1, ...}` map that could drift from any future risk-tier change | **Backend endpoint required**, with the ordering defined server-side |
| Recent activity | `findings.updated_at` / `risk_assessments.created_at` / `recommendations.created_at` `ORDER BY ... LIMIT N` | MISSING | Trivial query, but still backend | **Backend endpoint required** (simple) |

**Explicit rule**: do not hardcode dashboard numbers, and do not invent
demo metrics not backed by a real query — every number above must come
from a real `COUNT`/`GROUP BY` against the actual persisted data, computed
once, on the backend, not approximated or faked on the frontend while the
real endpoint is pending.

---

## 16. Frontend Rules That Must Not Violate Backend Authority

The frontend may **only render** values already returned by the backend.
It must never contain a conditional that re-derives an intelligence
conclusion. Concretely, none of the following patterns may ever appear in
frontend code, regardless of language/framework:

```
WRONG:  if (algorithm === "RSA") { risk = "HIGH" }
WRONG:  if (algorithm === "RSA" && operation === "SIGN") { target = "ML-DSA" }
WRONG:  if (confidence < 0.6) { priority = "LOW" }
WRONG:  if (quantumVulnerable) { risk = "HIGH" }
WRONG:  if (recommendedAction === "UNKNOWN_ALGORITHM") { priority = "NOT_APPLICABLE" }
        (this one is subtly wrong: per §6, several "unresolved" PQC
        actions still carry a real, non-NOT_APPLICABLE priority)
WRONG:  const riskRank = { LOW: 0, MEDIUM: 1, HIGH: 2, CRITICAL: 3 }
        (any ordinal/sort logic over a backend enum must be backend-defined,
        not re-invented per-frontend — see §15's "priority findings" row)
WRONG:  if (!riskAssessment) { risk = "LOW" }  // missing data is not "safe"
WRONG:  if (!pqcRecommendation) { pqc = "NO_ACTION" }
WRONG:  if (assessment_state === "UNCERTAIN") { hide the risk badge }
```

Correct usage is always a direct property read, never a conditional that
computes a *new* classification:

```
CORRECT: backendRisk.overall_risk_classification
CORRECT: backendPqc.primary_candidate
CORRECT: backendMigration.migration_priority
CORRECT: backendConfidence.classification
CORRECT: backendRisk.assessment_state  // rendered alongside the risk badge, not hidden
```

The only logic the frontend is permitted to apply to these values is
**display logic** — choosing a badge color for a known enum value, sorting
a list by a field the backend already returns, filtering a list by an
already-returned field's exact value, or showing/hiding a UI element based
on whether a field is `null`/empty (never inferring a *different*
conclusion from that absence).

---

## 17. Frontend Data Model Recommendation

**Recommendation: the frontend should consume backend contracts directly
via API response DTOs that mirror them field-for-field — it should not
invent a second, independent "frontend model" for intelligence data.**

Rationale:
- Every backend contract (`CryptoFinding`, `EvidenceItem`, `ConfidenceResult`,
  `RiskAssessment`, `PQCRecommendation`, `MigrationGuidance`,
  `RuntimeObservation`, `RuntimeComparisonResult`, `DriftEvent`) already has
  a stable `to_dict()`/JSON shape. A future FastAPI layer would naturally
  expose these as Pydantic response models with the *same* field names —
  there is no reason to rename `overall_risk_classification` to `riskLevel`
  or similar in a frontend-only model, since that renaming is exactly the
  kind of translation seam where a silent misinterpretation (e.g.
  re-deriving instead of passing through) tends to creep in.
- Each contract is already small, flat (or shallow-nested, e.g.
  `RiskAssessment.risk_factors`), and JSON-serializable — there is no
  ergonomic reason to wrap or restructure it.
- The frontend genuinely does need a few **lightweight, additive display
  models** that do not exist on the backend at all, and creating those is
  fine because they add no new intelligence: e.g. a `FindingListRow` view
  combining fields from `CryptoFinding` + the *latest* `RiskAssessment`'s
  `overall_risk_classification` for a table row, or a `DashboardSummary`
  DTO matching whatever aggregation endpoint gets built (§15). These are
  **read-shape conveniences**, not new authoritative models — they still
  contain zero fields the backend didn't already compute.

**What the frontend must not do**: define its own `RiskLevel` type with its
own ordering, its own `PQCTarget` enum, or its own confidence-tier mapping
that exists independently of the backend's enums — if the backend contract
changes an enum value or threshold, a duplicated frontend model can silently
drift out of sync and misrepresent the backend's actual conclusion.

---

## 18. Error / Unknown / Uncertain State Rendering

| Backend state | What it means | Correct frontend rendering | Forbidden frontend rendering |
| :--- | :--- | :--- | :--- |
| `cryptographic_severity = "UNKNOWN"` | Algorithm not in the Risk policy registry | Explicit "Severity: Unknown" badge, distinct styling from LOW/MEDIUM/HIGH/CRITICAL | Defaulting to "Low" or omitting the badge |
| `assessment_state = "UNCERTAIN"` | One or more inputs to Risk were missing/unknown | Shown alongside the risk badge always, e.g. "HIGH (Uncertain)" | Hiding it, or showing only `overall_risk_classification` alone |
| `quantum_exposure_ratio = null` | Quantum inputs (X/Y/Z) unknown — not computed | "Not calculated" / "—" | Rendering as `0` or `0.00` (which means something different — see §5) |
| `unknown_factors = []` (empty) | Nothing was unknown for this assessment | No warning shown | N/A |
| `unknown_factors = [...]` (non-empty) | Named list of what could not be determined | Visible warning list, itemized | Summarizing as a generic "some data missing" without the actual field names |
| No `EvidenceItem` for a given source (e.g. no `CONFIGURATION` evidence) | That source was not observed | Simply absent from the evidence list for that source | Displaying "not used" / "disproven" / "unused" for that source |
| `RuntimeComparisonResult.outcome = "NO_RUNTIME_COVERAGE"` | No observation exists | "No runtime data collected" | "Safe" / "Not vulnerable" / "Unused" |
| `RuntimeComparisonResult.outcome = "OUT_OF_RUNTIME_SCOPE"` | This algorithm can't be observed by this method at all | "Not observable via runtime" | Same badge/wording as `NO_RUNTIME_COVERAGE` if the UI ever needs to distinguish them (a shared simplified badge is fine; conflating the underlying meaning in documentation/tooltips is not) |
| `RuntimeComparisonResult.outcome = "STATIC_ONLY_UNVERIFIED"` (shadow) | Found in code, not seen live | "Shadow — not observed at runtime" | "Unused" / "Dead code" (the backend never claims the code is unreachable, only unobserved) |
| `PQCRecommendation.primary_candidate = null` | No single candidate resolved (ambiguous/unknown/unsupported/no-migration) | "No target selected" + show `alternate_candidates` if any, + show `recommended_action` for context | Blank cell with no explanation, or inventing a default target |
| `PQCRecommendation.requires_manual_review = true` | Explicit backend flag | Prominent banner/icon | Treating it as an error state to be dismissed, or hiding the rest of the recommendation |
| `MigrationGuidance.recommended_target = null` with `guidance_type = "MANUAL_REVIEW"` | Human judgment needed | Checklist of `recommended_actions`, no target field shown as if resolved | Falling back to `current_algorithm` as if it were the recommendation |
| No `RiskAssessment`/`PQCRecommendation`/`MigrationGuidance` row exists yet for a finding | Pipeline hasn't been run for this finding | "Not yet assessed" | "Low risk" / "No PQC action needed" / "No action needed" — **absence of an assessment is not itself a conclusion** |
| Backend/API error (once an API exists) | Request failed | Explicit error state, retry affordance | Silently falling back to a default risk/PQC value |

The one unifying rule, repeated because it is the single most important
constraint in this entire document: **missing data must never automatically
become LOW, SAFE, NO RISK, NO PQC, or NO ACTION, unless the backend
explicitly returned that exact conclusion as a real field value.**

---

## 19. Backend Issues Discovered (Documented, Not Fixed)

Per Step 12 of this phase's instructions, these are reported only — nothing
below was changed.

| Backend Issue | Why the Frontend Needs It | Recommended Backend Change | Priority |
| :--- | :--- | :--- | :--- |
| No HTTP API exists at all | Every screen needs one | Build a FastAPI application exposing the endpoints in `docs/frontend_api_gaps.md` | P0 |
| No end-to-end pipeline orchestrator exists (Discovery→...→Persistence in one call) | "New Scan" needs to trigger the whole chain from one user action | Add a single coordinator function (not a UI, just a Python function) that runs all six engines in sequence and persists the results via `ingest.persist_analysis_result()` and equivalents | P0 |
| `MigrationGuidance` is not persisted | Finding Detail / Migration Guidance screens need a stored, retrievable result, not a re-computed one on every request | Add a `migration_guidance` table to the persistence layer, in the exact append-only shape already reserved for it (`docs/database_persistence_specification.md` §14) | P0 |
| `ConfidenceResult.explanation`/`.supporting_evidence` are not persisted | A dedicated Confidence screen, or a "why this confidence score" expandable panel, has nothing to show beyond the two pass-through scalars | Either persist `ConfidenceResult` as its own table, or accept that Confidence detail requires a live (non-persisted) re-run — a real product decision, not something to default silently | P1 |
| No `finding_id → RuntimeComparisonResult` index exists | Finding Detail's "Runtime Status" section (and Migration Guidance's `runtime_status` input) currently requires bespoke, uncached lookups against JSON snapshot files | Add a lookup function (and, if performance requires it, a lightweight persisted index) mapping `finding_id` to its most recent `RuntimeComparisonResult` | P1 |
| No aggregation queries exist for dashboard metrics (latest-risk-per-finding counts, algorithm distribution, etc.) | Every Dashboard number in §15 needs one | Add dedicated aggregation functions/endpoints — do not have the frontend fetch full result sets to count client-side | P0 for the core counts, P1 for the rest |
| `MISMATCH` `RuntimeStatus` has no automatic derivation path from `ComparisonOutcome` | If a future screen wants to show "mismatch" states, none will ever appear under current wiring | Either extend `ComparisonOutcome` (a Runtime contract change, out of this phase's scope) or explicitly decide `MISMATCH` is reserved for a future capability and document that decision | P2 |
| `NO_RUNTIME_COVERAGE` vs `OUT_OF_RUNTIME_SCOPE` are collapsed into one `NOT_AVAILABLE` by the Migration adapter | A Runtime-detail screen wanting the finer distinction (§8) cannot get it from `MigrationGuidance` alone | Expose `RuntimeComparisonResult.outcome` directly through its own endpoint, in addition to (not instead of) `MigrationGuidance.runtime_status` | P1 |

---

## 20. Phase 0.5 Resolution Status (Added, Not a Rewrite of Section 19)

Section 19 above is preserved exactly as Phase 0 found it. This section
records which of those items Phase 0.5 (branch `backend-api-layer`,
`docs/api_specification.md`) resolved, and which remain open.

| Section 19 Issue | Phase 0.5 Status |
| :--- | :--- |
| No HTTP API exists at all | **Resolved.** 16 endpoints under `/api/v1` per Phase 0.5 (a recount in December 2026 finds 17 routes in `analysis/api/routes/`); see `docs/api_specification.md` §3. |
| No end-to-end pipeline orchestrator exists | **Resolved.** `analysis/api/services/scan_service.py:run_scan()`; see `docs/api_specification.md` §5. Migration Guidance is intentionally excluded from the scan-time chain (LOCKED DECISION 3) and remains computed on demand. |
| No aggregation queries exist for dashboard metrics | **Resolved.** `analysis/intelligence/persistence/queries.py:get_dashboard_summary()`; see `docs/api_specification.md` §9. |
| No `finding_id → RuntimeComparisonResult` index exists | **Resolved for the single-finding case**, via a live per-request lookup (`analysis/api/services/runtime_service.py`), not a persisted index — acceptable at MVP scale, revisit if snapshot volume grows. See `docs/api_specification.md` §7 for the exact, documented limitation this still carries (it cannot surface `RUNTIME_ONLY_UNMAPPED`, which is inherently observation-centric, not finding-centric). |
| `MigrationGuidance` is not persisted | **Still not persisted — this is intentional, not outstanding.** LOCKED DECISION 3 for this phase explicitly requires computing it on demand rather than adding a table. |
| `ConfidenceResult.explanation`/`.supporting_evidence` are not persisted | **Still open.** Not addressed by this phase; `docs/api_specification.md` does not expose a dedicated Confidence endpoint for the same reason Phase 0 found none possible. |
| `MISMATCH` `RuntimeStatus` has no automatic derivation path | **Still open**, unchanged. `docs/api_specification.md` §7 confirms the API layer does not invent one. |
| `NO_RUNTIME_COVERAGE` vs `OUT_OF_RUNTIME_SCOPE` collapse under `MigrationGuidance.runtime_status` | **Resolved.** `GET /findings/{id}/runtime` now exposes `RuntimeComparisonResult.outcome` directly, alongside (not instead of) the Migration Guidance endpoint. |
