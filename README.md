# ECDAT

## Enterprise Cryptographic Discovery and Analysis Tool

### SIH 2026 | Problem Statement 164

ECDAT is an evidence driven cryptographic intelligence platform designed to help enterprises discover cryptographic usage, understand the evidence supporting each finding, evaluate confidence, assess cryptographic risk, and plan migration toward post quantum cryptography.

The central idea behind ECDAT is:

> Do not merely report that a cryptographic algorithm was found. Determine how strongly the available evidence supports that finding, explain why, identify uncertainty, and connect the finding to risk and migration decisions.

> **About this README.** This document was revised on 9 December 2026 against commit `34601e6` so that it describes what is actually implemented. Earlier revisions described the Risk Engine, PQC Engine, runtime observation, drift detection, backend API and dashboard as *planned*; all of these now exist. Earlier status text and pre-implementation design proposals are preserved, clearly labelled, in [Appendix A](#appendix-a--historical-development-status) and [Appendix B](#appendix-b--historical-design-proposals-pre-implementation).

## Contents

- **Part I — Current state:** implementation status, architecture, technology, how to run, testing, evaluation, known limitations.
- **Part II — Design reference:** design philosophy, discovery, evidence and Dempster-Shafer confidence model, demo repository, engineering rules.
- **Part III — Downstream intelligence layers:** risk, PQC, migration guidance, runtime observation, drift, persistence, API, frontend.
- **Part IV — Roadmap:** capabilities that are not implemented.
- **Appendices:** historical development status and historical design proposals.

For a step-by-step walkthrough of the demo, see [`docs/demo_guide.md`](docs/demo_guide.md).

---

# Part I — Current State

## 1. Implementation Status

Status legend: **Implemented** = code exists and is exercised by automated tests. **Partial** = implemented with a material limitation noted. **Not implemented** = no code exists.

| Capability | Status | Location | Notes |
| :--- | :--- | :--- | :--- |
| Repository discovery (recursive walk, language dispatch) | Implemented | `analysis/discovery/repository_scanner.py` | Skips hidden, build and virtual-environment directories. |
| Python static analysis | Implemented | `analysis/discovery/scanners/python_scanner.py` | Python AST; heuristic, not full semantic/data-flow analysis. |
| Java static analysis | Partial | `analysis/discovery/scanners/java_scanner.py` | Regular expressions, not a parser. |
| JavaScript static analysis | Partial | `analysis/discovery/scanners/javascript_scanner.py` | Regular expressions; `.js` only (no `.jsx`, `.ts`, `.tsx`). |
| Finding normalization and deterministic IDs | Implemented | `analysis/normalization/`, `analysis/discovery/repository_scanner.py` | IDs exclude line numbers; repeated identical operations in one file get occurrence-indexed IDs (renumbering caveat in [Known Limitations](#8-known-limitations)). |
| Evidence collection (source code, configuration, Python dependency manifest) | Implemented | `analysis/intelligence/evidence/` | Configuration: `.conf`, `.ini`, `.cfg`. Dependency: Python requirements files. |
| Dempster-Shafer confidence fusion | Implemented | `analysis/intelligence/confidence/` | Built-in collectors produce supporting evidence only. |
| Risk Engine (`ECDAT_RISK_V1`) | Implemented | `analysis/intelligence/risk/` | Deterministic; severity × contextual priority matrix with Mosca-based quantum urgency. |
| PQC Decision Engine (`ECDAT_PQC_V1`) | Implemented | `analysis/intelligence/pqc/` | Operation-driven mapping (e.g. RSA SIGN → ML-DSA; AES-256 → no PQC migration). |
| Migration guidance (`ECDAT_MIGRATION_V1`) | Implemented | `analysis/intelligence/migration/` | Computed on demand; not persisted (by design). |
| Runtime TLS metadata observation | Implemented | `analysis/intelligence/runtime/observers/` | Handshake metadata only; no interception, no payload access. Triggered from the CLI only. |
| Static vs runtime comparison | Implemented | `analysis/intelligence/runtime/comparison/` | Exposed per finding via the API. |
| Drift detection | Implemented | `analysis/intelligence/runtime/drift/` | Between the two most recent persisted snapshots (API) or two JSON snapshot files (CLI). |
| SQLite persistence | Implemented | `analysis/intelligence/persistence/` | Findings, evidence, risk/PQC history, runtime snapshots. |
| FastAPI backend | Implemented | `analysis/api/` | 17 routes under `/api/v1`; no authentication. |
| React dashboard | Partial | `frontend/` | Dashboard, Inventory, Findings, Finding Detail, Runtime, Drift, PQC, Migration. Graph, CBOM and Settings are placeholders. |
| Docker Compose stack | Implemented | `docker-compose.yml`, `runtime_lab/` | Backend, frontend, two TLS lab services. See [`DOCKER.md`](DOCKER.md). |
| Runtime/certificate evidence in the confidence pipeline | Not implemented | — | `RUNTIME`/`CERTIFICATE` reliabilities are configured but no collector produces them. |
| Contradictory (negative) evidence from collectors | Not implemented | — | Exercised only at the `MassFunction` unit-test level. |
| Cryptographic knowledge graph | Not implemented | — | Frontend route is a placeholder. |
| CBOM generation | Not implemented | — | Frontend route is a placeholder. |

## 2. Architecture and Data Flow

### 2.1 Scan path (`POST /api/v1/scans`)

`analysis/api/services/scan_service.py:run_scan()` composes the existing engines in sequence:

```text
repository_path
    ↓
RepositoryScanner            (.py → AST, .java/.js → regex)
    ↓  List[CryptoFinding]
EvidencePipeline             (SOURCE_CODE, CONFIGURATION, DEPENDENCY collectors, deduplicated)
    ↓  Dict[finding_id, EvidenceResult]
ConfidencePipeline           (Dempster-Shafer, frame Θ = {H, ¬H})
    ↓  Dict[finding_id, ConfidenceResult]
RiskEngine                   (+ optional RiskContext supplied in the request)
    ↓  Dict[finding_id, RiskAssessment]
PQCEngine
    ↓  Dict[finding_id, PQCRecommendation]
SQLite                       (one transaction for the whole scan)
```

Persisted per finding: repository, asset, finding, evidence items, a new `RiskAssessment` row and a new `PQCRecommendation` row (both append-only, so re-scans build history). The confidence score and classification are stored inside the risk and PQC records; `ConfidenceResult` itself (explanation, belief/plausibility breakdown) is not stored as its own table.

### 2.2 Read path

The API reads persisted data. Two values are computed per request rather than stored:

- **Migration guidance** — `GET /findings/{id}/migration` runs the migration pipeline over the stored finding, risk and PQC records.
- **Runtime status** — `GET /findings/{id}/runtime` runs the comparison engine for that finding against the most recent stored runtime snapshot.

### 2.3 Runtime path

```text
python3 -m analysis.intelligence.runtime.pipeline observe host:port [host:port ...]
    ↓  real TLS handshake per endpoint (metadata only)
RuntimeSnapshot → saved to SQLite (same database as the API)
    ↓
GET /runtime/snapshots, GET /runtime/drift, GET /findings/{id}/runtime
```

Runtime observations are **not** fed into the evidence/confidence pipeline. They are compared with static findings separately.

### 2.4 Layer boundary rule

**Intelligence calculates → database stores → API exposes → frontend displays.** The frontend does not compute risk, confidence or PQC decisions.

## 3. Technology Stack (as implemented)

| Layer | Technology |
| :--- | :--- |
| Language (backend/analysis) | Python 3.11+ (Docker image uses 3.11; local development verified on 3.12) |
| Python static analysis | Python `ast` |
| Java / JavaScript static analysis | Regular expressions |
| API | FastAPI, Pydantic, Uvicorn |
| Persistence | SQLite (`data/ecdat.db` by default; override with `ECDAT_DB_PATH`) |
| Runtime observation | Python `socket` and `ssl`; optional `cryptography` for certificate parsing |
| Frontend | React 18, React Router 6, Vite 5, Tailwind CSS 3 |
| Frontend tests | Vitest, Testing Library, jsdom |
| Backend tests | pytest (plus `unittest`-style test classes) |
| Containers | Docker, Docker Compose v2; nginx for the frontend and TLS lab services |

Python dependencies are listed in `requirements.txt`; frontend dependencies in `frontend/package.json`. Technologies that appeared in earlier plans (Tree-sitter, Semgrep, NetworkX, PostgreSQL, CycloneDX) are **not** used; see [Appendix B](#appendix-b--historical-design-proposals-pre-implementation).

## 4. Repository Structure

```text
ecdat-mvp/
├── analysis/
│   ├── api/                     FastAPI app: routes/, schemas/, services/ (scan orchestration)
│   ├── discovery/               RepositoryScanner + scanners/ (python, java, javascript)
│   ├── normalization/           CryptoFinding model, canonicalization, finding IDs
│   └── intelligence/
│       ├── contracts/           Evidence/confidence, risk, PQC and runtime contracts
│       ├── evidence/            Collectors, fusion/deduplication, EvidencePipeline
│       ├── confidence/          Dempster-Shafer strategy, classification, explanations
│       ├── risk/                Risk Engine (+ tests/)
│       ├── pqc/                 PQC Decision Engine
│       ├── migration/           Migration guidance (+ tests/)
│       ├── runtime/             TLS observer, comparison, drift, JSON snapshot store (+ tests/)
│       └── persistence/         SQLite schema, save/load, dashboard queries
├── frontend/                    React + Vite dashboard (Vitest tests alongside pages)
├── runtime_lab/                 Two local nginx TLS services (TLS 1.2/RSA, TLS 1.3/EC)
├── demo_repository/             Primary end-to-end demo repository + ground_truth.json
├── demo_scenarios/              Controlled scenarios with ground_truth.json (scored by validate_scenarios.py)
├── docs/                        Specifications, contracts, demo guide
├── tests/                       Main pytest suite
├── validate_scenarios.py        Ground-truth evaluator for demo_scenarios/
├── docker-compose.yml, Dockerfile, DOCKER.md
└── requirements.txt
```

## 5. Running ECDAT

The full walkthrough is in [`docs/demo_guide.md`](docs/demo_guide.md). Quick reference:

**Docker (whole stack):**

```bash
./runtime_lab/certs/generate_certs.sh      # once
docker compose up -d --build
# Frontend: http://localhost:3000   API docs: http://localhost:8000/docs
```

**Local backend:**

```bash
python3 -m venv .venv            # or: uv venv
source .venv/bin/activate
pip install -r requirements.txt pytest httpx
uvicorn analysis.api.app:app --reload --port 8000
```

**Local frontend** (requires Node.js 18+):

```bash
cd frontend
npm install
npm run dev                      # http://localhost:5173
```

**Submit a scan:**

```bash
curl -s -X POST http://localhost:8000/api/v1/scans \
  -H "Content-Type: application/json" \
  -d '{"repository_path": "demo_repository"}'
```

Relative `repository_path` values resolve against the backend's working directory (the repository root).

**Command-line entry points** (JSON to stdout):

```bash
python3 -m analysis.discovery.repository_scanner <repo>          # discovery only
python3 -m analysis.intelligence.evidence.evidence_pipeline <repo>  # discovery + evidence
python3 -m analysis.intelligence.runtime.pipeline observe <host:port> [...]   # persists a snapshot
python3 -m analysis.intelligence.runtime.pipeline drift <before.json> <after.json>
python3 -m analysis.intelligence.runtime.pipeline compare <repo> <snapshot.json>
```

## 6. Testing

### 6.1 Commands

```bash
pytest                                   # full Python suite (tests/ and analysis/**/tests/)
pytest tests/test_confidence.py          # one module
ECDAT_RUNTIME_DOCKER=1 pytest analysis/intelligence/runtime/tests/test_docker_integration.py
                                         # opt-in; requires runtime_lab containers on 8443/8444
cd frontend && npm test                  # Vitest suite (requires Node.js)
```

Some runtime tests start a local TLS server on `localhost`; sandboxed environments may need permission to bind local sockets.

### 6.2 Latest verified results

Python suite, run on 9 December 2026 at commit `34601e6` (Python 3.12.3):

```text
705 passed, 3 skipped, 2 warnings, 125 subtests passed
```

After the uncommitted working-tree changes of the same day (`tests/test_confidence_validation.py`, `MassFunction` input validation, occurrence-indexed finding IDs and `tests/test_finding_id_occurrence.py`):

```text
793 passed, 3 skipped, 2 warnings, 125 subtests passed
```

- The 3 skipped tests are the opt-in Docker runtime-lab tests.
- The 2 warnings are third-party deprecation warnings (Starlette `TestClient`/httpx and AnyIO `BlockingPortal`).
- Code coverage has not been measured.
- **Frontend (Vitest) tests have not been verified** in the environment used for this revision because Node.js/npm were not installed. No frontend pass/fail result is claimed here.

These figures are a point-in-time record. Re-run the suite rather than relying on them.

## 7. Evaluation and Ground Truth

`validate_scenarios.py` runs Discovery → Evidence (with Confidence as informational output) over each scenario in `demo_scenarios/` and compares the findings with that scenario's `ground_truth.json`.

```bash
python3 validate_scenarios.py                    # all scenarios
python3 validate_scenarios.py shadow_crypto      # one scenario
```

After the per-scenario reports it prints an aggregate section: dataset size, per-language TP/FP/FN with precision, recall and F1, supported languages with no ground truth, unsupported-language files in the dataset, and scenario directories missing `ground_truth.json`. Scenarios that declare no static ground truth (the drift scenarios) are reported as `NOT EVALUATED`. The exit code is 0 only if every evaluated scenario passes.

Result reproduced on 9 December 2026 (discovery only):

| Language | TP | FP | FN | Precision | Recall | F1 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Python | 4 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| Java | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| JavaScript | — | — | — | no ground truth | — | — |

**These numbers are not a general accuracy claim.** The dataset is five expected findings and six expected-absent checks across small, purpose-built scenarios written by the same team that wrote the scanners. The evaluator does not score confidence, risk, PQC, runtime comparison or drift. The three drift scenarios contain no static ground truth and are not evaluated by it. `demo_repository/ground_truth.json` uses an older format and is not scored by this evaluator; `demo_repository/validate_demo.py` checks selected examples and does not run the ECDAT pipeline.

## 8. Known Limitations

These are known and documented deliberately; they should not be hidden in presentations.

**Discovery and identity**
1. Java and JavaScript scanners are regex-based and can miss or misread syntax variations (multi-line calls, aliases, indirection).
2. Python AST analysis is heuristic, not complete semantic or data-flow analysis.
3. `.jsx`, `.ts` and `.tsx` files are not scanned.
4. Finding IDs exclude the line number. Repeated identical operations in one file (same asset, file, algorithm, operation and variant) are told apart by occurrence order: the first keeps the base ID, later ones get an occurrence-indexed ID. IDs are stable when unrelated lines are added or removed, but **renumber when an earlier occurrence of the same group is added, removed or reordered**: the next occurrence then takes over that ID, and with it the persisted risk/PQC history. Before this change, repeated occurrences shared one ID, so history recorded for such an ID up to that point mixes the call sites. Two identical calls on the *same line* are still merged by the Python scanner's per-line deduplication.
5. Re-scanning a repository updates or inserts findings but does not remove findings whose code has since been deleted.

**Evidence and confidence**
6. Configuration and dependency collectors support a limited set of formats.
7. Collector exceptions and unparsable source files are skipped silently, without logging or reporting.
8. Built-in collectors produce supporting evidence only, so conflict is always zero in normal scans (e.g. the `configuration_mismatch` scenario reports no conflict).
9. Runtime and certificate observations are not part of the evidence/confidence pipeline.
10. Source reliability, evidence strength and classification thresholds are uncalibrated prototype parameters. A finding supported by source code alone scores 0.765 (PROBABLE); reaching CONFIRMED requires corroborating configuration evidence.
11. `MassFunction` rejects NaN, infinite, Boolean and out-of-range masses, positive mass on the empty set, and focal elements outside {H, NOT_H}. Inputs outside this frame (e.g. multi-hypothesis frames) are therefore not supported.

**Risk and PQC**
12. Risk and PQC rules are deterministic policy tables that require broader empirical validation.
13. Without a `risk_context` in the scan request, quantum urgency is `UNKNOWN` and assessments are marked `UNCERTAIN` (intentional: unknown is not low).

**Runtime**
14. The TLS observer disables certificate and hostname verification by default (lab use with self-signed certificates). This is not production-grade peer authentication.
15. Runtime observation can only be triggered from the CLI; there is no API endpoint for it.

**Security and deployment**
16. The API has no authentication or authorization.
17. `POST /api/v1/scans` will scan any directory readable by the backend process; deployments need a repository-path allow-list and access control.

**Not implemented**
18. Cryptographic knowledge graph, CBOM generation, and the Graph/CBOM/Settings frontend pages.

## 9. Documentation Index

| Document | Status |
| :--- | :--- |
| [`docs/demo_guide.md`](docs/demo_guide.md) | Current. Step-by-step demo and test commands. |
| [`DOCKER.md`](DOCKER.md) | Current for the container stack. |
| [`docs/api_specification.md`](docs/api_specification.md) | Current endpoint reference. |
| [`docs/confidence_model.md`](docs/confidence_model.md), [`docs/contracts/evidence_confidence_contract.md`](docs/contracts/evidence_confidence_contract.md) | Confidence model and contract. |
| [`docs/risk_model_specification.md`](docs/risk_model_specification.md), [`docs/risk_engine_implementation.md`](docs/risk_engine_implementation.md), [`docs/contracts/risk_contract.md`](docs/contracts/risk_contract.md) | Risk Engine specification and implementation. |
| [`docs/pqc_decision_engine_specification.md`](docs/pqc_decision_engine_specification.md), [`docs/pqc_implementation_overview.md`](docs/pqc_implementation_overview.md), [`docs/contracts/pqc_contract.md`](docs/contracts/pqc_contract.md) | PQC Decision Engine. |
| [`docs/migration_guidance.md`](docs/migration_guidance.md), [`docs/migration_guidance_specification.md`](docs/migration_guidance_specification.md), [`docs/contracts/migration_guidance_contract.md`](docs/contracts/migration_guidance_contract.md) | Migration guidance. |
| [`docs/runtime_observation_implementation.md`](docs/runtime_observation_implementation.md), [`runtime_lab/README.md`](runtime_lab/README.md) | Runtime observation and TLS lab. |
| [`docs/database_persistence_specification.md`](docs/database_persistence_specification.md) | Persistence schema. |
| [`docs/frontend_backend_contract.md`](docs/frontend_backend_contract.md), [`docs/frontend_api_gaps.md`](docs/frontend_api_gaps.md) | Phase 0 historical analysis; see the current-status note at the top of the contract. |

Some specification documents were written before their component was implemented and may still contain "planned" wording; where they disagree with the code, the code and this README are authoritative.

---

# Part II — Design Reference

The sections below describe the design principles and the evidence/confidence model. They were reviewed against the implementation for this revision.

## Project Vision

Traditional cryptographic discovery tools can identify algorithms, libraries, certificates, configurations, and other cryptographic artifacts.

ECDAT goes one step further.

The long term objective is to answer questions such as:

```text
What cryptography exists?

Where is it being used?

What independent evidence supports that finding?

How confident are we?

What evidence is missing?

Is there conflicting evidence?

What changed since the previous scan?

What is the associated cryptographic risk?

What is the post quantum migration recommendation?

What should the organization do next?
```

## Core Design Philosophy

ECDAT follows several important principles.

### Evidence before intelligence

The system must first collect observable evidence.

Confidence, risk, migration recommendations, and other intelligence should be derived from that evidence rather than invented independently.

The current conceptual pipeline is:

```text
Repository
    ↓
Discovery
    ↓
CryptoFinding
    ↓
Evidence Collection
    ↓
EvidenceResult
    ↓
Confidence Fusion
    ↓
ConfidenceResult
    ↓
Risk Analysis
    ↓
PQC Decision
    ↓
Migration Intelligence
```

All layers of this pipeline are now implemented (see [Implementation Status](#1-implementation-status)). Migration guidance is computed on demand rather than persisted.

> *Historical note:* when this section was first written, only Discovery, Evidence and Confidence existed and Risk and later layers were planned.

## Important Module Boundaries

The project is deliberately divided into layers.

### Discovery

Responsible for:
- Finding cryptographic patterns in source code
- Normalizing findings
- Assigning deterministic identifiers
- Reporting algorithm
- Reporting variant
- Reporting operation
- Reporting file
- Reporting line

Discovery should not:
- Calculate confidence
- Calculate risk
- Make PQC recommendations
- Inspect runtime behavior
- Generate CBOM
- Modify the dashboard

## Discovery Engine

Location:

```text
analysis/discovery/
```

The Discovery Engine is responsible for identifying cryptographic findings from source code.

Current supported languages:
- Python
- JavaScript
- Java

Python currently uses Python AST based analysis.

Java and JavaScript currently use regular-expression based detection, and only `.js` files are scanned for JavaScript (not `.jsx`, `.ts` or `.tsx`).

This provides structured analysis of Python source code rather than relying purely on raw text matching.

The scanner can identify examples such as:
- RSA
- AES
- DES
- TripleDES
- MD5
- SHA1
- SHA256

and selected cryptographic operations.

The discovery system also detects cryptographic code inside functions that may not currently be executed.

This is intentional.

Static discovery answers:

> Does cryptographic code exist in the repository?

It does not claim:

> Was this code executed?

That distinction becomes important for the Evidence and Runtime layers.

## Finding Normalization

Location:

```text
analysis/normalization/
```

The normalization layer converts scanner output into a common representation.

The objective is to ensure that different language scanners can produce findings that can be consumed by the same downstream systems.

A finding contains information such as:
- `finding_id`
- `algorithm`
- `variant`
- `operation`
- `file`
- `line`
- `language`

Finding identifiers are deterministic and are deliberately not dependent on line numbers.

This means that small source changes do not unnecessarily create a completely different identity for the same logical cryptographic finding.

> **Repeated occurrences:** two identical operations in the same file (for example two `hashlib.md5()` calls) would share an identifier, so `RepositoryScanner` assigns occurrence indices after sorting findings by file and line. The first occurrence keeps the base identifier; later occurrences get a distinct identifier from the same generator with an `#occurrence=<n>` qualifier. Removing or inserting an *earlier* occurrence renumbers the later ones; see [Known Limitations](#8-known-limitations).

## Evidence Layer

Location:

```text
analysis/intelligence/evidence/
```

The Evidence Layer answers:

> What observable information supports this cryptographic finding?

Current evidence sources are:
- `SOURCE_CODE`
- `CONFIGURATION`
- `DEPENDENCY`
- `CERTIFICATE`
- `RUNTIME`

Only the first three are currently implemented.

## Evidence Source Meaning

### SOURCE_CODE

Source code evidence represents direct static observation of cryptographic operations.

Example:
- RSA signing operation identified in `auth.py`

Current prototype strength:
- `STRONG`

### CONFIGURATION

Configuration evidence represents an actual configuration observation that corresponds to the finding.

Example:
- `security.conf` specifies an RSA related security setting

Current prototype strength:
- `MEDIUM`

Configuration evidence must represent something actually observed.

Missing configuration must never be interpreted as proof that cryptography is not being used.

### DEPENDENCY

Dependency evidence represents library capability.

Example:
- `cryptography` package is declared as a project dependency

This means:
- The project has access to a library capable of performing RSA operations.

It does not mean:
- The project definitely uses RSA.

This distinction is extremely important.

Dependency evidence is therefore currently treated as:
- `DEPENDENCY_CAPABILITY`

with prototype strength:
- `WEAK`

## Evidence Contract

Location:

```text
analysis/intelligence/contracts/evidence_contract.py
```

Documentation:

```text
docs/contracts/evidence_confidence_contract.md
```

The contract is shared between the Evidence and Confidence layers.

The contract defines objects such as:
- `EvidenceItem`
- `EvidenceResult`
- `ConfidenceResult`

It also defines the allowed evidence sources and confidence classifications.

The contract exists so that one module can evolve internally without forcing downstream modules to understand its implementation details.

## EvidenceResult

Conceptually:

```text
EvidenceResult
│
├── finding_id
│
└── evidence_items
    │
    ├── source
    ├── type
    ├── description
    ├── location
    └── strength
```

For example:

Finding:
- `RSA 2048`

Evidence:
- `SOURCE_CODE`
- `CONFIGURATION`
- `DEPENDENCY`

The Evidence Layer does not decide whether the finding is confirmed.

It only collects and organizes evidence.

## Evidence Fusion

Location:

```text
analysis/intelligence/evidence/fusion.py
```

Evidence fusion performs deterministic deduplication.

The same observation should not appear multiple times simply because multiple collectors encountered it.

The current deduplication identity considers:
- `source`
- `type`
- `location`
- `description`

This keeps the `EvidenceResult` clean and deterministic.

## Confidence Engine

Location:

```text
analysis/intelligence/confidence/
```

The Confidence Engine answers:

> How strongly does the available evidence support the finding?

This is intentionally separate from the Evidence Layer.

The Evidence Layer says:

> Here is what we observed.

The Confidence Engine says:

> Given those observations, here is how strongly they support the finding.

## Confidence Is Not Risk

These concepts must remain separate.

For example:

#### MD5

could have:
- Confidence: very high
- Risk: very high

because the system may have strong evidence that MD5 is genuinely used and MD5 may still represent significant cryptographic risk.

Similarly:

#### AES 256

could have:
- Confidence: very high
- Risk: relatively low

Therefore:

> **Confidence ≠ Risk**

Confidence describes the strength of evidence.

Risk describes the security consequence.

## Confidence Is Not Probability

The current Confidence Engine uses an evidence based score.

A confidence score such as:
- `0.88`

does not mean:

> There is an 88 percent probability that the finding is true.

It means that the Dempster Shafer model assigns:

$$ \text{Belief}(H) = 0.88 $$

under the configured evidence model.

The distinction is important because Dempster Shafer theory explicitly represents unresolved uncertainty.

## Dempster Shafer Strategy

Location:

```text
analysis/intelligence/confidence/strategies/dempster_shafer.py
```

The current MVP uses Dempster Shafer evidence theory.

The reason for selecting it is that ECDAT needs to handle:
- Multiple evidence sources
- Incomplete evidence
- Uncertainty
- Potential contradiction
- Different source reliability
- Explainable evidence fusion

The implementation is deliberately isolated behind a strategy interface so that another method can be evaluated later.

## Confidence Strategy Architecture

The architecture is:

```text
ConfidencePipeline
        │
        ▼
ConfidenceFusionStrategy
        │
        ▼
DempsterShaferStrategy
```

The strategy interface allows future implementations such as:
- `WeightedEvidenceStrategy`
- `BayesianStrategy`
- `MachineLearningStrategy`
- `HybridStrategy`

to be introduced without rewriting the pipeline.

This follows the principle that the confidence mathematics should be replaceable.

## Hypothesis Model

For each finding, the current model considers:

`H`

meaning:

The finding is genuinely applicable to the asset.

and:

`NOT_H`

meaning:

The finding is not applicable.

The model also contains:

`THETA`

representing unresolved uncertainty.

Therefore:

$$ \text{Theta} = \{H, \text{NOT\_H}\} $$

The important distinction is:

> **Unknown ≠ False**

For example, if a configuration does not mention RSA, that does not prove RSA is not used.

The missing information remains uncertainty.

## Evidence Strength

The current prototype uses these strength weights:

| Strength | Weight |
| :--- | :--- |
| STRONG | 0.85 |
| MEDIUM | 0.65 |
| WEAK | 0.25 |

These values are prototype calibration parameters.

They are not universal constants.

They should eventually be evaluated against labelled benchmark data.

## Source Reliability

The current prototype uses:

| Source | Reliability |
| :--- | :--- |
| SOURCE_CODE | 0.90 |
| CONFIGURATION | 0.70 |
| DEPENDENCY | 0.30 |
| CERTIFICATE | 0.85 |
| RUNTIME | 0.95 |

These values represent the current prototype assumptions.

They should not be presented as scientifically validated values.

Future benchmark data should be used to calibrate them.

## Intra Source Aggregation

Multiple observations from the same source category should not automatically be treated as independent evidence.

For example:
- Configuration line 1
- Configuration line 2
- Configuration line 3

should not automatically multiply confidence simply because three configuration observations exist.

ECDAT therefore currently uses a **Maximum Support Principle**.

For a source category:

$$ m_s(H) = \text{maximum support among observations} $$

The strongest observation represents the source category before reliability discounting.

This reduces artificial confidence inflation from repeated observations within the same evidence source.

## Reliability Discounting

The current implementation uses Shafer reliability discounting.

If a source has reliability:

`r`

support for the hypothesis is reduced according to that reliability.

The important property is that unreliable evidence is transferred to uncertainty rather than automatically becoming contradictory evidence.

Conceptually:

```text
Reliable evidence
        ↓
Support

Uncertain or unreliable evidence
        ↓
Uncertainty
```

It does not become:

```text
Not applicable
```

without actual contradictory evidence.

## Dempster Combination

Different evidence source categories are combined using classical Dempster combination.

For two mass functions:

`K` = conflict between the evidence bodies

The combined evidence is normalized using:

$$ 1 - K $$

The system explicitly records conflict.

This allows ECDAT to distinguish:

Strong agreement

from:

Strong contradiction

## Belief, Plausibility and Uncertainty

The current implementation calculates:

`Belief(H)`

as direct evidential support for the hypothesis.

It also calculates:

`Plausibility(H)`

as the maximum support that is not contradicted by the evidence.

Uncertainty is:

$$ \text{Plausibility}(H) - \text{Belief}(H) $$

which corresponds to the unresolved mass assigned to Theta.

Therefore:

$$ \text{Belief} \le \text{Plausibility} $$

always holds.

## Confidence Score

For the MVP:

$$ \text{confidence\_score} = \text{Belief}(H) $$

This choice is deliberate.

Belief represents evidence directly committed to the hypothesis.

Plausibility includes unresolved uncertainty and could therefore make a poorly supported finding appear more confident than the evidence warrants.

## Confidence Classification

The current prototype maps scores to:

| Classification | Score |
| :--- | :--- |
| CONFIRMED | 0.80 or higher |
| PROBABLE | 0.60 to less than 0.80 |
| POSSIBLE | 0.30 to less than 0.60 |
| UNKNOWN | below 0.30 |

These are prototype thresholds.

They are subject to future empirical calibration.

## Conflict Handling

The current high conflict threshold is:

$$ K \ge 0.50 $$

When high conflict occurs:

- `CONFIRMED` → `PROBABLE`
- `PROBABLE` → `POSSIBLE`
- `POSSIBLE` → `POSSIBLE`
- `UNKNOWN` → `UNKNOWN`

This is an ECDAT application safety policy.

It is not a mathematical requirement of Dempster Shafer theory.

The purpose is to avoid overstating confidence when the evidence strongly contradicts itself.

## Example Confidence Calculation

Consider:

`RSA 2048`

with:
- `SOURCE_CODE`
- `CONFIGURATION`
- `DEPENDENCY`

The prototype currently produces approximately:

```text
Belief(H)      = 0.8815
Plausibility   = 1.0000
Uncertainty    = 0.1185
Conflict       = 0.0000
Classification = CONFIRMED
```

The interpretation is:

There is strong evidence supporting the finding.

Some uncertainty remains.

There is no detected contradiction between the evidence sources.

The finding therefore reaches the current CONFIRMED threshold.

It should not be interpreted as an 88.15 percent probability.

## Demo Repository

The controlled demonstration repository is:

```text
demo_repository/
```

Current structure:

```text
demo_repository/
├── auth/
│   └── auth.py
│
├── payments/
│   └── payments.py
│
├── legacy/
│   └── legacy.py
│
├── config/
│   └── security.conf
│
├── ground_truth.json
├── requirements.txt
└── validate_demo.py
```

The demo repository provides known cryptographic cases that allow the system to be tested against known ground truth.

## Current Demo Cases

The current demonstration contains five main cases.

### Case A
#### RSA 2048

Used for authentication signing.

Expected:
- High confidence
- High cryptographic concern
- PQC direction: ML DSA

### Case B
#### AES 256

Used for payment related encryption.

Expected:
- High confidence
- Lower immediate quantum migration concern

AES 256 is not automatically replaced with ML KEM.

### Case C
#### SHA1

Used as a legacy hashing example.

Expected:
- High confidence
- High cryptographic concern
- Migration toward stronger hashing

### Case D
#### MD5

Used as a legacy hashing example.

Expected:
- High confidence
- High cryptographic concern
- Migration toward stronger hashing

### Case E
#### TripleDES

Located in a legacy function.

The important demonstration concept is that static discovery can identify cryptographic code even when runtime execution has not been demonstrated.

The system must therefore not claim that static discovery proves runtime execution.

## Ground Truth

The demo repository contains:

```text
ground_truth.json
```

Ground truth is important because ECDAT is intended to eventually support empirical evaluation.

Future benchmark evaluation should compare:

Actual finding

against:

ECDAT finding

and eventually compare:

```text
Actual truth
        ↓
Observed evidence
        ↓
Confidence output
```

This is especially important for evaluating whether confidence scores are meaningful.

> **Current evaluation scope:** `demo_repository/ground_truth.json` predates the scenario ground-truth format and is not scored automatically. Scored evaluation uses `demo_scenarios/*/ground_truth.json` via `validate_scenarios.py`; see [Evaluation and Ground Truth](#7-evaluation-and-ground-truth). `demo_repository/validate_demo.py` checks selected examples and cryptographic behaviour; it does not run the ECDAT pipeline.

## Test Development Rule

Whenever a new behavior is introduced:

1. Implement the behavior
2. Add tests
3. Run the relevant test file
4. Run the complete test suite
5. Inspect Git status
6. Commit only after everything passes

Do not rely only on manually checking that the application appears to work.

Automated tests are part of the implementation.

## Shared Contract Rule

The shared contract is particularly important.

Location:

```text
analysis/intelligence/contracts/evidence_contract.py
```

Documentation:

```text
docs/contracts/evidence_confidence_contract.md
```

Before changing the contract:

1. Understand why the field exists
2. Check every module that consumes it
3. Check all tests
4. Discuss the change with the owner of the affected module
5. Update documentation
6. Update tests

Do not casually modify the contract to make a local implementation easier.

## Evidence Layer Rules

The Evidence Layer should follow these rules.

- Evidence must represent an observation.
- Evidence must not invent facts.
- Missing evidence must not become negative evidence.
- Dependency capability must not be presented as proof of usage.
- Static source evidence must not be presented as runtime execution proof.
- Evidence collection must remain separate from confidence calculation.

## Confidence Layer Rules

The Confidence Layer should follow these rules.

- Confidence must be derived from EvidenceResult.
- Confidence must not inspect raw source files directly.
- Confidence must not calculate cryptographic risk.
- Confidence must not make PQC migration decisions.
- Confidence must not modify the EvidenceResult.
- Confidence must remain replaceable through the strategy interface.
- Confidence score must not be described as calibrated probability.

## Current Confidence Limitations

The current Confidence Engine is an MVP.

Important limitations include:
- Source reliability values have not yet been empirically calibrated.
- Evidence strength values have not yet been empirically calibrated.
- Classification thresholds have not yet been empirically calibrated.
- Current evidence sources are not necessarily statistically independent.
- The current end to end demo does not yet contain genuine runtime contradiction.
- The current hypothesis is intentionally simplified.
- Confidence does not currently distinguish all possible states such as existence, reachability, execution, and external exposure.

These limitations are known and should not be hidden.

They provide future research and improvement opportunities.

## Future Machine Learning Integration

The architecture is intentionally designed so that machine learning can be introduced later.

There are two main integration paths.

### ML as an evidence producer

A machine learning model could identify patterns and produce structured evidence.

Conceptually:

```text
ML Detector
    ↓
EvidenceItem
    ↓
Evidence Layer
    ↓
Confidence Engine
```

The ML model becomes another source of evidence.

### ML as a confidence strategy

A machine learning model could also implement the confidence strategy interface.

Conceptually:

```text
ConfidencePipeline
        ↓
ConfidenceFusionStrategy
        ↓
MachineLearningStrategy
```

The rest of ECDAT would not need to know the internal implementation of the model.

## Future Confidence Evaluation

Once suitable labelled datasets are available, multiple approaches should be compared using the same evidence and ground truth.

Potential approaches include:
- Weighted scoring
- Dempster Shafer
- Bayesian methods
- Machine learning
- Hybrid approaches

Evaluation should consider:
- Precision
- Recall
- F1
- False positive rate
- False negative rate
- Brier score
- Expected calibration error
- Log loss
- Reliability diagrams
- Conflict detection
- Uncertainty quality
- Missing evidence robustness
- Contradictory evidence robustness
- Computational cost
- Explainability

The MVP does not need to prove that Dempster Shafer is universally superior.

The MVP needs a sound, replaceable, testable strategy.

## Local First Architecture

ECDAT is intended to follow a local first model.

The long term architecture is:

```text
User Machine
    │
    ├── React Dashboard
    │
    ├── FastAPI Local Server
    │
    ├── Analysis Engine
    │
    ├── Evidence Engine
    │
    ├── Confidence Engine
    │
    ├── Risk Engine
    │
    ├── PQC Engine
    │
    └── Local Database
```

The important security principle is:

> ECDAT comes to the data, not the data to ECDAT.

Enterprise source code should not need to be uploaded to an external service simply to perform cryptographic analysis.

Local first is a design choice and security advantage.

It should not be described as an entirely new concept by itself.

## Code Quality Principles

The project should follow:
- Single responsibility
- Clear interfaces
- Small modules
- Deterministic behavior
- Explicit contracts
- Testable components
- Replaceable strategies
- Minimal coupling
- Clear ownership boundaries

Avoid:
- Large monolithic files
- Hidden global state
- Hardcoded business decisions inside scanners
- Confidence calculations inside discovery
- Risk calculations inside confidence
- PQC decisions inside risk
- Direct UI dependencies inside analysis code

## What Each Layer Should Answer

A useful mental model for the team is:

#### Discovery
"What cryptography did we find?"

#### Evidence
"What observations support this finding?"

#### Confidence
"How strongly do those observations support it?"

#### Risk
"How dangerous or urgent is it?"

#### PQC
"What migration direction is appropriate?"

#### Runtime
"What cryptography is actually being observed?"

#### Drift
"What changed?"

#### Graph
"How are all these entities related?"

#### Dashboard
"How do we communicate the intelligence?"

## MVP Strategy

The goal is not to build every feature of a commercial cryptographic management platform.

The goal is to build one technically convincing end to end workflow.

The recommended MVP demonstration is:

```text
Repository
    ↓
Cryptographic discovery
    ↓
Evidence collection
    ↓
Evidence inspection
    ↓
Confidence calculation
    ↓
Risk prioritization
    ↓
PQC recommendation
    ↓
Clear dashboard explanation
```

A smaller workflow that works reliably is more valuable than many incomplete features.

## Important Non Goals

The project should not attempt to become everything at once.

Current non goals include:
- Full enterprise scanning of every programming language
- Complete arbitrary binary analysis
- Production runtime instrumentation for every infrastructure platform
- Custom cryptographic implementation
- Custom PQC implementation
- Proprietary machine learning model for the MVP
- Replacing every commercial cryptographic management platform
- Opaque AI generated confidence scores

## Research Positioning

ECDAT should be positioned carefully.

Individual capabilities such as:
- Cryptographic discovery
- CBOM
- Runtime monitoring
- Cryptographic graphs
- PQC migration
- Drift detection
- AI assisted analysis

may already exist in research or commercial systems.

The project's technical contribution is therefore not:

> We invented cryptographic discovery.

Instead, the stronger positioning is:

> ECDAT integrates heterogeneous cryptographic evidence into an auditable intelligence workflow where findings carry provenance, confidence, uncertainty, conflict information, risk context, and migration guidance.

Novelty claims should always be made carefully and supported by research.

## Important Terminology

#### Finding

A normalized cryptographic observation produced by Discovery.

#### Evidence

An observable fact supporting or contextualizing a finding.

#### Evidence Source

The origin of evidence.

Examples:
- `SOURCE_CODE`
- `CONFIGURATION`
- `DEPENDENCY`
- `CERTIFICATE`
- `RUNTIME`

#### Confidence

The strength of evidential support for a finding.

#### Risk

The potential security consequence or urgency associated with a finding.

#### Uncertainty

Evidence that has not been committed to either the hypothesis or its negation.

#### Conflict

Evidence that supports contradictory propositions.

#### Shadow Finding

A finding observed by one evidence source but absent from the expected inventory.

#### Drift

A meaningful change in cryptographic state between observations or snapshots.

#### CBOM

Cryptography Bill of Materials.

#### PQC

Post Quantum Cryptography.

## Current Important Design Decisions

The following decisions have intentionally been made.

- Discovery is separate from Evidence.
- Evidence is separate from Confidence.
- Confidence is separate from Risk.
- Confidence uses a replaceable strategy interface.
- Dempster Shafer is the MVP confidence strategy.
- Confidence is evidence based rather than probability based.
- Missing evidence represents uncertainty.
- Dependency evidence represents capability rather than proof of usage.
- Multiple observations from the same source are not treated as independent by default.
- Conflict is explicitly measured.
- High conflict causes conservative classification demotion.
- Prototype parameters are documented as calibration parameters.
- Machine learning is not hardwired into the Confidence Engine.

These decisions should not be changed casually.

## Current Test Requirement

Before creating a pull request or committing significant work, run the full suite:

```bash
pytest
```

All tests should pass. See [Testing](#6-testing) for the most recent verified result; if the test count changes because tests were intentionally added or removed, record the reason.

If an existing test fails:
- Do not simply delete the test.
- Do not weaken the assertion without understanding why.
- Do not ignore the failure.
- Investigate the implementation or the test assumption.

---

# Part III — Downstream Intelligence Layers

These layers were listed as "planned" in earlier revisions of this README and are now implemented. The authoritative specifications are in `docs/`; this part gives a brief, verified summary.

## Risk Engine (`ECDAT_RISK_V1`)

Location: `analysis/intelligence/risk/`. Specification: `docs/risk_model_specification.md`.

Inputs: `CryptoFinding`, `ConfidenceResult`, and an optional `RiskContext` (protection lifetime, migration time, quantum planning horizon, business criticality, data sensitivity, external exposure).

Stages:
1. **Intrinsic cryptographic severity** from a policy registry (e.g. MD5 → CRITICAL, RSA → HIGH, AES-256 → LOW).
2. **Quantum urgency** from the Mosca relation, expressed as the quantum exposure ratio QER = (X + Y) / Z. If any of X, Y or Z is missing, urgency is `UNKNOWN`.
3. **Contextual priority** from normalized contextual factors.
4. **Overall risk** from a 4×4 severity × contextual-priority matrix with a severity floor, so context cannot lower a severe finding below its intrinsic severity.
5. **Assessment state:** `ASSESSED` when all inputs are known; `UNCERTAIN` when any are missing (unknown is never treated as low).
6. A deterministic multi-part explanation.

The weighted-sum model shown in [Appendix B](#appendix-b--historical-design-proposals-pre-implementation) was an early proposal and is not what was implemented.

## PQC Decision Engine (`ECDAT_PQC_V1`)

Location: `analysis/intelligence/pqc/`. Specification: `docs/pqc_decision_engine_specification.md`.

The engine maps algorithm and operation (not algorithm alone) to a recommendation:

| Example finding | Quantum status | Recommended action | Candidate |
| :--- | :--- | :--- | :--- |
| RSA-2048 SIGN | `QUANTUM_VULNERABLE` | `MIGRATE_TO_SIGNATURE_PQC` | ML-DSA (alternate SLH-DSA) |
| AES-256 ENCRYPT | `NOT_QUANTUM_VULNERABLE` | `NO_PQC_MIGRATION_REQUIRED` | — |
| MD5 / SHA1 HASH, TripleDES ENCRYPT | `CLASSICAL_WEAKNESS_ONLY` | `NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY` | — |

Unknown or ambiguous inputs produce explicit unknown or manual-review states rather than a guessed recommendation.

## Migration Guidance (`ECDAT_MIGRATION_V1`)

Location: `analysis/intelligence/migration/`. Generated on demand by `GET /api/v1/findings/{id}/migration` from the persisted finding, latest risk assessment and latest PQC recommendation. It is intentionally not persisted.

## Runtime Observation, Comparison and Drift (`ECDAT_RUNTIME_V1`)

Location: `analysis/intelligence/runtime/`. Details: `docs/runtime_observation_implementation.md`.

- **Observation:** `StdlibSSLTLSObserver` performs one real TLS handshake per endpoint and records TLS version, cipher suite and certificate metadata (subject, issuer, fingerprint, validity, key type and size, signature algorithm). It never reads application data and is not an interception proxy. Certificate verification is disabled by default for the self-signed lab services.
- **Comparison:** the `ComparisonEngine` classifies each static finding as `CORROBORATED`, `STATIC_ONLY_UNVERIFIED` (a shadow-crypto *candidate*, not a confirmed negative), `NO_RUNTIME_COVERAGE` or `OUT_OF_RUNTIME_SCOPE`. Repository-wide comparison (CLI `compare`) can also report `RUNTIME_ONLY_UNMAPPED` observations.
- **Drift:** the `DriftEngine` diffs two snapshots and reports `ENDPOINT_APPEARED`/`DISAPPEARED`, `TLS_VERSION_CHANGED`, `CIPHER_SUITE_CHANGED`, `ALGORITHM_CHANGED`, `KEY_TYPE_CHANGED` and `CERTIFICATE_CHANGED` events.

## Persistence

Location: `analysis/intelligence/persistence/`. Schema: `docs/database_persistence_specification.md`.

SQLite tables hold repositories, assets, findings, evidence, risk assessments (append-only history), PQC recommendations (append-only history) and runtime snapshots/observations. Repository and asset IDs are derived from the repository's absolute path, so scanning the same repository from the host and from a container creates two repository rows (see `DOCKER.md`).

## Backend API

Location: `analysis/api/`. Reference: `docs/api_specification.md`. Interactive docs at `http://localhost:8000/docs`.

| Area | Endpoints (prefix `/api/v1`) |
| :--- | :--- |
| Repositories | `GET /repositories`, `GET /repositories/{id}`, `POST /repositories` |
| Scans | `POST /scans` |
| Findings | `GET /findings` (filters, pagination), `GET /findings/{id}`, `/evidence`, `/risk`, `/risk/history`, `/pqc`, `/pqc/history`, `/migration`, `/runtime` |
| Dashboard | `GET /dashboard/summary` |
| Runtime | `GET /runtime/snapshots`, `GET /runtime/snapshots/{id}`, `GET /runtime/drift` |

CORS origins are configured by `ECDAT_CORS_ORIGINS` (default: local Vite and port-3000 origins). The database path is configured by `ECDAT_DB_PATH`.

## Frontend

Location: `frontend/` (entry point `frontend/src/App.jsx`). Implemented pages: Dashboard, Inventory, Findings list, Finding detail (discovery, evidence, confidence, uncertainty, risk, PQC, migration and runtime sections), Runtime, Drift, PQC and Migration. Graph, CBOM and Settings routes render a placeholder page. The API base URL is set by `VITE_API_BASE_URL` (default `http://localhost:8000`).

---

# Part IV — Roadmap (Not Implemented)

The following items do not exist in the codebase. They are listed so they are not mistaken for implemented functionality.

- Cryptographic knowledge graph.
- CBOM (Cryptography Bill of Materials) generation, e.g. CycloneDX.
- Graph, CBOM and Settings frontend pages.
- Runtime and certificate evidence collectors feeding the confidence pipeline.
- Collector-produced contradictory evidence (and therefore real conflict in normal scans).
- JSX/TypeScript scanning; parser-based Java and JavaScript analysis.
- Scope-aware finding identifiers (e.g. by enclosing function) to reduce occurrence renumbering, and removal of stale findings on re-scan.
- API-triggered runtime observation, authentication, and repository-path authorization.
- Empirical calibration of confidence, risk and PQC parameters against a labelled dataset.

---

# Appendix A — Historical Development Status

> **Historical record — not current.** This appendix preserves the status text from the README revision that covered the Discovery, Evidence and Confidence phases only. It is kept for traceability. The current status is in [Implementation Status](#1-implementation-status).

At that stage the README reported:

- Implemented: repository discovery; Python, Java and JavaScript static analysis; normalization and deterministic IDs; evidence contract and source-code, configuration and dependency collectors; evidence deduplication and pipeline; confidence contract, replaceable strategy architecture and Dempster-Shafer fusion; automated tests; demo repository; ground truth validation.
- Planned at the time: Risk Engine, Cryptographic Knowledge Graph, PQC Decision Engine, Migration Intelligence, Runtime Observation, Shadow Detection, Cryptographic Drift Detection, CBOM generation, React dashboard, executive posture view, migration planner.
- Test baseline at the time: **74 passed** (confidence 36, contract 10, discovery 15, evidence 13), across `tests/test_confidence.py`, `tests/test_contracts.py`, `tests/test_discovery.py` and `tests/test_evidence.py`.
- Setup at the time: `uv venv`, `uv pip install pytest`, `pytest`.

Of the items then planned, the Risk Engine, PQC Decision Engine, migration guidance, runtime observation, static/runtime comparison (including shadow-crypto candidates), drift detection, backend API and React dashboard have since been implemented. The knowledge graph and CBOM have not.

---

# Appendix B — Historical Design Proposals (Pre-Implementation)

> **Historical record — not current.** The sections below are the original pre-implementation design proposals, preserved verbatim apart from heading levels. Several were later implemented differently. Notably:
> - The Risk Engine was implemented as a severity × contextual-priority matrix with Mosca-based quantum urgency, not the weighted sum shown below (see [Risk Engine](#risk-engine-ecdat_risk_v1)).
> - The Risk Engine, PQC Engine, runtime layer, static/runtime comparison, drift detection, dashboard and backend now exist (see Part III).
> - The knowledge graph and CBOM remain unimplemented.
> - Of the "technology direction" table, Tree-sitter, Semgrep, NetworkX, PostgreSQL, CycloneDX and certificate analysis via OpenSSL are not used.
>
> Use Part I and Part III for the current state.

## Planned Risk Engine

The next major implementation layer is the Risk Engine.

Its responsibility will be different from Confidence.

Confidence asks:

> How strongly do we believe this finding is applicable?

Risk will ask:

> How dangerous or urgent is this finding?

The proposed risk model considers factors such as:
- Quantum urgency
- Business criticality
- Data sensitivity
- Algorithm weakness
- Confidence

A proposed prototype weighting is:

| Factor | Weight |
| :--- | :--- |
| Mosca urgency | 40 percent |
| Business criticality | 20 percent |
| Data sensitivity | 15 percent |
| Algorithm weakness | 15 percent |
| Confidence | 10 percent |

These are prototype parameters and should be calibrated later.

## Mosca Urgency

The proposed quantum urgency model uses:

$$ X + Y > Z $$

where:
- X = data lifetime
- Y = migration time
- Z = estimated time until cryptographically relevant quantum computing

The model is intended to communicate urgency.

It must not be presented as a prediction of when a cryptographically relevant quantum computer will actually exist.

The value of Z must remain configurable.

## Planned PQC Engine

The PQC Decision Engine will eventually connect cryptographic findings to migration recommendations.

Examples:

```text
RSA signatures
        ↓
ML DSA

ECDSA signatures
        ↓
ML DSA

RSA key establishment
        ↓
ML KEM

DH key establishment
        ↓
ML KEM
```

For symmetric cryptography:

```text
AES 256
        ↓
Generally retain strong AES
```

The system should not blindly replace every algorithm.

Recommendations should consider:
- Algorithm role
- Protocol
- Library support
- Performance
- Compatibility
- Application semantics
- Migration constraints

## Planned Runtime Layer

The Runtime Layer will eventually provide empirical observations.

The proposed controlled runtime environment will observe metadata such as:
- TLS version
- Cipher suite
- Certificate details
- Key type
- Signature algorithm
- Endpoint
- Timestamp

The runtime observer must not:
- Decrypt application payloads
- Extract private keys
- Collect unnecessary sensitive information

The purpose is to observe cryptographic behavior, not inspect confidential application data.

## Static Versus Runtime Consistency

One of the important future intelligence capabilities is comparison between static and runtime observations.

Example:

Static analysis:
- TLS 1.3
- ECDSA certificate

Runtime:
- TLS 1.2
- RSA certificate

ECDAT could identify:

Static versus runtime mismatch

This can become a shadow finding or configuration drift signal.

## Planned Cryptographic Drift Detection

Future versions should compare snapshots over time.

Conceptually:

```text
Snapshot A
    ↓
Snapshot B
    ↓
Compare cryptographic state
    ↓
Detect changes
```

Potential drift examples:
- RSA replaced by another key type
- TLS version changed
- Cipher suite changed
- Certificate changed
- New weak algorithm introduced
- Cryptographic dependency changed

Drift detection should distinguish meaningful cryptographic changes from harmless repository changes.

## Planned Shadow Detection

Shadow detection is intended to identify cryptographic behavior that exists outside the expected static inventory.

For example:

Static scan:
- No RSA usage found

Runtime:
- RSA based TLS observed

ECDAT could report:

Shadow cryptographic usage detected

This is one of the important future demonstrations because it directly illustrates the value of combining multiple evidence sources.

## Planned Cryptographic Knowledge Graph

Future versions will represent relationships between:
- Assets
- Applications
- Findings
- Evidence
- Dependencies
- Certificates
- Runtime observations
- Risks
- Recommendations
- Snapshots

Conceptually:

```text
Application
    │
    ├── uses
    │     ↓
    │   Crypto Finding
    │
    ├── depends on
    │     ↓
    │   Library
    │
    ├── configured by
    │     ↓
    │   Configuration
    │
    └── observed through
          ↓
       Runtime
```

The graph will allow relationships to be inspected rather than showing isolated findings.

## Planned CBOM

ECDAT is intended to support Cryptography Bill of Materials generation.

The long term output can include cryptographic components such as:
- Algorithms
- Protocols
- Keys
- Certificates
- Cryptographic libraries
- Cryptographic operations

The intended direction is CycloneDX compatible CBOM output.

CBOM generation is not currently implemented in the MVP.

## Planned Dashboard

The planned frontend uses:
- React
- Vite
- Tailwind CSS

Potential dashboard views include:
- Executive posture
- Asset inventory
- Finding inventory
- Evidence inspection
- Cryptographic graph
- Confidence
- Risk
- Shadow findings
- Drift
- PQC recommendations
- Migration planner

The frontend should consume backend contracts rather than directly depending on analysis implementation details.

## Planned Backend

The intended backend technology is:
- Python
- FastAPI

The backend will eventually coordinate:
- Repository analysis
- Evidence collection
- Confidence calculation
- Risk calculation
- PQC recommendations
- Persistence
- Reports
- Dashboard APIs

The current repository may contain backend scaffolding, but the complete backend integration is not yet the primary implemented workflow.

## Current Technology Direction

The intended technology stack is:

| Layer | Technology |
| :--- | :--- |
| Source analysis | Python AST |
| Multi language parsing | Tree Sitter |
| Static rules | Semgrep where useful |
| Dependency analysis | Manifest and SBOM parsing |
| Certificate analysis | OpenSSL and Python cryptography |
| Runtime observation | Controlled Docker services |
| Graph | NetworkX |
| Backend | FastAPI |
| Frontend | React |
| Build | Vite |
| Styling | Tailwind CSS |
| Database | SQLite for MVP |
| Future database | PostgreSQL |
| CBOM | CycloneDX |
| Environment | uv |

Technology choices can evolve, but module boundaries should remain stable.
