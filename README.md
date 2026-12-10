# ECDAT – Enterprise Cryptographic Discovery and Analysis Tool

ECDAT is a local-first cybersecurity analysis application that discovers cryptographic implementations in source repositories and connects those findings to evidence, confidence, risk, post-quantum cryptography (PQC) recommendations, migration guidance, and optional runtime TLS observations.

The project combines static source analysis with evidence fusion and deterministic policy engines. It is not a general-purpose cryptographic audit or runtime instrumentation platform: it detects a defined set of APIs and patterns in Python, Java, and JavaScript, and should be used with the scope and limitations described below.

## Problem Statement

Cryptographic implementations are spread across application code, configuration, dependency manifests, protocols, certificates, and deployed services. In a heterogeneous codebase, this visibility is difficult to maintain manually. For security teams and engineers, important questions include:

- What cryptographic algorithms and operations are present?
- Where are they implemented?
- What independent evidence corroborates a static finding?
- How much uncertainty remains?
- Which findings represent meaningful cryptographic risk?
- What classical or post-quantum migration action does the repository indicate?
- How does observed TLS behavior compare with the static inventory?

ECDAT provides a structured, inspectable pipeline for those questions. Its distinguishing engineering feature is that discovery, evidence, confidence, risk, and PQC decisions are separated into composable components with explicit contracts and explainable outputs.

## Implemented Capabilities

### Discovery and normalization

- Recursive repository scanning with `.py`, `.java`, `.js`, and `.mjs` dispatch.
- Python analysis using the built-in `ast` module.
- Java and JavaScript analysis using comment-aware regular expressions.
- Canonical algorithms and operations for a common finding contract.
- Deterministic finding IDs that do not depend on source line number.
- Separate occurrence IDs for repeated identical operations in the same file.
- Skipping hidden directories and common build, dependency, cache, and virtual-environment directories.

### Evidence and confidence

- Static source, configuration, and Python dependency evidence collectors.
- Deduplicated, immutable evidence items linked to exact file locations.
- Binary Dempster–Shafer fusion over $\Theta = \{H, \neg H\}$.
- Source reliability discounting, evidence-strength aggregation, belief, plausibility, uncertainty, and conflict calculation.
- Qualitative confidence classification: `CONFIRMED`, `PROBABLE`, `POSSIBLE`, or `UNKNOWN`.
- Replaceable confidence strategies through a strategy interface.

### Risk and PQC intelligence

- Deterministic risk assessment using intrinsic cryptographic severity, quantum urgency, contextual priority, and a 4×4 decision matrix.
- Mosca-style quantum exposure calculation when sufficient protection-lifetime, migration-time, and planning-horizon context is supplied.
- Unknown organizational context is represented as unknown rather than treated as low risk.
- Operation-driven PQC recommendations for signatures, key establishment, symmetric encryption, hashing, key generation, and unsupported combinations.
- Migration guidance computed on demand from finding, confidence, risk, PQC, and optional runtime status.
- Append-only risk and PQC history retained in SQLite.

### Runtime observation and persistence

- Real TLS handshakes for reachable host/port endpoints.
- TLS version, cipher suite, derived algorithms, and certificate metadata extraction.
- Static finding versus runtime observation comparison.
- Drift detection between the two latest persisted snapshots or two JSON snapshots.
- SQLite persistence for repositories, assets, findings, evidence, risk, PQC history, and runtime snapshots.
- Atomic scan transactions that avoid partially persisted repository scans.

### API and dashboard

- FastAPI application under `/api/v1`.
- Repository, scan, finding, evidence, risk, PQC, migration, runtime, drift, and dashboard routes.
- OpenAPI/Swagger documentation at `/docs`.
- React 18 dashboard for repositories, inventory, findings, finding detail, runtime, drift, PQC, and migration.
- Docker Compose deployment for backend, frontend, and local TLS lab services.

## Architecture

```mermaid
flowchart LR
    R[Source Repository] --> D[Repository Scanner]
    D --> FS[Language Scanners]
    FS --> F[Normalized CryptoFindings]
    F --> E[Evidence Pipeline]
    E --> C[Confidence Pipeline]
    C --> RI[Risk Engine]
    F --> RI
    RI --> PQC[PQC Engine]
    F --> PQC
    PQC --> DB[(SQLite)]
    RI --> DB
    F --> DB
    E --> DB

    DB --> API[FastAPI]
    DB --> MIG[Migration Guidance]
    API --> UI[React Dashboard]

    TLS[Runtime TLS CLI] --> SNAP[Runtime Snapshots]
    SNAP --> DB
    SNAP --> CMP[Static vs Runtime Comparison]
    CMP --> MIG
```

### Discovery layer

`RepositoryScanner` recursively walks a repository, excludes ignored directories, maps file extensions to scanners, derives an asset name from the first path component, and sorts findings deterministically. Scanner findings are normalized into `CryptoFinding` objects containing:

- stable finding ID
- asset and file
- source line
- canonical algorithm
- algorithm variant
- operation
- purpose
- evidence source metadata

### Evidence layer

The evidence pipeline invokes source-code, configuration, and dependency collectors. It deduplicates identical observations and sorts them deterministically. Each evidence item has a source category, type, description, location, and strength.

The dependency collector records capabilities declared by Python dependencies; it does not claim that a matching package is necessarily used by the application.

### Confidence layer

The default confidence strategy is replaceable and implements Dempster–Shafer evidence theory over the frame $\Theta = \{H, \neg H\}$. Evidence is grouped by source, the strongest item determines intra-source support, and each source is reliability-discounted. Discounted masses are combined across sources with Dempster's rule. The returned belief in $H$ is the confidence score.

Built-in collectors currently emit supporting evidence only. Negative or contradictory evidence is not emitted by the normal evidence pipeline, so ordinary scans do not measure a substantive conflict between sources.

### Risk and PQC layers

The risk engine evaluates each finding independently of confidence for intrinsic severity, then applies quantum and organizational context to calculate contextual priority and an overall risk classification. Unknown values can mark the assessment as `UNCERTAIN`.

The PQC engine maps a finding's algorithm and operation to a migration action and candidate target. It does not modify source code or generate a complete enterprise migration plan. It passes confidence and risk state into the result for explanation, while the recommendation itself is driven by the deterministic policy mapping.

### Migration guidance

Migration guidance is intentionally not persisted during a scan. It is generated when the API detail or migration endpoint is requested. It dispatches on classical weakness, symmetric ciphers, signatures, key establishment, unknown algorithms, unknown operations, and unsupported combinations.

### Runtime layer

The runtime pipeline performs real TLS handshakes and stores metadata-only observations. It can compare a repository's static findings with the latest observed TLS/certificate properties and detect changes between snapshots. Runtime observations are separate from static evidence/confidence and are not currently fed into Dempster–Shafer fusion.

### Persistence and API

SQLite stores the application state. A scan runs discovery through PQC and persists repository, asset, finding, evidence, risk, and PQC records in a transaction. Migration guidance is reconstructed on read. FastAPI exposes the persisted state and computed migration/runtime views through Pydantic response models.

## How Discovery Works

### Python

The Python scanner parses UTF-8 source with `ast.parse` and visits syntax nodes. It recognizes selected APIs and patterns, including:

- `cryptography` RSA private-key generation and signing
- `cryptography` AES, TripleDES, and DES cipher construction
- `hashlib` SHA-1, MD5, SHA-256, and `hashlib.new`
- PyCryptodome/Crypto AES, TripleDES, DES, and hash patterns
- `os.urandom`-derived AES and TripleDES key hints

The visitor tracks key-generation assignments and signing context, infers AES variants from known variables or hints, and infers cipher operation from `encryptor()`/`decryptor()` calls in the enclosing function. Findings are deduplicated by file, line, algorithm, and operation.

Python analysis is heuristic AST analysis, not full semantic or data-flow analysis. It can recognize source patterns that may be unused or unreachable, and it does not execute code or resolve arbitrary aliases and dynamic calls completely.

### Java

The Java scanner comments out comments while preserving line numbers and applies regular expressions to JCA patterns:

- `Cipher.getInstance(...)`
- `MessageDigest.getInstance(...)`
- `KeyPairGenerator.getInstance(...)`
- `Signature.getInstance(...)`

It extracts algorithms and limited key-size or cipher-operation hints from nearby lines. It supports the basic JCA forms used in the implementation, not every JCA implementation or syntax variation.

### JavaScript

The JavaScript scanner supports `.js` and `.mjs` files. It strips comments while preserving line numbers and matches selected Node.js and Web Crypto APIs:

- `crypto.createCipheriv` / `createDecipheriv`
- `crypto.createHash`
- `crypto.generateKeyPair` / `generateKeyPairSync` for RSA
- `crypto.subtle.digest`
- `crypto.subtle.encrypt` / `decrypt`

The scanner does not perform JavaScript parsing or semantic resolution. It does not currently scan `.jsx`, `.ts`, or `.tsx` files.

## Technology Stack

| Area | Technologies |
| --- | --- |
| Backend and analysis | Python 3.11+, FastAPI, Pydantic, Uvicorn |
| Static parsing | Python `ast`; Java/JavaScript regular expressions |
| Runtime metadata | Python `socket`, `ssl`; optional `cryptography` certificate parsing |
| Persistence | SQLite through the Python standard library `sqlite3` module |
| Frontend | React 18, React Router 6, Vite 5, Tailwind CSS 3 |
| Frontend testing | Vitest, Testing Library, jsdom |
| Backend testing | pytest; unittest-style tests embedded in the suite |
| Containers | Docker, Docker Compose, nginx |

Python dependencies are declared in `requirements.txt`. Frontend dependencies are declared in `frontend/package.json`.

## Project Structure

```text
analysis/
├── api/                         FastAPI routes, schemas, services, error handling
├── discovery/                   Repository coordination and language scanners
├── normalization/               Canonical finding model and deterministic IDs
└── intelligence/
    ├── contracts/               Shared evidence, confidence, risk, PQC, runtime contracts
    ├── evidence/                Source/config/dependency collectors and fusion
    ├── confidence/             Dempster–Shafer confidence strategy
    ├── risk/                   Deterministic risk engine
    ├── pqc/                    Operation-driven PQC decision engine
    ├── migration/              Deterministic migration guidance
    ├── runtime/                TLS observer, comparison, drift, snapshot storage
    └── persistence/            SQLite schema and repository/asset/finding storage

frontend/src/
├── pages/                       Route-level dashboard pages
├── sections/                    Findings, risk, PQC, migration, runtime views
├── hooks/                       API loading and state hooks
├── services/api/                Frontend API client modules
└── components/                  Shared layout, charts, tables, and primitives

demo_repository/                 Small end-to-end demonstration repository
demo_scenarios/                  Controlled static/runtime/drift evaluation scenarios
docs/                           API, contract, engine, runtime, and migration specifications
tests/                          Main pytest suite
validate_scenarios.py            Controlled discovery/evidence ground-truth evaluator
runtime_lab/                    TLS 1.2 and TLS 1.3 Docker lab services
```

## Installation

### Prerequisites

- Python 3.11 or newer
- Docker and Docker Compose v2 for the full stack; Node.js 18 or newer for the frontend
- OpenSSL or access to a scriptable certificate environment for generating the local TLS lab certificates

### Local Python setup

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

FastAPI and runtime dependencies are not the complete test toolchain. Install test dependencies separately if they are not already available:

```bash
python -m pip install pytest httpx
```

### Local API

```bash
uvicorn analysis.api.app:app --reload --port 8000
```

OpenAPI documentation is available at `http://localhost:8000/docs`.

### Local frontend

```bash
cd frontend
npm install
npm run dev
```

The frontend uses `http://localhost:8000` unless `VITE_API_BASE_URL` is configured. The repository contains `frontend/.env.example` for frontend environment configuration.

### Docker

```bash
./runtime_lab/certs/generate_certs.sh
docker compose up -d --build
```

This starts:

- Frontend: `http://localhost:3000`
- Backend: `http://localhost:8000`
- TLS 1.2 lab: `localhost:8443`
- TLS 1.3 lab: `localhost:8444`

## Usage

### Scan a repository through the API

Start the backend, then submit a repository path readable by the backend process:

```bash
curl -X POST http://localhost:8000/api/v1/scans \
  -H "Content-Type: application/json" \
  -d '{"repository_path":"demo_repository"}'
```

Relative repository paths resolve against the backend working directory. Docker mounts the workspace at `/app`, so repository paths such as `demo_repository` remain valid inside the container.

A scan can include organizational risk context:

```bash
curl -X POST http://localhost:8000/api/v1/scans \
  -H "Content-Type: application/json" \
  -d '{
    "repository_path":"demo_scenarios/runtime_corroborated",
    "risk_context":{
      "protection_lifetime":10,
      "migration_time":5,
      "quantum_planning_horizon":12,
      "business_criticality":"HIGH",
      "data_sensitivity":"HIGH",
      "external_exposure":"INTERNET_FACING"
    }
  }'
```

### Query the API

```text
GET  /api/v1/repositories
GET  /api/v1/dashboard/summary
GET  /api/v1/findings
GET  /api/v1/findings/{finding_id}
GET  /api/v1/findings/{finding_id}/evidence
GET  /api/v1/findings/{finding_id}/risk
GET  /api/v1/findings/{finding_id}/risk/history
GET  /api/v1/findings/{finding_id}/pqc
GET  /api/v1/findings/{finding_id}/pqc/history
GET  /api/v1/findings/{finding_id}/migration
GET  /api/v1/findings/{finding_id}/runtime
GET  /api/v1/runtime/snapshots
GET  /api/v1/runtime/snapshots/{snapshot_id}
GET  /api/v1/runtime/drift
POST /api/v1/scans
POST /api/v1/repositories
```

`GET /api/v1/findings` supports repository, algorithm, risk, confidence, quantum, evidence, language, and text filters, plus pagination and sorting.

### Command-line entry points

```bash
python3 -m analysis.discovery.repository_scanner demo_repository
python3 -m analysis.intelligence.evidence.evidence_pipeline demo_repository
python3 -m analysis.intelligence.confidence.pipeline demo_repository
python3 -m analysis.intelligence.runtime.pipeline observe localhost:8443 localhost:8444
python3 -m analysis.intelligence.runtime.pipeline drift before.json after.json
python3 -m analysis.intelligence.runtime.pipeline compare demo_repository snapshot.json
```

The runtime observer uses a real TLS handshake and is metadata-only. The default lab TLS context disables certificate and hostname verification for self-signed demo endpoints.

### Ground-truth evaluation

```bash
python3 validate_scenarios.py
python3 validate_scenarios.py shadow_crypto
```

The evaluator checks the controlled static discovery and evidence scenarios. It does not score confidence, risk, PQC, migration, runtime comparison, or drift.

A verified run of this evaluator found four evaluated static scenarios passing and three drift scenarios not evaluated because they contain no static ground truth. It found 5 expected findings and 6 expected-absent checks across the static dataset: 5 true positives, 0 false positives, 0 false negatives. These are purpose-built dataset metrics, not claims about general scanner accuracy.

## Testing

Run the Python suite from the repository root:

```bash
pytest
```

For an opt-in Docker runtime integration test:

```bash
ECDAT_RUNTIME_DOCKER=1 pytest analysis/intelligence/runtime/tests/test_docker_integration.py
```

The test suite covers discovery, finding IDs and normalization, evidence collectors and fusion, Dempster–Shafer validation, risk, PQC, migration, runtime TLS behavior, snapshot storage, drift, SQLite persistence, API authority/contracts, and dashboard/findings endpoints.

Frontend tests are available as Vitest suites:

```bash
cd frontend
npm test
```

No coverage percentage or benchmark claim is included because the repository does not contain verified coverage or performance results in this README revision.

## Current Scope and Limitations

### Discovery limitations

- Python scanner support is limited to selected APIs and heuristics.
- Java and JavaScript scanners are regex-based and may miss aliases, multi-line syntax, dynamic construction, and indirect calls.
- JavaScript/TypeScript variants `.jsx`, `.ts`, and `.tsx` are not scanned.
- JavaScript comment stripping and parsing do not provide AST-level semantic information.
- Static findings include unused or dormant code; this is source presence, not runtime usage.
- Unsupported syntax in Python is skipped when `ast.parse` raises `SyntaxError`.
- Collector and scanner failures may degrade to empty evidence or findings without a reporting mechanism.
- Re-scanning persists or updates known findings but does not remove findings for source code that has since been deleted.

### Identity limitations

Finding IDs exclude line number and include asset, file, algorithm, operation, and variant. Repeated identical operations receive occurrence-indexed IDs. Those IDs remain stable for unrelated line changes but can renumber when an earlier occurrence in the same group is added, removed, or reordered. Two identical calls on the same Python line are deduplicated by the Python scanner.

### Evidence and confidence limitations

- Configuration evidence is limited to `.conf`, `.ini`, `.cfg`, and basic key/value parsing.
- Dependency evidence is limited to Python requirements-style manifests and a small capability map.
- Normal collectors do not produce negative evidence or runtime/certificate evidence for confidence fusion.
- Prototype source reliability, strength weights, and classification thresholds are not empirically calibrated across an enterprise dataset.
- Dempster–Shafer implementation is constrained to a binary frame `{H, NOT_H}` and rejects unsupported focal elements or malformed masses.
- `CERTIFICATE` and `RUNTIME` source categories exist in contracts and configuration but are not produced by the normal scan pipeline.

### Risk and migration limitations

- Risk and PQC rules are deterministic policy tables, not machine-learning models or a substitute for cryptographic architecture review.
- Quantum urgency is unknown unless the required Mosca-style context is provided.
- Migration guidance is policy-driven and does not generate code changes, inventory procurement estimates, or an executable migration plan.
- Recommendations such as ML-KEM or ML-DSA require separate standards and protocol compatibility review.

### Runtime limitations

- The runtime observer performs a TLS handshake and does not inspect application payloads or decrypted traffic.
- Certificate and hostname verification is disabled by default in the standard lab context.
- Runtime observation is currently CLI-driven; no API endpoint initiates it.
- Runtime comparison and drift are separate from confidence fusion and static risk calculations.

### Security and deployment limitations

- The API does not implement authentication or authorization.
- The scan endpoint can target any directory readable by the backend process.
- Deployments require access control and a repository-path allow-list or other filesystem isolation.
- SQLite is suitable for the current local-first implementation, not as a distributed enterprise persistence tier.
- The current dashboard contains functional core pages, while Knowledge Graph, CBOM, and Settings routes are placeholders.

## Roadmap

The following improvements are supported by repository specifications or existing placeholder areas, but should not be assumed implemented:

- Broader cryptographic API and library coverage.
- Improved Java and JavaScript parsing, including AST or parser-backed analysis.
- Support for TypeScript and JSX syntax.
- Semantic and data-flow analysis for aliases, dynamic calls, and usage context.
- Negative runtime/configuration/certificate evidence in confidence fusion.
- Empirical calibration and validation of confidence and risk parameters.
- Additional package manifest formats and dependency ecosystems.
- Enhanced knowledge graph and cryptographic bill-of-materials generation.
- Runtime observation initiation and access control through the API.
- Authentication, authorization, repository isolation, and production deployment hardening.
- Broader standards-based validation of PQC migration recommendations.

## Documentation

- [`docs/demo_guide.md`](docs/demo_guide.md) — demo walkthrough and verified usage examples.
- [`docs/api_specification.md`](docs/api_specification.md) — API contract reference.
- [`docs/confidence_model.md`](docs/confidence_model.md) — confidence model specification.
- [`docs/risk_model_specification.md`](docs/risk_model_specification.md) — risk model specification.
- [`docs/risk_engine_implementation.md`](docs/risk_engine_implementation.md) — implemented risk design.
- [`docs/pqc_decision_engine_specification.md`](docs/pqc_decision_engine_specification.md) — PQC decision contract.
- [`docs/migration_guidance.md`](docs/migration_guidance.md) — migration guidance behavior.
- [`docs/runtime_observation_implementation.md`](docs/runtime_observation_implementation.md) — runtime implementation and boundaries.
- [`docs/database_persistence_specification.md`](docs/database_persistence_specification.md) — persistence design.
- [`DOCKER.md`](DOCKER.md) — full Docker stack notes.

Specification documents may include historical or planned wording. The source code and tested behavior are authoritative where a design document differs from implementation.

## Contributing

Use the existing tests and scenario evaluator when changing discovery, evidence, confidence, risk, PQC, migration, runtime, persistence, or API behavior.

Before submitting a change:

```bash
pytest
python3 validate_scenarios.py
cd frontend && npm test
cd frontend && npm run build
```

Keep contracts backward compatible, preserve deterministic behavior where it is part of the public result, and add tests for normal and edge cases.

## License

No license file or license declaration was found in this repository. Do not assume that third parties may reuse or distribute the project without explicit permission from the repository owner.
