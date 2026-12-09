# ECDAT Demo Guide

A step-by-step, reproducible walkthrough of ECDAT: scan a repository, inspect findings, evidence and confidence, risk and PQC recommendations, migration guidance, runtime TLS observation and drift.

**Verification status (9 December 2026, commit `34601e6`).** Every API call and CLI command in this guide was run against the real backend code (FastAPI app in-process, with a fresh SQLite database), and the outputs quoted here come from those runs. Runtime observation was verified against a local `openssl s_server` using the repository's test certificates. The Docker stack and the frontend UI were **not** re-run for this guide; follow [`DOCKER.md`](../DOCKER.md) for those and check the results yourself.

---

## 1. Environment Setup

### Option A — Docker (whole stack)

Requires Docker Engine and Compose v2. No local Python or Node.js needed.

```bash
./runtime_lab/certs/generate_certs.sh     # once: self-signed certs for the TLS lab
docker compose up -d --build
```

| Service | URL |
| :--- | :--- |
| Frontend | http://localhost:3000 |
| Backend API (Swagger UI) | http://localhost:8000/docs |
| TLS lab, TLS 1.2 / RSA certificate | `localhost:8443` |
| TLS lab, TLS 1.3 / EC certificate | `localhost:8444` |

The backend container bind-mounts the repository, so `data/ecdat.db` is shared with the host.

### Option B — Local Python backend

Requires Python 3.11 or newer.

```bash
python3 -m venv .venv            # or: uv venv
source .venv/bin/activate
pip install -r requirements.txt pytest httpx
uvicorn analysis.api.app:app --reload --port 8000
```

### Option C — Local frontend

Requires Node.js 18 or newer.

```bash
cd frontend
npm install
npm run dev                      # http://localhost:5173
```

The frontend calls `http://localhost:8000` unless `VITE_API_BASE_URL` is set (see `frontend/.env.example`). The backend's default CORS list already allows `localhost:5173` and `localhost:3000`.

### Starting from a clean state

The database starts empty. To reset a demo:

```bash
docker compose down              # if using Docker
rm -f data/ecdat.db
docker compose up -d --build     # if using Docker
```

Set `ECDAT_DB_PATH=/path/to/other.db` to use a separate database instead of deleting `data/ecdat.db`.

---

## 2. Run a Repository Scan

```bash
curl -s -X POST http://localhost:8000/api/v1/scans \
  -H "Content-Type: application/json" \
  -d '{"repository_path": "demo_repository"}' | python3 -m json.tool
```

Response:

```json
{
  "repository_id": "repo_...",
  "repository_name": "demo_repository",
  "findings_count": 5,
  "finding_ids": ["crypto_1764ba28bb33", "crypto_ee9fc7d25467", "crypto_b63e5ab02bb7",
                  "crypto_0df05edb672b", "crypto_9e336a549cd8"],
  "risk_context_provided": false,
  "status": "COMPLETED"
}
```

- `repository_path` is resolved relative to the backend's working directory (the repository root, or `/app` in Docker). A path that does not exist returns HTTP 400.
- `repository_id` depends on the absolute path, so it differs between host and container runs. Finding IDs depend only on paths *inside* the repository, so the IDs in this guide are the same either way.
- One scan runs Discovery → Evidence → Confidence → Risk → PQC and saves everything in one transaction. Scanning again appends new risk and PQC records (history) and updates the findings in place.

The other demo repositories:

| `repository_path` | What it shows |
| :--- | :--- |
| `demo_repository` | RSA-2048 signing, AES-256 encryption, SHA1, MD5, and an unused TripleDES function |
| `demo_scenarios/runtime_corroborated` | RSA-2048 signing and AES-256 encryption that the TLS lab can corroborate |
| `demo_scenarios/shadow_crypto` | Legacy DES in a function the code never calls |
| `demo_scenarios/configuration_mismatch` | Code signs with ECDSA, configuration declares RSA2048 |
| `demo_scenarios/dependency_only` | `cryptography` dependency declared, only SHA-256 used |

### Scanning with organisational risk context

Without context, quantum urgency is `UNKNOWN` and assessments are `UNCERTAIN`; this is deliberate, because unknown is not treated as low. To demonstrate a fully assessed result:

```bash
curl -s -X POST http://localhost:8000/api/v1/scans \
  -H "Content-Type: application/json" \
  -d '{
        "repository_path": "demo_scenarios/runtime_corroborated",
        "risk_context": {
          "protection_lifetime": 10, "migration_time": 5, "quantum_planning_horizon": 12,
          "business_criticality": "HIGH", "data_sensitivity": "HIGH",
          "external_exposure": "INTERNET_FACING"
        }
      }' | python3 -m json.tool
```

Allowed values: business criticality and data sensitivity `LOW | MODERATE | HIGH | CRITICAL | UNKNOWN`; external exposure `INTERNAL | LIMITED | EXTERNAL | INTERNET_FACING`. Invalid values return HTTP 422 with the allowed list.

---

## 3. Inspect Findings

```bash
curl -s "http://localhost:8000/api/v1/findings?page_size=50" | python3 -m json.tool
```

Each item has `finding` (algorithm, variant, operation, file, line) and the latest `latest_overall_risk_classification`, `latest_confidence_classification`, `latest_confidence_score`, `latest_recommended_action` and related fields. Useful filters: `algorithm=RSA`, `language=py`, `evidence_source=CONFIGURATION`, `overall_risk_classification=HIGH`, `search=legacy`, plus `sort_by` and `sort_dir`.

Results after scanning `demo_repository` (no risk context):

| Finding ID | Finding | Location | Overall risk | Confidence | PQC action |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `crypto_1764ba28bb33` | RSA-2048 SIGN | `auth/auth.py:29` | HIGH | CONFIRMED | `MIGRATE_TO_SIGNATURE_PQC` |
| `crypto_9e336a549cd8` | AES-256 ENCRYPT | `payments/payments.py:25` | LOW | CONFIRMED | `NO_PQC_MIGRATION_REQUIRED` |
| `crypto_ee9fc7d25467` | SHA1 HASH | `legacy/legacy.py:18` | HIGH | CONFIRMED | `NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY` |
| `crypto_b63e5ab02bb7` | MD5 HASH | `legacy/legacy.py:28` | CRITICAL | CONFIRMED | `NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY` |
| `crypto_0df05edb672b` | TripleDES-168 ENCRYPT | `legacy/legacy.py:40` | HIGH | PROBABLE | `NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY` |

TripleDES is found even though its function is never called. Static discovery shows that the code exists; it does not show that the code runs.

Everything about one finding in a single call:

```bash
curl -s http://localhost:8000/api/v1/findings/crypto_1764ba28bb33 | python3 -m json.tool
# keys: finding, evidence, risk_assessment, pqc_recommendation, migration_guidance, runtime
```

The repository-level summary used by the dashboard:

```bash
curl -s http://localhost:8000/api/v1/dashboard/summary | python3 -m json.tool
```

---

## 4. Evidence and Confidence

```bash
curl -s http://localhost:8000/api/v1/findings/crypto_7c5f0f0b8601/evidence | python3 -m json.tool
```

For the RSA finding in `runtime_corroborated`:

```json
[
  {"source": "DEPENDENCY", "type": "DEPENDENCY_CAPABILITY", "location": "requirements.txt:1", "strength": "WEAK",
   "description": "Project declares dependency 'cryptography>=41.0.0', which provides capability for RSA operations."},
  {"source": "SOURCE_CODE", "type": "STATIC_CODE", "location": "service/app.py:28", "strength": "STRONG",
   "description": "RSA 2048 SIGN operation identified by static source analysis in service/app.py:28."}
]
```

How evidence is collected (`analysis/intelligence/evidence/`):

- **SOURCE_CODE**: the static finding itself (strength STRONG).
- **CONFIGURATION**: matching settings in `.conf`, `.ini` or `.cfg` files.
- **DEPENDENCY**: a declared library in `requirements.txt` that *could* provide the algorithm. This shows capability, not usage, so it is WEAK.
- Duplicate observations are removed before confidence is calculated.

How confidence is calculated (`analysis/intelligence/confidence/`, Dempster-Shafer over Θ = {H, ¬H}):

1. Within each source, the strongest item gives m(H) = strength weight (STRONG 0.85, MEDIUM 0.65, WEAK 0.25).
2. Each source is discounted by its reliability (SOURCE_CODE 0.90, CONFIGURATION 0.70, DEPENDENCY 0.30). Discounted mass moves to uncertainty, not to ¬H.
3. Sources are combined with Dempster's rule, and conflict K is recorded.
4. Score = Belief(H). Classification thresholds: CONFIRMED ≥ 0.80, PROBABLE ≥ 0.60, POSSIBLE ≥ 0.30. High conflict (K ≥ 0.5) demotes the classification by one tier.

Worked numbers from the demo:

| Evidence sources | Score | Classification |
| :--- | ---: | :--- |
| Source code only | 0.7650 | PROBABLE |
| Source code + dependency | 0.7826 | PROBABLE |
| Source code + configuration + dependency | 0.8815 | CONFIRMED |

The score is not a probability. The API returns the score and classification inside the risk and PQC records (`confidence_score`, `confidence_classification`). The full belief, plausibility and uncertainty breakdown is not stored. The confidence CLI prints, for each finding, the score, classification, supporting sources and an explanation that states belief, plausibility, uncertainty and conflict:

```bash
python3 -m analysis.intelligence.confidence.pipeline demo_repository
# e.g. "... Evidential belief is 0.88 and plausibility is 1.00, leaving 0.12
#       unresolved evidential uncertainty. No significant evidence conflict was detected."
```

Point to make in the demo: built-in collectors only produce *supporting* evidence. In `configuration_mismatch` the code uses ECDSA while the configuration names RSA2048. ECDAT reports the ECDSA finding as PROBABLE (source code only) with zero conflict; it does not treat the mismatch as contradictory evidence.

---

## 5. Risk and PQC Recommendations

```bash
curl -s http://localhost:8000/api/v1/findings/crypto_7c5f0f0b8601/risk | python3 -m json.tool
curl -s http://localhost:8000/api/v1/findings/crypto_7c5f0f0b8601/risk/history | python3 -m json.tool
curl -s http://localhost:8000/api/v1/findings/crypto_7c5f0f0b8601/pqc | python3 -m json.tool
```

**Risk** (`analysis/intelligence/risk/`) is calculated as intrinsic severity → quantum urgency (Mosca: QER = (X + Y) / Z) → contextual priority → overall risk from a 4×4 matrix with a severity floor. For the RSA finding in `runtime_corroborated`:

| | Without `risk_context` | With the context from Section 2 |
| :--- | :--- | :--- |
| Cryptographic severity | HIGH | HIGH |
| Quantum urgency (QER) | UNKNOWN (none) | CRITICAL (1.25) |
| Contextual priority | LOW | CRITICAL |
| Overall risk | HIGH | CRITICAL |
| Assessment state | UNCERTAIN | ASSESSED |

The `explanation` field gives the reasoning for each stage.

**PQC** (`analysis/intelligence/pqc/`) maps algorithm and operation to a recommendation:

| Finding | `quantum_vulnerability_status` | `recommended_action` | `primary_candidate` | `migration_strategy` |
| :--- | :--- | :--- | :--- | :--- |
| `crypto_7c5f0f0b8601` RSA-2048 SIGN | `QUANTUM_VULNERABLE` | `MIGRATE_TO_SIGNATURE_PQC` | ML-DSA (alternate SLH-DSA) | `PURE_PQC` |
| `crypto_9e336a549cd8` AES-256 ENCRYPT | `NOT_QUANTUM_VULNERABLE` | `NO_PQC_MIGRATION_REQUIRED` | — | `NOT_APPLICABLE` |
| MD5, SHA1, TripleDES | `CLASSICAL_WEAKNESS_ONLY` | `NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY` | — | — |

The AES-256 result is worth showing: ECDAT does not recommend PQC for every algorithm.

**Migration guidance** is generated when you request it from the stored finding, risk and PQC records:

```bash
curl -s http://localhost:8000/api/v1/findings/crypto_7c5f0f0b8601/migration | python3 -m json.tool
```

It returns `migration_guidance` (recommended target, actions, pre-migration checks, compatibility considerations, validation steps, runtime status and so on) or an `unavailable_reason`.

---

## 6. How Results Are Persisted

Everything goes into SQLite (`data/ecdat.db`, or `ECDAT_DB_PATH`):

| Data | Table / behaviour |
| :--- | :--- |
| Repository, asset, finding | Inserted, or updated in place, by deterministic ID |
| Evidence items | Stored per finding |
| Risk assessment | Appended on every scan (`/risk/history`) |
| PQC recommendation | Appended on every scan (`/pqc/history`) |
| Runtime snapshot and observations | Appended by every `observe` run |
| Migration guidance, drift report, runtime comparison | Not stored; computed per request |

Known gaps to mention if asked:
- Re-scanning does not delete findings whose code has been removed.
- Two identical calls in the same file are stored as separate findings with occurrence-indexed IDs. If an earlier one is later removed, the next one takes over its ID and history.

---

## 7. Runtime TLS Observation

ECDAT performs one real TLS handshake per endpoint and records metadata only: TLS version, cipher suite and certificate fields. It is not a proxy, does not intercept traffic and never reads application data. Certificate verification is disabled by default because the lab uses self-signed certificates.

Start the TLS lab (included in the root `docker compose up`, or on its own):

```bash
docker compose -f runtime_lab/docker-compose.yml up -d --build
```

Observe it from the host. This saves a snapshot to the same database the API reads:

```bash
python3 -m analysis.intelligence.runtime.pipeline observe localhost:8443 localhost:8444
```

If the backend container created `data/ecdat.db`, the file may be owned by root, and the host command will then fail to write to it. Fix it with `sudo chown $USER:$USER data/ecdat.db`.

Check the result:

```bash
curl -s http://localhost:8000/api/v1/runtime/snapshots | python3 -m json.tool
curl -s http://localhost:8000/api/v1/findings/crypto_7c5f0f0b8601/runtime | python3 -m json.tool
```

The `/runtime` endpoint compares one finding with the **most recent** snapshot. Outcomes:

| Outcome | Meaning |
| :--- | :--- |
| `CORROBORATED` | The algorithm was observed live, e.g. `RSA was observed live at localhost:18443.` |
| `STATIC_ONLY_UNVERIFIED` | Observations exist but none match: a shadow-crypto **candidate**, not a confirmed negative |
| `NO_RUNTIME_COVERAGE` | No snapshot exists yet |
| `OUT_OF_RUNTIME_SCOPE` | The algorithm cannot appear in TLS metadata (e.g. a file hash) |

Verified sequence (scan `runtime_corroborated`, then observe a TLS server presenting an RSA-2048 certificate): RSA finding → `CORROBORATED ['RSA']`, AES finding → `CORROBORATED ['AES']`. After a later snapshot of an EC-certificate server, the RSA finding became `STATIC_ONLY_UNVERIFIED`.

For the shadow-crypto demo, scan `demo_scenarios/shadow_crypto`. Its DES finding (`crypto_79a426b7ee9c`) returns `OUT_OF_RUNTIME_SCOPE`: ECDAT's TLS observability policy does not cover DES, so runtime observation can neither confirm nor rule it out. The finding exists only through static analysis, and ECDAT says so rather than implying it was checked. File hashes such as MD5 (`crypto_b63e5ab02bb7`) return the same outcome.

---

## 8. Drift Analysis

### Live drift (through the API)

Drift compares the two most recent persisted snapshots. With fewer than two, `GET /runtime/drift` returns HTTP 404 (`Fewer than two snapshots exist; drift cannot be computed yet.`).

```bash
python3 -m analysis.intelligence.runtime.pipeline observe localhost:8443 localhost:8444   # snapshot 1
./runtime_lab/certs/generate_certs.sh                                                     # rotate certificates
docker compose restart tls12-service tls13-service
python3 -m analysis.intelligence.runtime.pipeline observe localhost:8443 localhost:8444   # snapshot 2
curl -s http://localhost:8000/api/v1/runtime/drift | python3 -m json.tool
```

Rotating certificates produces `CERTIFICATE_CHANGED` events. Verified with the test certificates (RSA, then EC, on the same endpoint): the result was `KEY_TYPE_CHANGED` (RSA → EC) plus `CERTIFICATE_CHANGED`.

### Offline drift (committed snapshots, no Docker needed)

```bash
python3 -m analysis.intelligence.runtime.pipeline drift \
  demo_scenarios/drift_algorithm_change/snapshots/day1.json \
  demo_scenarios/drift_algorithm_change/snapshots/day60.json
```

This prints a drift report including `CIPHER_SUITE_CHANGED` (ECDHE-RSA-… → ECDHE-ECDSA-…) and `ALGORITHM_CHANGED` (RSA → ECDSA). It reads the JSON files directly and does not write to the database, so the API's `/runtime/drift` is unaffected. Also available: `drift_certificate_change/` and `drift_tls_config_change/`.

Drift event types: `ENDPOINT_APPEARED`, `ENDPOINT_DISAPPEARED`, `TLS_VERSION_CHANGED`, `CIPHER_SUITE_CHANGED`, `ALGORITHM_CHANGED`, `KEY_TYPE_CHANGED`, `CERTIFICATE_CHANGED`.

---

## 9. Test and Evaluation Commands

```bash
pytest                                            # full Python suite
pytest tests/test_confidence.py tests/test_confidence_validation.py   # confidence engine
pytest tests/test_api_scans.py tests/test_api_findings.py             # scan and findings API
pytest analysis/intelligence/runtime/tests        # runtime (starts local TLS servers)
ECDAT_RUNTIME_DOCKER=1 pytest analysis/intelligence/runtime/tests/test_docker_integration.py
                                                  # opt-in; needs the TLS lab on 8443/8444
python3 validate_scenarios.py                     # ground-truth evaluation (static discovery)
python3 demo_repository/validate_demo.py          # demo examples; does not run the ECDAT pipeline
cd frontend && npm test                           # Vitest (requires Node.js)
```

Last verified Python result (9 December 2026, including the new confidence-validation and finding-ID tests): 793 passed, 3 skipped, 125 subtests passed. Frontend tests have not been verified in this environment. Re-run rather than quoting these figures.

`validate_scenarios.py` results describe a small, purpose-built dataset (5 expected findings, 6 expected-absent checks; Python and Java only). They are not a general accuracy claim.
