# Shared Architectural Contract: Risk Engine & PQC Decision Engine
**ECDAT — Enterprise Cryptographic Discovery & Analysis Tool (SIH 2026 PS 164)**

---

## 1. Purpose

This document defines the authoritative, frozen architectural data contract between:
- **Upstream Producer**: Risk Engine (`analysis/intelligence/risk/`) emitting `RiskAssessment`, model version `ECDAT_RISK_V1`.
- **Downstream Consumer**: PQC Decision Engine (`analysis/intelligence/pqc/`, implemented) emitting `PQCRecommendation`, model version `ECDAT_PQC_V1`.
- **Further Consumers**: Migration Guidance (`analysis/intelligence/migration/`, implemented, computed on demand), SQLite persistence (`recommendations` table, implemented), and the backend API and dashboard (`analysis/api/`, `frontend/`, implemented). CBOM export is not implemented.

> *Status note (9 December 2026):* when this contract was frozen, the PQC Decision Engine had not yet been implemented and Migration Intelligence and the dashboard were future consumers. All three now exist; the contract itself is unchanged.

The objective of this contract is to establish an immutable, typed, serializable data boundary so the PQC Decision Engine can be developed and tested independently, without coupling its logic to Risk's internals and without Risk needing any awareness that a PQC Engine exists.

**This document specifies the data contract only.** The PQC decision methodology (quantum vulnerability classification, operation-driven role mapping, SLH-DSA alternate policy, migration strategy defaults) is specified separately in [`docs/pqc_decision_engine_specification.md`](../pqc_decision_engine_specification.md) and is implemented by the PQC Decision Engine, not by this contract.

---

## 2. Contract Boundary

```text
Discovery Engine
       ↓
Normalized CryptoFinding
       ↓
Evidence Layer
       ↓
EvidenceResult
       ↓
Confidence Engine (Dempster-Shafer)
       ↓
ConfidenceResult
       ↓
Risk Engine (ECDAT_RISK_V1)
       ↓
RiskAssessment  +  CryptoFinding
       ====================================================
       [THE PQC CONTRACT BOUNDARY]
       ====================================================
       ↓
PQC Decision Engine (ECDAT_PQC_V1)
       ↓
PQCRecommendation
       ↓
Migration Guidance, Persistence, API/Dashboard (implemented); CBOM (not implemented)
```

### Invariant Contract Boundary Rules
- The contract is a **pure data boundary**. It must **NOT** contain business logic: no quantum-vulnerability classification, no operation-to-role mapping, no PQC candidate selection, no SLH-DSA threshold logic, no migration-strategy selection, no risk recalculation.
- It must **NOT** recalculate, mutate, or wrap the upstream `RiskAssessment` or `ConfidenceResult` structures.
- It must **NOT** redefine enums that already exist upstream. `RiskAssessmentState` is reused directly from `analysis.intelligence.contracts.risk_contract`; `ConfidenceClassification` is reused directly from `analysis.intelligence.contracts.evidence_contract`.
- It must **NOT** introduce framework dependencies (no FastAPI, no database, no UI libraries).

---

## 3. Upstream Inputs Consumed (Read-Only)

The PQC Decision Engine consumes, but never modifies:

- **`CryptoFinding`** (`analysis/normalization/findings.py`, frozen, Discovery-owned): specifically `algorithm`, `variant`, `operation`, `file`, `id`.
- **`RiskAssessment`** (`analysis/intelligence/contracts/risk_contract.py`, frozen `ECDAT_RISK_V1`): specifically `overall_risk_classification`, `assessment_state`, `confidence_score`, `confidence_classification`, `finding_id`.

Neither of these upstream contracts is altered by this document or by the PQC contract it defines.

---

## 4. Model Versioning

- `RISK_MODEL_VERSION = "ECDAT_RISK_V1"` remains defined and owned exclusively by `risk_contract.py`. This contract does not touch it.
- `PQC_MODEL_VERSION = "ECDAT_PQC_V1"` is defined in `analysis/intelligence/contracts/pqc_contract.py`.
- `PQCRecommendation.model_version` defaults to `PQC_MODEL_VERSION` and enforces exact equality on construction; any other value raises `ValueError`.

---

## 5. Enum Definitions

### 5.1 `QuantumVulnerabilityStatus` (new, PQC-owned)
```python
class QuantumVulnerabilityStatus(str, Enum):
    QUANTUM_VULNERABLE = "QUANTUM_VULNERABLE"
    NOT_QUANTUM_VULNERABLE = "NOT_QUANTUM_VULNERABLE"
    CLASSICAL_WEAKNESS_ONLY = "CLASSICAL_WEAKNESS_ONLY"
    UNKNOWN = "UNKNOWN"
```
Answers "is this primitive broken by Shor's/Grover's algorithm, unaffected, classically broken already, or unrecognized" — a PQC-Engine-specific concept, distinct from Risk's `cryptographic_severity` (which also captures classical severity and organizational context, not just quantum-math status).

### 5.2 `PQCRecommendedAction` (new, PQC-owned)
```python
class PQCRecommendedAction(str, Enum):
    MIGRATE_TO_KEY_ESTABLISHMENT_PQC = "MIGRATE_TO_KEY_ESTABLISHMENT_PQC"
    MIGRATE_TO_SIGNATURE_PQC = "MIGRATE_TO_SIGNATURE_PQC"
    ROLE_AMBIGUOUS_MULTIPLE_CANDIDATES = "ROLE_AMBIGUOUS_MULTIPLE_CANDIDATES"
    NO_PQC_MIGRATION_REQUIRED = "NO_PQC_MIGRATION_REQUIRED"
    SYMMETRIC_KEY_LENGTH_REVIEW = "SYMMETRIC_KEY_LENGTH_REVIEW"
    NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY = "NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY"
    UNKNOWN_ALGORITHM = "UNKNOWN_ALGORITHM"
    UNKNOWN_OPERATION = "UNKNOWN_OPERATION"
    UNSUPPORTED_COMBINATION = "UNSUPPORTED_COMBINATION"
```
Exhaustive set of outcomes the Decision Engine may reach. No extra values permitted in V1.

### 5.3 `PQCMigrationStrategy` (new, PQC-owned)
```python
class PQCMigrationStrategy(str, Enum):
    PURE_PQC = "PURE_PQC"
    HYBRID_TRANSITIONAL = "HYBRID_TRANSITIONAL"
    NOT_APPLICABLE = "NOT_APPLICABLE"
```

### 5.4 `PQCMigrationPriority` (new, PQC-owned)
```python
class PQCMigrationPriority(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"
    NOT_APPLICABLE = "NOT_APPLICABLE"
```
`LOW`/`MEDIUM`/`HIGH`/`CRITICAL` are the same four labels Risk's `OverallRisk` uses, because the PQC Engine will later populate this field with a **direct, unmodified pass-through** of `RiskAssessment.overall_risk_classification`. `NOT_APPLICABLE` exists **only** on this contract — it is intentionally **not** added to Risk's `ALLOWED_OVERALL_RISKS`, so Risk's own output domain is never touched by this downstream addition. When no PQC migration action applies to a finding (classical-only weakness, symmetric key-length review, unknown/unsupported findings), `migration_priority` is `NOT_APPLICABLE` regardless of what Risk computed.

### 5.5 Reused Upstream Enums (not redefined)
- **`RiskAssessmentState`** (`ASSESSED`, `UNCERTAIN`) — imported directly from `analysis.intelligence.contracts.risk_contract`.
- **`ConfidenceClassification`** (`CONFIRMED`, `PROBABLE`, `POSSIBLE`, `UNKNOWN`) — imported directly from `analysis.intelligence.contracts.evidence_contract`.

---

## 6. Output Contract: `PQCRecommendation`

`PQCRecommendation` is the central output emitted by the PQC Decision Engine. It is immutable (`frozen=True`) and fully serializable.

### 6.1 Python Dataclass Definition
```python
@dataclass(frozen=True)
class PQCRecommendation:
    finding_id: str
    input_algorithm: str
    input_variant: Optional[str]
    input_operation: str
    quantum_vulnerability_status: str
    recommended_action: str
    primary_candidate: Optional[str]
    migration_strategy: str
    migration_priority: str
    risk_assessment_state: str
    confidence_score: float
    confidence_classification: str
    requires_manual_review: bool
    explanation: str
    alternate_candidates: Tuple[str, ...] = ()
    policy_references: Tuple[str, ...] = ()
    unknown_factors: Tuple[str, ...] = ()
    model_version: str = "ECDAT_PQC_V1"
```

Field ordering places the four collection/version fields with defaults
(`alternate_candidates`, `policy_references`, `unknown_factors`,
`model_version`) at the end of the declaration, exactly as
`RiskAssessment` places its own defaulted fields
(`risk_factors`, `unknown_factors`, `model_version`) at the end — a Python
dataclass requirement (fields with defaults must follow fields without), not
a deviation from the conceptual field list.

### 6.2 Attributes & Contract Specifications

| Field | Type | Validation & Specification Constraint |
| :--- | :--- | :--- |
| `finding_id` | `str` | Non-empty string matching `CryptoFinding.id` and `RiskAssessment.finding_id`. |
| `model_version` | `str` | Must equal the constant `"ECDAT_PQC_V1"`. |
| `input_algorithm` | `str` | Non-empty echo of `CryptoFinding.algorithm` actually consumed. |
| `input_variant` | `str \| None` | Echo of `CryptoFinding.variant`, or `None`. |
| `input_operation` | `str` | Non-empty echo of `CryptoFinding.operation` actually consumed. |
| `quantum_vulnerability_status` | `str` | Must be one of `ALLOWED_QUANTUM_VULNERABILITY_STATUSES`. |
| `recommended_action` | `str` | Must be one of `ALLOWED_PQC_RECOMMENDED_ACTIONS`. |
| `primary_candidate` | `str \| None` | Non-empty string or `None`. **Not validated against a fixed name list** (e.g. `"ML-KEM"`, `"ML-DSA"`, `"SLH-DSA"` are the expected V1 values, but the contract does not hard-code them), so future PQC mechanisms can be introduced without a contract change. |
| `alternate_candidates` | `Tuple[str, ...]` | Immutable tuple of non-empty strings. Same extensibility note as `primary_candidate`. |
| `migration_strategy` | `str` | Must be one of `ALLOWED_PQC_MIGRATION_STRATEGIES`. |
| `migration_priority` | `str` | Must be one of `ALLOWED_PQC_MIGRATION_PRIORITIES`. |
| `risk_assessment_state` | `str` | Must be one of `ALLOWED_RISK_ASSESSMENT_STATES` (reused from Risk contract). |
| `confidence_score` | `float` | Continuous value in `[0.0, 1.0]`, echoed from upstream. |
| `confidence_classification` | `str` | Must be one of `ALLOWED_CONFIDENCE_CLASSIFICATIONS` (reused from Evidence contract). |
| `requires_manual_review` | `bool` | Strict boolean; not coerced from truthy values. |
| `policy_references` | `Tuple[str, ...]` | Immutable tuple of non-empty citation strings, e.g. `("FIPS 204", "NIST IR 8547")`. |
| `unknown_factors` | `Tuple[str, ...]` | Immutable tuple of strings naming unresolved inputs, mirroring `RiskAssessment.unknown_factors`. |
| `explanation` | `str` | Non-empty deterministic human-readable justification string. |

---

## 7. What This Contract Does NOT Decide

Per Section 1, the contract represents only the final result. It has no
knowledge of, and performs no computation for:
1. Why a given algorithm is or is not quantum-vulnerable.
2. Why ML-KEM was selected over ML-DSA, or vice versa.
3. When SLH-DSA is added as an alternate signature candidate.
4. Why a hybrid-transitional strategy was chosen over a pure-PQC one.
5. How Risk computed `cryptographic_severity`, `quantum_urgency`,
   `contextual_priority_score`, or `overall_risk_classification`.

All of the above are Decision Engine responsibilities (`analysis/intelligence/pqc/`, to be implemented in a subsequent task per `docs/pqc_decision_engine_specification.md`), not contract responsibilities.

---

## 8. Ownership Boundaries

- **`RiskAssessment`** is owned exclusively by the Risk Engine (`analysis/intelligence/risk/`) and its frozen contract (`risk_contract.py`, model `ECDAT_RISK_V1`). This document does not redefine, wrap, or alter it in any way.
- **`PQCRecommendation`** is owned exclusively by the PQC Decision Engine and this contract (`pqc_contract.py`, model `ECDAT_PQC_V1`).
- Neither `contracts/__init__.py` nor `risk_contract.py` is modified by the introduction of `pqc_contract.py`. Following the same convention already established by `risk_contract.py` itself (which is imported directly by submodule path everywhere it is used, not re-exported through the `contracts` package `__init__.py`), `pqc_contract.py` symbols are imported directly from `analysis.intelligence.contracts.pqc_contract`.

---

## 9. Serialization & JSON Compatibility

`PQCRecommendation` supports clean JSON serialization without third-party framework dependencies, following the exact same pattern as `RiskAssessment` and `ConfidenceResult`:
- `to_dict() -> Dict[str, Any]`
- `to_json(indent: Optional[int] = None) -> str`
- `from_dict(cls, data: Dict[str, Any]) -> PQCRecommendation`
- `from_json(cls, json_str: str) -> PQCRecommendation`

Required fields are read from a dictionary via direct key access in `from_dict`
(so a missing required key raises a clear `KeyError`), while optional/defaulted
fields use `.get()` with the same default as the dataclass field. All
enum-like fields are validated by `__post_init__` on construction, so
`from_dict`/`from_json` cannot silently accept an invalid enum string —
construction raises `ValueError` immediately.

---

## 10. Realistic Example

```json
{
  "finding_id": "crypto_1764ba28bb33",
  "model_version": "ECDAT_PQC_V1",
  "input_algorithm": "RSA",
  "input_variant": "2048",
  "input_operation": "SIGN",
  "quantum_vulnerability_status": "QUANTUM_VULNERABLE",
  "recommended_action": "MIGRATE_TO_SIGNATURE_PQC",
  "primary_candidate": "ML-DSA",
  "alternate_candidates": ["SLH-DSA"],
  "migration_strategy": "PURE_PQC",
  "migration_priority": "HIGH",
  "risk_assessment_state": "ASSESSED",
  "confidence_score": 0.8815,
  "confidence_classification": "CONFIRMED",
  "requires_manual_review": false,
  "policy_references": ["FIPS 204", "FIPS 186-5", "NIST IR 8547"],
  "unknown_factors": [],
  "explanation": "RSA 2048 is being used for digital signing. The SIGN operation establishes a digital signature role. RSA is quantum-vulnerable. ML-DSA is recommended under FIPS 204. Migration priority HIGH is inherited directly from the Risk Engine. This is a recommendation only."
}
```

*(This is illustrative only. The exact `explanation` text, candidate selection, and threshold behavior are Decision Engine responsibilities specified in `docs/pqc_decision_engine_specification.md`, not this contract.)*

---

## 11. Explicit Non-Responsibilities

To maintain strict SOLID boundaries, the PQC Contract explicitly does **NOT**:
1. Classify quantum vulnerability for any algorithm.
2. Resolve a cryptographic operation to a role (signature vs. key establishment).
3. Select ML-KEM, ML-DSA, or SLH-DSA as a candidate.
4. Apply the SLH-DSA alternate-surfacing threshold.
5. Select a migration strategy (pure vs. hybrid).
6. Compute or alter `migration_priority` beyond structural validation of its enum domain.
7. Recalculate `RiskAssessment` or `ConfidenceResult` in any way.
8. Generate CBOM XML or JSON documents.
