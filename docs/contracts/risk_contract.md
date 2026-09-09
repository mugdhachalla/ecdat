# Shared Architectural Contract: Confidence Engine & Risk Engine
**ECDAT — Enterprise Cryptographic Discovery & Analysis Tool (SIH 2026 PS 164)**

---

## 1. Purpose

This document defines the authoritative, frozen architectural data contract between:
- **Upstream Producer**: Confidence Engine (`analysis/intelligence/confidence/`) emitting `ConfidenceResult`
- **Context Provider**: Organizational & environmental parameters captured in `RiskContext`
- **Downstream Consumer**: Risk Engine (`analysis/intelligence/risk/`) emitting `RiskAssessment`
- **Future Consumers**: PQC Decision Engine, Migration Intelligence, and Executive Reporting APIs

The objective of this contract is to establish an immutable, typed, and serializable data boundary so that Risk Engine developers and downstream consumers can build independently without coupling business logic or altering upstream models.

---

## 2. Contract Boundary

ECDAT operates as an evidence-driven, stage-gated intelligence pipeline. The Risk Contract sits between the Confidence Engine and the future Post-Quantum Cryptography (PQC) Decision Engine:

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
ConfidenceResult  +  RiskContext (Organizational Input)
       ====================================================
       [THE RISK CONTRACT BOUNDARY]
       ====================================================
       ↓
Risk Engine (ECDAT_RISK_V1)
       ↓
RiskAssessment
       ↓
Future PQC Decision Engine (FIPS 203/204/205 Target Mapping)
       ↓
Future Migration Intelligence & Executive Dashboard
```

### Invariant Contract Boundary Rules:
- The contract is a **pure data boundary**.
- It must **NOT** contain business logic or perform calculations (no Mosca equation execution, no context weighting, no 4×4 matrix evaluation).
- It must **NOT** recalculate or mutate upstream `ConfidenceResult` structures.
- It must **NOT** introduce framework dependencies on FastAPI, databases, or UI libraries.

---

## 3. Upstream Input: ConfidenceResult

The Risk Engine consumes `ConfidenceResult` directly from [`analysis/intelligence/contracts/evidence_contract.py`](file:///home/medhachalla/ecdat/analysis/intelligence/contracts/evidence_contract.py):

```python
@dataclass(frozen=True)
class ConfidenceResult:
    finding_id: str                          # Identifier matching CryptoFinding.id
    confidence_score: float                  # Dempster-Shafer Belief(H) in [0.0, 1.0]
    classification: str                      # CONFIRMED | PROBABLE | POSSIBLE | UNKNOWN
    supporting_evidence: Tuple[str, ...]     # Observed sources (SOURCE_CODE, CONFIGURATION, etc.)
    explanation: str                         # Auditable justification of evidential mass
```

---

## 4. Input Contract: RiskContext

`RiskContext` captures organizational, temporal, and environmental context required by the Risk Engine to compute Quantum Urgency and Contextual Priority under `ECDAT_RISK_V1`.

### 4.1 Python Dataclass Definition
```python
@dataclass(frozen=True)
class RiskContext:
    protection_lifetime: Optional[float] = None
    migration_time: Optional[float] = None
    quantum_planning_horizon: Optional[float] = None
    business_criticality: Optional[Union[BusinessCriticality, str]] = None
    data_sensitivity: Optional[Union[DataSensitivity, str]] = None
    external_exposure: Optional[Union[ExternalExposure, str]] = None
```

### 4.2 Attributes & Validation Rules
- `protection_lifetime` ($X$): Number of years protected data requires confidentiality/integrity. Must be $\ge 0.0$ or `None`.
- `migration_time` ($Y$): Estimated years required to replace or upgrade the algorithm. Must be $\ge 0.0$ or `None`.
- `quantum_planning_horizon` ($Z$): Organization's risk planning horizon in years. Must be $> 0.0$ or `None`.
- `business_criticality`: Value from `ALLOWED_BUSINESS_CRITICALITIES` (`LOW`, `MODERATE`, `HIGH`, `CRITICAL`, `UNKNOWN`) or `None`.
- `data_sensitivity`: Value from `ALLOWED_DATA_SENSITIVITIES` (`LOW`, `MODERATE`, `HIGH`, `CRITICAL`, `UNKNOWN`) or `None`.
- `external_exposure`: Value from `ALLOWED_EXTERNAL_EXPOSURES` (`INTERNAL`, `LIMITED`, `EXTERNAL`, `INTERNET_FACING`) or `None`. Missing external exposure must be represented as `None` (never as an `UNKNOWN` enum value), and will be recorded in `unknown_factors` by the Risk Engine.

> [!IMPORTANT]
> **Explicit Unknowns**: Missing context attributes default to `None`. The contract strictly forbids defaulting missing values to `0.0`, `LOW`, or `INTERNAL`.

---

## 5. Output Contract: RiskAssessment

`RiskAssessment` is the central output emitted by the Risk Engine. It is immutable (`frozen=True`) and fully serializable.

### 5.1 Python Dataclass Definition
```python
@dataclass(frozen=True)
class RiskAssessment:
    finding_id: str
    cryptographic_severity: str
    quantum_urgency: str
    quantum_exposure_ratio: Optional[float]
    contextual_priority_score: float
    contextual_priority_classification: str
    overall_risk_classification: str
    confidence_score: float
    confidence_classification: str
    assessment_state: str
    explanation: str
    risk_factors: Union[RiskFactors, Dict[str, Any]] = field(default_factory=RiskFactors)
    unknown_factors: Sequence[str] = ()
    model_version: str = "ECDAT_RISK_V1"
```

### 5.2 Attributes & Contract Specifications

| Field | Type | Validation & Specification Constraint |
| :--- | :--- | :--- |
| `finding_id` | `str` | Non-empty string matching `CryptoFinding.id` and `ConfidenceResult.finding_id`. |
| `model_version` | `str` | Must equal the constant `"ECDAT_RISK_V1"`. |
| `cryptographic_severity` | `str` | Must be one of: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`, `UNKNOWN`. |
| `quantum_urgency` | `str` | Must be one of: `LOW`, `MODERATE`, `HIGH`, `CRITICAL`, `UNKNOWN`. |
| `quantum_exposure_ratio` | `float \| None` | Continuous ratio $(X + Y) / Z \ge 0.0$ ($0.00$ for non-quantum-vulnerable primitives), or `None` if quantum inputs ($X, Y, Z$) are unknown. |
| `contextual_priority_score`| `float` | Continuous weighted score strictly bounded in $[0.0, 1.0]$. |
| `contextual_priority_classification` | `str` | Must be one of: `LOW`, `MODERATE`, `HIGH`, `CRITICAL`. |
| `overall_risk_classification` | `str` | Synthesized 4×4 matrix result. Must be one of: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`. |
| `confidence_score` | `float` | Consumed directly from `ConfidenceResult.confidence_score` $\in [0.0, 1.0]$. |
| `confidence_classification` | `str` | Reused from `ConfidenceClassification` (`CONFIRMED`, `PROBABLE`, `POSSIBLE`, `UNKNOWN`). |
| `assessment_state` | `str` | Must be one of: `ASSESSED`, `UNCERTAIN`. |
| `risk_factors` | `RiskFactors \| dict` | Structured breakdown of factor categories and normalized values. |
| `unknown_factors` | `Tuple[str, ...]` | Immutable sequence of missing/unquantified parameter names. |
| `explanation` | `str` | Non-empty deterministic human-readable explanation string. |

---

## 6. Enum Definitions

All categorical domains are strictly typed as Python string enums (`str, Enum`):

### 6.1 Intrinsic Cryptographic Severity
```python
class CryptographicSeverity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"
    UNKNOWN = "UNKNOWN"
```

### 6.2 Quantum Urgency
```python
class QuantumUrgency(str, Enum):
    LOW = "LOW"
    MODERATE = "MODERATE"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"
    UNKNOWN = "UNKNOWN"
```

### 6.3 Contextual Priority
```python
class ContextualPriority(str, Enum):
    LOW = "LOW"
    MODERATE = "MODERATE"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"
```

### 6.4 Overall Risk
```python
class OverallRisk(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"
```
*(Note: `MINIMAL` is strictly prohibited in `ECDAT_RISK_V1`).*

### 6.5 External Exposure
```python
class ExternalExposure(str, Enum):
    INTERNAL = "INTERNAL"
    LIMITED = "LIMITED"
    EXTERNAL = "EXTERNAL"
    INTERNET_FACING = "INTERNET_FACING"
```

### 6.6 Risk Assessment State
```python
class RiskAssessmentState(str, Enum):
    ASSESSED = "ASSESSED"
    UNCERTAIN = "UNCERTAIN"
```

### 6.7 Reused Upstream Enums
- `ConfidenceClassification`: Reused directly from `analysis.intelligence.contracts.evidence_contract`:
  - `CONFIRMED = "CONFIRMED"`
  - `PROBABLE = "PROBABLE"`
  - `POSSIBLE = "POSSIBLE"`
  - `UNKNOWN = "UNKNOWN"`

---

## 7. Unknown Handling in the Contract

The contract enforces the core principle: **"Unknown is NOT Low"**.

1. **Explicit `None` vs. Zero vs. Non-Quantum Primitives**:
   - In `RiskContext`, missing `protection_lifetime`, `migration_time`, or `quantum_planning_horizon` is `None`, never `0.0`.
   - In `RiskContext`, missing `external_exposure` is `None`, never an `UNKNOWN` enum value.
   - In `RiskAssessment`, missing `quantum_exposure_ratio` is `None` when quantum inputs ($X, Y$, or $Z$) are unknown.
   - **Non-Quantum-Vulnerable Primitives**: For algorithms that are not quantum-vulnerable (e.g., AES-256, SHA-256), `quantum_urgency` is `LOW` and `quantum_exposure_ratio` is `0.00` (not `None`). `None` is reserved strictly for when quantum vulnerability inputs ($X, Y, Z$) cannot be calculated due to missing information.
2. **Explicit Factor Identification**:
   - `unknown_factors` preserves the exact names of missing inputs (e.g., `("business_criticality", "migration_time")`).
3. **Assessment State Indication**:
   - Any evaluation with missing factors or low evidential confidence must set `assessment_state = "UNCERTAIN"`.
4. **Provisional Handling for UNKNOWN Intrinsic Cryptographic Severity**:
   - `CryptographicSeverity.UNKNOWN` is valid in the contract for uncharacterized or unsupported algorithms.
   - `OverallRisk` defines strictly four actionable enterprise risk classifications (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) and contains no `UNKNOWN` tier.
   - When `cryptographic_severity == "UNKNOWN"`:
     - Contextual priority serves as the **provisional overall risk indicator**: `LOW` $\to$ `LOW`, `MODERATE` $\to$ `MEDIUM`, `HIGH` $\to$ `HIGH`, `CRITICAL` $\to$ `CRITICAL`.
     - **Semantic Invariant**: This provisional mapping is **never** an equivalence `UNKNOWN = LOW`. Intrinsic severity is absent/unquantified; the provisional risk reflects strictly the observable operational context.
     - Epistemic uncertainty is strictly preserved: `assessment_state` must be set to `"UNCERTAIN"` and `"algorithm_policy"` must be recorded in `unknown_factors`.
5. **Contract-Compatible Placeholder for All Contextual Factors Missing**:
   - `ContextualPriority` defines strictly `[LOW, MODERATE, HIGH, CRITICAL]` (no `UNKNOWN` contextual priority enum exists).
   - When all contextual inputs are missing/unspecified:
     - `contextual_priority_score` is evaluated as `0.00`.
     - `contextual_priority_classification` is set to `LOW` **strictly as a contract-compatible placeholder**.
     - **Semantic Invariant**: This `LOW` classification must **never** be cited or treated as empirical evidence that contextual risk is actually low.
     - Epistemic uncertainty is strictly preserved: `assessment_state` must be set to `"UNCERTAIN"` and missing factor names (`"business_criticality"`, `"data_sensitivity"`, `"external_exposure"`, etc.) are recorded in `unknown_factors`.
     - Final `overall_risk_classification` resolves via the Severity Floor Decision Matrix lookup `(Severity, LOW) -> Severity`, ensuring that overall risk is driven entirely by intrinsic cryptographic severity.

---

## 8. Confidence Handling in the Contract

Confidence and Risk remain completely decoupled:

$$\text{Confidence} \quad \perp \quad \text{Risk}$$

- The contract retains `confidence_score` and `confidence_classification` directly as emitted by upstream evidential fusion.
- The contract **forbids**:
  - Combining `confidence_score` into `overall_risk_classification` mathematically.
  - Adding `confidence_score` as a factor in `RiskFactors`.
  - Mutating upstream confidence metrics.

---

## 9. Model Versioning: ECDAT_RISK_V1

- The contract binds the constant:
  $$\text{RISK\_MODEL\_VERSION} = \mathbf{"ECDAT\_RISK\_V1"}$$
- `RiskAssessment.model_version` defaults to this constant and enforces validation equality.
- Any attempt to instantiate an assessment with an unauthorized model version raises a `ValueError`.

---

## 10. Serialization & JSON Compatibility

Both `RiskContext` and `RiskAssessment` support clean JSON serialization without third-party framework dependencies:
- `to_dict() -> Dict[str, Any]`
- `to_json(indent: Optional[int] = None) -> str`
- `from_dict(cls, data: Dict[str, Any]) -> Self`
- `from_json(cls, json_str: str) -> Self`

This ensures native compatibility with future FastAPI endpoints, PostgreSQL JSONB storage, and CycloneDX CBOM metadata exporters.

---

## 11. Realistic Examples

### 11.1 Input Context (`RiskContext`)
```json
{
  "protection_lifetime": 5.0,
  "migration_time": 2.0,
  "quantum_planning_horizon": 10.0,
  "business_criticality": "HIGH",
  "data_sensitivity": "HIGH",
  "external_exposure": "EXTERNAL"
}
```

### 11.2 Quantum-Vulnerable Output Assessment (`RSA-2048`)
```json
{
  "finding_id": "crypto_1764ba28bb33",
  "model_version": "ECDAT_RISK_V1",
  "cryptographic_severity": "HIGH",
  "quantum_urgency": "MODERATE",
  "quantum_exposure_ratio": 0.70,
  "contextual_priority_score": 0.534,
  "contextual_priority_classification": "HIGH",
  "overall_risk_classification": "HIGH",
  "confidence_score": 0.8815,
  "confidence_classification": "CONFIRMED",
  "assessment_state": "ASSESSED",
  "risk_factors": {
    "quantum_urgency": "MODERATE",
    "business_criticality": "HIGH",
    "data_sensitivity": "HIGH",
    "external_exposure": "EXTERNAL",
    "normalized_quantum_urgency": 0.33,
    "normalized_business_criticality": 0.67,
    "normalized_data_sensitivity": 0.67,
    "normalized_external_exposure": 0.67
  },
  "unknown_factors": [],
  "explanation": "Finding crypto_1764ba28bb33 exhibits HIGH intrinsic cryptographic severity due to RSA-2048 vulnerability to Shor's algorithm (NIST SP 800-131A Rev. 2). Quantum urgency is MODERATE (QER = 0.70 under X=5.0y, Y=2.0y, Z=10.0y). Contextual priority is HIGH (score: 0.534). By Severity Floor Matrix rule, overall risk is classified as HIGH. Evidential confidence is CONFIRMED (score: 0.8815). Assessment state is ASSESSED."
}
```

### 11.3 Non-Quantum-Vulnerable Output Assessment (`AES-256`)
For an algorithm verified as not quantum-vulnerable, `quantum_urgency` is `LOW` and `quantum_exposure_ratio` is `0.00` (not `None`):
```json
{
  "finding_id": "crypto_82f1b4a901ce",
  "model_version": "ECDAT_RISK_V1",
  "cryptographic_severity": "LOW",
  "quantum_urgency": "LOW",
  "quantum_exposure_ratio": 0.00,
  "contextual_priority_score": 0.450,
  "contextual_priority_classification": "MODERATE",
  "overall_risk_classification": "LOW",
  "confidence_score": 0.9000,
  "confidence_classification": "CONFIRMED",
  "assessment_state": "ASSESSED",
  "risk_factors": {
    "quantum_urgency": "LOW",
    "business_criticality": "CRITICAL",
    "data_sensitivity": "CRITICAL",
    "external_exposure": "INTERNAL",
    "normalized_quantum_urgency": 0.00,
    "normalized_business_criticality": 1.00,
    "normalized_data_sensitivity": 1.00,
    "normalized_external_exposure": 0.00
  },
  "unknown_factors": [],
  "explanation": "Finding crypto_82f1b4a901ce exhibits LOW intrinsic cryptographic severity (AES-256 is post-quantum secure with robust Grover search security margin). Quantum urgency is LOW (QER = 0.00 for non-quantum-vulnerable primitive). Contextual priority is MODERATE (score: 0.450). Overall risk is LOW. Evidential confidence is CONFIRMED (score: 0.9000). Assessment state is ASSESSED."
}
```

---

## 12. Explicit Non-Responsibilities

To maintain strict SOLID boundaries, the Risk Contract explicitly does **NOT**:
1. Look up algorithms in the Cryptographic Policy Registry.
2. Execute the Mosca equation or compute $QER = (X + Y) / Z$.
3. Apply weighting multipliers ($0.40, 0.25, 0.20, 0.15$).
4. Look up cells in the 4×4 Final Risk Decision Matrix.
5. Generate explanation narratives dynamically.
6. Re-aggregate Dempster-Shafer belief or plausibility masses.
7. Select target Post-Quantum Cryptography algorithms (ML-KEM, ML-DSA).
8. Generate CBOM XML or JSON documents.
