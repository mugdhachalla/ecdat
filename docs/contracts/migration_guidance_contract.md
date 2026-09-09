# Shared Architectural Contract: Migration Guidance Engine
**ECDAT — Enterprise Cryptographic Discovery & Analysis Tool (SIH 2026 PS 164)**

---

## 1. Purpose

This document defines the authoritative architectural data contract for the **Migration Guidance Engine** (`analysis/intelligence/migration/`), model version `ECDAT_MIGRATION_V1`.

- **Upstream Producers Consumed**:
  - Discovery Engine emitting `CryptoFinding`
  - Evidence Layer emitting `EvidenceResult`
  - Confidence Engine emitting `ConfidenceResult`
  - Risk Engine emitting `RiskAssessment` (`ECDAT_RISK_V1`)
  - PQC Decision Engine emitting `PQCRecommendation` (`ECDAT_PQC_V1`)
  - Runtime Layer emitting `RuntimeComparisonResult` (`ECDAT_RUNTIME_V1`)
- **Downstream Consumers**:
  - Executive Dashboard, CBOM Generation, Migration Tracking Views

The objective of this contract is to establish an immutable, typed, deterministic data boundary providing actionable engineering recommendations across the migration lifecycle.

---

## 2. Contract Boundary

```text
Discovery Engine
       ↓
CryptoFinding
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
RiskAssessment
       ↓
PQC Decision Engine (ECDAT_PQC_V1)
       ↓
PQCRecommendation  +  RuntimeStatus (via read-only adapter)
       ====================================================
       [THE MIGRATION GUIDANCE CONTRACT BOUNDARY]
       ====================================================
       ↓
Migration Guidance Engine (ECDAT_MIGRATION_V1)
       ↓
MigrationGuidance
       ↓
Dashboard / Migration View / CBOM
```

### Invariant Contract Boundary Rules
- **Pure Downstream Layer**: Migration Guidance consumes upstream intelligence read-only.
- **Zero Recalculation**: Migration Guidance does not recalculate Risk, Confidence, or PQC priorities.
- **Upstream Immutability**: Upstream objects are never mutated.
- **Runtime Isolation**: The Runtime layer is adapted read-only without modifying `RuntimeComparisonResult`.
- **Advisory Limitation**: Migration Guidance is advisory and never performs automated code changes.

---

## 3. Enumerations

### GuidanceType
```python
class GuidanceType(str, Enum):
    DIRECT_PQC_MIGRATION = "DIRECT_PQC_MIGRATION"
    HYBRID_TRANSITION = "HYBRID_TRANSITION"
    SYMMETRIC_KEY_REVIEW = "SYMMETRIC_KEY_REVIEW"
    CLASSICAL_REMEDIATION = "CLASSICAL_REMEDIATION"
    MANUAL_REVIEW = "MANUAL_REVIEW"
    NO_ACTION = "NO_ACTION"
    UNSUPPORTED = "UNSUPPORTED"
```

### RuntimeStatus
```python
class RuntimeStatus(str, Enum):
    NOT_AVAILABLE = "NOT_AVAILABLE"
    CORROBORATED = "CORROBORATED"
    SHADOW = "SHADOW"
    RUNTIME_ONLY = "RUNTIME_ONLY"
    MISMATCH = "MISMATCH"
    UNKNOWN = "UNKNOWN"
```

### MigrationStrategy
```python
class MigrationStrategy(str, Enum):
    DIRECT_REPLACEMENT = "DIRECT_REPLACEMENT"
    HYBRID = "HYBRID"
    NOT_APPLICABLE = "NOT_APPLICABLE"
```

### MigrationPriority
```python
class MigrationPriority(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    NOT_APPLICABLE = "NOT_APPLICABLE"
```

---

## 4. Contract Schema: MigrationGuidance

```python
@dataclass(frozen=True, slots=True)
class MigrationGuidance:
    finding_id: str
    model_version: str = "ECDAT_MIGRATION_V1"
    current_algorithm: str
    current_variant: Optional[str] = None
    current_operation: str
    current_purpose: str = "UNKNOWN"
    current_location: str = ""
    guidance_type: str
    recommended_target: Optional[str] = None
    alternate_targets: Tuple[str, ...] = ()
    migration_strategy: str
    migration_priority: str
    recommended_actions: Tuple[str, ...] = ()
    pre_migration_checks: Tuple[str, ...] = ()
    compatibility_considerations: Tuple[str, ...] = ()
    validation_steps: Tuple[str, ...] = ()
    runtime_status: str = "NOT_AVAILABLE"
    manual_review_required: bool = False
    confidence_score: float = 0.0
    confidence_classification: str = "UNKNOWN"
    risk_assessment_state: str = "UNCERTAIN"
    unknown_factors: Tuple[str, ...] = ()
    policy_references: Tuple[str, ...] = ()
    explanation: str = ""
```

---

## 5. Serialization

`MigrationGuidance` supports deterministic serialization:
- `to_dict() -> Dict[str, Any]` (converts tuple collections to JSON-friendly lists)
- `to_json(indent: Optional[int] = None) -> str`
- `from_dict(data: Dict[str, Any]) -> MigrationGuidance`
- `from_json(json_str: str) -> MigrationGuidance`

