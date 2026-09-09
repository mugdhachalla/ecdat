# ECDAT Risk Engine Implementation Guide
**Enterprise Cryptographic Discovery & Analysis Tool (SIH 2026 PS 164)**

---

## 1. Document Purpose & Authoritative Baseline

> [!IMPORTANT]
> **Authoritative Specification Baseline**:  
> This implementation document details the software architecture, module design, data flow, and testing strategy for the implemented ECDAT Risk Engine.  
> The file [`docs/risk_model_specification.md`](file:///home/medhachalla/ecdat/docs/risk_model_specification.md) remains the **authoritative source of truth** for the mathematical formulas, threshold intervals, policy tables, and governance invariants of **`ECDAT_RISK_V1`**.

---

## 2. Architecture & Design Principles

The Risk Engine is a downstream intelligence layer in ECDAT that converts empirical discovery and evidential confidence into operational risk assessments.

```text
Discovery Engine (AST Scanners)
       ↓ [CryptoFinding]
Finding Normalization
       ↓ [Normalized Finding]
Evidence Layer (Collectors & Deduplication)
       ↓ [EvidenceResult]
Confidence Engine (Dempster-Shafer Fusion)
       ↓ [ConfidenceResult]
============================================================
                      RISK ENGINE
============================================================
ConfidenceResult + CryptoFinding + RiskContext (Organizational)
       ↓
[Stage 1] Intrinsic Severity Evaluation (Policy Registry)
       ↓
[Stage 2] Continuous Quantum Urgency & QER (Mosca Theorem)
       ↓
[Stage 3] Contextual Priority Evaluation (Weighted Normalization)
       ↓
[Stage 4] Final Risk Synthesis (4×4 Severity Floor Matrix)
       ↓
[Stage 5] Epistemic Uncertainty & Unknown Tracking ('Unknown != Low')
       ↓
[Stage 6] Assessment State Indication (ASSESSED vs UNCERTAIN)
       ↓
[Stage 7] Deterministic 9-Part Explanation Assembly
       ↓
Immutable RiskAssessment Contract Object
============================================================
       ↓
Planned PQC Decision Engine (NIST FIPS 203/204/205 Mapping)
       ↓
Planned Migration Intelligence & Executive Posture Dashboard
```

### SOLID Principles Compliance

1. **Single Responsibility Principle (SRP)**:
   - `SeverityEvaluator` & `SeverityPolicyRegistry`: Owns cryptographic vulnerability lookup and classical vs. quantum categorization.
   - `QuantumEvaluator` & `QuantumPolicy`: Owns continuous $QER = (X + Y) / Z$ calculation and discrete urgency classification.
   - `ContextualEvaluator` & `ContextPolicy`: Owns contextual factor normalization ($QU, BC, DS, EE$) and partial-context renormalization.
   - `DecisionEvaluator`: Owns the 4×4 decision matrix lookup and enforces the Severity Floor principle.
   - `ExplanationBuilder`: Owns synthesis of deterministic 9-part audit explanations.
   - `RiskEngine`: High-level coordinator orchestrating the evaluators without coupling their internal mechanics.

2. **Open / Closed Principle (OCP)**:
   - High-level orchestration consumes the abstract `RiskAssessmentStrategy` interface.
   - New strategies (e.g. `MLRiskStrategy` or `ECDAT_RISK_V2`) can be introduced without modifying the core pipeline or upstream/downstream contracts.

3. **Liskov Substitution Principle (LSP)**:
   - Any concrete `RiskAssessmentStrategy` implementation (such as `DeterministicRiskStrategy`) satisfies the contract and produces a canonical `RiskAssessment`.

4. **Interface Segregation Principle (ISP)**:
   - Evaluators have narrow, focused public methods (`evaluate()`).

5. **Dependency Inversion Principle (DIP)**:
   - `RiskEngine` depends on the `RiskAssessmentStrategy` abstraction rather than concrete classes, while providing `DeterministicRiskStrategy` as the default in its constructor for ease of use.

---

## 3. Module Layout & Responsibilities

The Risk Engine is implemented under `analysis/intelligence/risk/`:

```text
analysis/intelligence/risk/
├── __init__.py                     # Package exports: RiskEngine, Strategies, Evaluators, Policies
├── base.py                         # Abstract strategy interface (RiskAssessmentStrategy)
├── models.py                       # Internal evaluation containers (EvaluatedSeverity, etc.)
├── severity.py                     # SeverityEvaluator using policy registry
├── quantum.py                      # QuantumEvaluator applying Mosca's formula
├── contextual.py                   # ContextualEvaluator applying weighted context scoring
├── decision.py                     # DecisionEvaluator enforcing 4x4 Severity Floor matrix
├── explanation.py                  # ExplanationBuilder assembling 9-part structured explanation
├── policies/
│   ├── __init__.py                 # Policy exports
│   ├── severity_policy.py          # Centralized policy registry with canonical records
│   ├── quantum_policy.py           # Mosca calculation & non-quantum rules
│   └── context_policy.py           # Factor weights (0.40, 0.25, 0.20, 0.15) & normalizations
├── strategies/
│   ├── __init__.py                 # Strategy exports
│   └── deterministic.py            # Concrete DeterministicRiskStrategy (ECDAT_RISK_V1)
├── pipeline.py                     # High-level RiskEngine coordinator
└── tests/
    ├── __init__.py
    ├── test_severity.py            # Unit tests for policy registry & severity evaluation
    ├── test_quantum.py             # Unit tests for Mosca formula & QER thresholds
    ├── test_contextual.py          # Unit tests for contextual priority & renormalization
    ├── test_decision.py            # Exhaustive 16-cell 4x4 matrix unit tests
    ├── test_unknown.py             # Unit tests for 'Unknown != Low' and uncertainty
    ├── test_explanation.py         # Unit tests for deterministic 9-part explanations
    ├── test_pipeline.py            # Unit tests for pipeline orchestration & DIP replacement
    └── test_golden_vectors.py      # Regression anchors replicating specification cases
```

---

## 4. Policy Boundary vs. Calculation Boundary

To avoid hardcoded rules scattered throughout procedural code, policy configuration is strictly separated from calculation:

1. **`SeverityPolicyRegistry` (`policies/severity_policy.py`)**:
   - Central repository of approved cryptographic primitives.
   - Pre-populated with baseline records for `MD5`, `SHA1`, `TripleDES`, `DES`, `RSA`, `ECDSA`, `ECDH`, `AES`, `SHA256`.
   - Distinguishes classical weaknesses (e.g. MD5 collision attacks) from quantum vulnerabilities (e.g. RSA Shor's algorithm vulnerability).
   - Unrecognized algorithms return `None`, causing `SeverityEvaluator` to return `CryptographicSeverity.UNKNOWN`.

2. **`QuantumPolicy` (`policies/quantum_policy.py`)**:
   - Defines Mosca intervals:
     - $[0.00, 0.50) \implies \text{LOW}$
     - $[0.50, 0.75) \implies \text{MODERATE}$
     - $[0.75, 1.00) \implies \text{HIGH}$
     - $\ge 1.00 \implies \text{CRITICAL}$
   - Handles non-quantum primitives: $\text{Urgency} = \text{LOW}$, $QER = 0.00$.
   - Handles missing inputs: $\text{Urgency} = \text{UNKNOWN}$, $QER = \text{None}$.

3. **`ContextPolicy` (`policies/context_policy.py`)**:
   - Defines weights: $QU (0.40), BC (0.25), DS (0.20), EE (0.15)$.
   - Defines normalization mappings for standard factors and external exposure.
   - Defines partial context renormalization:
     $$\text{Provisional Score} = \frac{\sum_{i \in \text{known}} w_i \cdot \text{Factor}_i}{\sum_{i \in \text{known}} w_i}$$
   - Defines threshold intervals: $[0.00, 0.25) \to \text{LOW}$, $[0.25, 0.50) \to \text{MODERATE}$, $[0.50, 0.75) \to \text{HIGH}$, $[0.75, 1.00] \to \text{CRITICAL}$.

4. **`DecisionEvaluator` (`decision.py`)**:
   - Explicit 16-cell matrix table implementing the Severity Floor principle:
     - Intrinsic `CRITICAL` remains `CRITICAL` across all contexts.
     - Intrinsic `HIGH` remains at least `HIGH` (escalates to `CRITICAL` under critical context).
     - No `MINIMAL` category.

---

## 5. Independence of Evidential Confidence

Confidence and Risk are orthogonal dimensions:

$$\text{Confidence} \quad \perp \quad \text{Risk}$$

- The Risk Engine consumes `ConfidenceResult.confidence_score` and `ConfidenceResult.classification` directly and copies them into `RiskAssessment`.
- The Risk Engine **never** multiplies Risk by Confidence.
- Low confidence or missing inputs transition `assessment_state` to `UNCERTAIN` without artificially lowering the potential risk classification.

---

## 6. Extension Point for Future ML

The strategy pattern provides a clean extension point for future machine learning models without altering upstream or downstream interfaces:

```text
                 Risk Inputs (Finding, Confidence, Context)
                                     ↓
                          RiskAssessmentStrategy (base.py)
                                  ↙           ↘
                                 /             \
            DeterministicRiskStrategy         Future MLRiskStrategy
             (ECDAT_RISK_V1 - Active)          (Research / Post-MVP)
                                 \             /
                                  \           /
                                  RiskAssessment
```

### Implementing a Future ML Strategy:
1. Subclass `RiskAssessmentStrategy` from `analysis.intelligence.risk.base`.
2. Implement `strategy_name` and `model_version` (e.g., `"MLRiskStrategy"`, `"ECDAT_RISK_V2"`).
3. Implement `assess(finding, confidence_result, context)` returning a valid `RiskAssessment`.
4. Pass the strategy to `RiskEngine(strategy=my_ml_strategy)`.

> [!NOTE]
> No machine learning frameworks (sklearn, PyTorch, etc.) are imported or utilized in `ECDAT_RISK_V1`. The deterministic model remains the authoritative baseline.

---

## 7. Model Versioning & Evolution

- The active model version is bound by the constant `RISK_MODEL_VERSION = "ECDAT_RISK_V1"`.
- `RiskAssessment.model_version` validates this constant on instantiation.
- Any change to mathematical formulas, policy registries, weights, or decision matrices requires a new versioned strategy and formal ADR.

---

## 8. How to Use the Risk Engine

### Basic Usage

```python
from analysis.intelligence.contracts.evidence_contract import ConfidenceResult
from analysis.intelligence.contracts.risk_contract import (
    BusinessCriticality,
    DataSensitivity,
    ExternalExposure,
    RiskContext,
)
from analysis.intelligence.risk import RiskEngine
from analysis.normalization.findings import CryptoFinding

# 1. Initialize RiskEngine (uses DeterministicRiskStrategy by default)
engine = RiskEngine()

# 2. Input: Discovered Finding
finding = CryptoFinding(
    id="finding_rsa_01",
    asset="RSA",
    algorithm="RSA",
    variant="2048",
    operation="SIGN",
    purpose="AUTHENTICATION",
    file="services/auth.py",
    line=42,
)

# 3. Input: Upstream Evidential Confidence
confidence = ConfidenceResult(
    finding_id="finding_rsa_01",
    confidence_score=0.92,
    classification="CONFIRMED",
    supporting_evidence=("SOURCE_CODE", "CONFIGURATION"),
    explanation="Observed in source and configuration.",
)

# 4. Input: Organizational Context
context = RiskContext(
    protection_lifetime=5.0,        # X: 5 years
    migration_time=2.0,             # Y: 2 years
    quantum_planning_horizon=10.0,  # Z: 10 years
    business_criticality=BusinessCriticality.HIGH,
    data_sensitivity=DataSensitivity.HIGH,
    external_exposure=ExternalExposure.EXTERNAL,
)

# 5. Evaluate Risk
assessment = engine.assess(
    finding=finding,
    confidence_result=confidence,
    context=context,
)

# 6. Inspect Results
print(f"Overall Risk: {assessment.overall_risk_classification}")      # HIGH
print(f"Quantum Urgency: {assessment.quantum_urgency}")                # MODERATE
print(f"Quantum Exposure Ratio: {assessment.quantum_exposure_ratio}")  # 0.70
print(f"Contextual Score: {assessment.contextual_priority_score}")    # 0.5433
print(f"Assessment State: {assessment.assessment_state}")              # ASSESSED
print(f"Explanation:\n{assessment.explanation}")
```

### Batch Evaluation

```python
results = engine.assess_batch(
    findings=findings_list,
    confidence_results=confidence_map,
    default_context=shared_context,
)
```

---

## 9. Verification & Test Suite

The test suite covers:
- Intrinsic Severity: 13 unit tests (`test_severity.py`)
- Quantum Urgency & QER: 9 unit tests (`test_quantum.py`)
- Contextual Priority & Renormalization: 8 unit tests (`test_contextual.py`)
- 4×4 Decision Matrix (16 cells + unknown): 5 unit tests (`test_decision.py`)
- Unknown & Uncertainty Handling: 6 unit tests (`test_unknown.py`)
- 9-Part Deterministic Explanation: 3 unit tests (`test_explanation.py`)
- Pipeline Orchestration & DIP Strategy Injection: 4 unit tests (`test_pipeline.py`)
- Golden Test Vectors (Spec Section 18 Replicas): 6 unit tests (`test_golden_vectors.py`)
- Top-Level Integration: 2 integration tests (`test_risk_engine.py`)

Run the complete test suite:
```bash
.venv/bin/pytest -v
```
All 160 tests pass in under 1 second.

---

## 10. Formalized Alignment: `cryptographic_severity = UNKNOWN`

> [!NOTE]
> **Formalized Specification Rule (ECDAT_RISK_V1)**:  
> The handling of `cryptographic_severity = UNKNOWN` when synthesizing `overall_risk_classification` has been formally incorporated into [`docs/risk_model_specification.md`](file:///home/medhachalla/ecdat/docs/risk_model_specification.md) §13.4 and [`docs/contracts/risk_contract.md`](file:///home/medhachalla/ecdat/docs/contracts/risk_contract.md) §7.4.  
> The provisional contextual priority mapping is the authorized behavior for ECDAT V1.

### 10.1 The Model Alignment
1. **The Specification Alignment**: In [`docs/risk_model_specification.md`](file:///home/medhachalla/ecdat/docs/risk_model_specification.md) §13.4, when Intrinsic Cryptographic Severity is `UNKNOWN`, the Risk Engine uses Contextual Priority as the provisional overall risk indicator.
2. **The Contract Baseline**: In [`analysis/intelligence/contracts/risk_contract.py`](file:///home/medhachalla/ecdat/analysis/intelligence/contracts/risk_contract.py):
   - `CryptographicSeverity` allows `UNKNOWN`.
   - `OverallRisk` allows strictly `{"LOW", "MEDIUM", "HIGH", "CRITICAL"}` (no `UNKNOWN` overall risk exists in the contract).
3. **Semantic Invariant**: `UNKNOWN` is **never** treated as `LOW` severity. Intrinsic severity is uncharacterized; provisional risk reflects observable operational context, while epistemic uncertainty is explicitly preserved via `assessment_state = UNCERTAIN` and `unknown_factors = ("algorithm_policy", ...)`.

### 10.2 Implementation Mapping
The implementation in [`analysis/intelligence/risk/decision.py`](file:///home/medhachalla/ecdat/analysis/intelligence/risk/decision.py) projects contextual priority onto overall risk:
```python
UNKNOWN_INTRINSIC_CONTEXT_MAPPING = {
    ContextualPriority.LOW.value: OverallRisk.LOW,
    ContextualPriority.MODERATE.value: OverallRisk.MEDIUM,
    ContextualPriority.HIGH.value: OverallRisk.HIGH,
    ContextualPriority.CRITICAL.value: OverallRisk.CRITICAL,
}
```

### 10.3 Code Paths and Tests
- **Code Path**:
  - Definition: `UNKNOWN_INTRINSIC_CONTEXT_MAPPING` in [`analysis/intelligence/risk/decision.py`](file:///home/medhachalla/ecdat/analysis/intelligence/risk/decision.py).
  - Execution: `DecisionEvaluator.evaluate()` branch for `sev_val == CryptographicSeverity.UNKNOWN.value` in [`analysis/intelligence/risk/decision.py`](file:///home/medhachalla/ecdat/analysis/intelligence/risk/decision.py).
- **Direct Test**:
  - [`analysis/intelligence/risk/tests/test_decision.py::TestDecisionEvaluator::test_05_unknown_intrinsic_severity_provisional`](file:///home/medhachalla/ecdat/analysis/intelligence/risk/tests/test_decision.py): Asserts this provisional mapping for all 4 context priority tiers per specification §13.4.
- **Related Test**:
  - [`analysis/intelligence/risk/tests/test_unknown.py::TestUnknownHandling::test_02_unknown_algorithm_yields_uncertain_and_tracks_algorithm_policy`](file:///home/medhachalla/ecdat/analysis/intelligence/risk/tests/test_unknown.py): Asserts that an unrecognized algorithm yields `cryptographic_severity = UNKNOWN`, tracks `"algorithm_policy"` in `unknown_factors`, and sets `assessment_state = UNCERTAIN`.


