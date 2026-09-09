# ECDAT PQC Decision Engine — Implementation Overview

**ECDAT — Enterprise Cryptographic Discovery & Analysis Tool (SIH 2026 PS 164)**

---

## Document Status (read this first)

This document explains **how the finalized PQC methodology is implemented in
the ECDAT codebase**. It is an implementation reference, not a new
methodology document — the methodology itself remains frozen in
[`docs/pqc_decision_engine_specification.md`](pqc_decision_engine_specification.md)
and is only referenced, never re-derived or reinterpreted, here.

The PQC Decision Engine is **implemented and verified**:

| Layer | Status |
| :--- | :--- |
| `PQCRecommendation` contract (`analysis/intelligence/contracts/pqc_contract.py`) | **Implemented** — 43 passing tests in `tests/test_pqc_contract.py` |
| PQC Decision Engine (`analysis/intelligence/pqc/`) | **Implemented** — 9 modules, described in Section 2 |
| Quantum vulnerability classification, operation-driven role mapping, decision matrix lookup, SLH-DSA threshold logic, migration-strategy selection, risk pass-through logic, explanation generation, pipeline orchestration | **Implemented and unit-tested** |
| Golden case execution (`tests/test_pqc_golden_cases.py`) | **Implemented** — all 18 cases in `docs/pqc_golden_test_cases.json` pass |
| Full ECDAT test suite | **309 tests passed, 115 subtests passed, 0 failures** (includes 151 PQC-specific tests: 43 contract + 108 engine/golden-case) |

Every section below describes code that actually exists and is covered by
executable tests, cross-referenced to the finalized methodology sections it
implements. No methodology rule, contract field, or golden case expectation
was changed to make the implementation pass.

---

## Positioning

ECDAT does not merely identify quantum-vulnerable algorithms. The PQC
Decision Engine converts an already-assessed cryptographic finding and its
`RiskAssessment` into a deterministic, explainable PQC migration
recommendation.

The engine consumes upstream intelligence. It does not recompute:
- evidence
- confidence
- cryptographic risk (severity, quantum urgency, QER)
- business/contextual risk
- overall risk classification

Those responsibilities remain upstream, owned by Discovery, Evidence,
Confidence, and the Risk Engine (`ECDAT_RISK_V1`) respectively — confirmed
unmodified by this implementation (Section 24).

---

## 1. Overview

**What it does:** given a `CryptoFinding` and its `RiskAssessment`, decides
what post-quantum migration action ECDAT should recommend — a signature
replacement, a key-establishment replacement, a symmetric key-length
review, "no action needed," or an explicit unknown/unsupported/ambiguous
state — and explains that decision deterministically.

**Why it exists:** NIST has standardized PQC replacement mechanisms (FIPS
203/204/205), but selecting the *correct* one requires knowing what a
cryptographic finding is actually *for* (signing vs. key establishment), not
just its algorithm name (`docs/pqc_decision_engine_specification.md` §4,
Principle 1).

**Where it sits:**

```mermaid
flowchart TD
    A[Discovery] --> B[Evidence]
    B --> C[Confidence]
    C --> D[Risk Engine<br/>ECDAT_RISK_V1]
    D -->|RiskAssessment| E[PQC Decision Engine<br/>ECDAT_PQC_V1]
    F[CryptoFinding] -.->|read-only| E
    E -->|PQCRecommendation| G[Migration Intelligence]
    G --> H[CBOM / Dashboard]

    style G fill:#f5f5f5,stroke:#999,stroke-dasharray: 5 5
    style H fill:#f5f5f5,stroke:#999,stroke-dasharray: 5 5
```

*(The PQC Decision Engine, shown solid, is implemented. Migration
Intelligence and CBOM/Dashboard, dashed, remain entirely future work — not
started, and explicitly out of scope for this implementation per Section
24.)*

**What it consumes:** `CryptoFinding` and `RiskAssessment`, both read-only,
accessed via attribute lookup so a real dataclass instance or any
duck-typed equivalent works identically (`analysis/intelligence/pqc/strategies/operation_driven_mapping.py`).

**What it produces:** `PQCRecommendation` (`analysis/intelligence/contracts/pqc_contract.py`).

**What it deliberately does not do:** implement ML-KEM, ML-DSA, or SLH-DSA;
perform encryption, decryption, signing, or key generation; recompute
evidence, confidence, or risk; sequence or estimate migration work; use an
LLM. See Section 24.

---

## 2. Implementation Architecture

```
analysis/intelligence/contracts/
└── pqc_contract.py            -- PQCRecommendation, its 4 enums, PQC_MODEL_VERSION

analysis/intelligence/pqc/
├── __init__.py                 -- package exports (PQCEngine, strategy, config, contract re-exports)
├── base.py                     -- PQCMappingStrategy abstract interface
├── models.py                   -- internal containers: QuantumVulnerabilityResult, RoleMappingResult
├── configuration.py            -- PQCConfiguration: SLH-DSA threshold, migration-strategy defaults, AES adequacy bits
├── quantum_vulnerability.py    -- QuantumVulnerabilityClassifier (Section 6)
├── mapping.py                  -- decision-matrix orchestration, SLH-DSA overlay, risk pass-through (Sections 7-9, 14)
├── explanation.py              -- deterministic 10-part explanation builder (Section 17)
├── pipeline.py                 -- PQCEngine coordinator (recommend / recommend_batch)
├── policies/
│   ├── __init__.py
│   └── pqc_policy.py           -- the finalized decision matrix and reference citations, as data
└── strategies/
    ├── __init__.py
    └── operation_driven_mapping.py  -- OperationDrivenMappingStrategy: the concrete ECDAT_PQC_V1 pipeline
```

Every file above exists and is imported by at least one passing test. This
layout mirrors the Risk Engine's own package shape
(`analysis/intelligence/risk/`) for consistency: an abstract strategy
interface, internal models separate from the public contract, a declarative
policy module, and a thin pipeline coordinator.

---

## 3. Input Contract

The engine consumes exactly two upstream objects, both **read-only**.

### `CryptoFinding` (`analysis/normalization/findings.py`, Discovery-owned, frozen)

| Field consumed | Meaning |
| :--- | :--- |
| `algorithm` | Canonical algorithm name (e.g. `"RSA"`), drives quantum vulnerability lookup |
| `variant` | Key length/curve (e.g. `"2048"`), drives the AES key-length adequacy check |
| `operation` | `SIGN`\|`VERIFY`\|`ENCRYPT`\|`DECRYPT`\|`HASH`\|`KEY_AGREEMENT`\|`KEY_GENERATION`\|`UNKNOWN` — the central input to operation-driven role resolution |
| `file`, `id` | Echoed into the recommendation's traceability fields |

### `RiskAssessment` (`analysis/intelligence/contracts/risk_contract.py`, Risk Engine-owned, frozen `ECDAT_RISK_V1`)

| Field consumed | Meaning |
| :--- | :--- |
| `overall_risk_classification` | Passed through unmodified into `migration_priority` (`mapping.resolve_migration_priority`) |
| `assessment_state` | Passed through unmodified into `risk_assessment_state` |
| `confidence_score`, `confidence_classification` | Passed through unmodified, for transparency only |
| `finding_id` | Used as a fallback if `finding.id` is unavailable |

### Ownership boundary

`CryptoFinding` provides cryptographic *observation* information; `RiskAssessment`
provides the *already-calculated* risk result. `OperationDrivenMappingStrategy.recommend()`
reads both exclusively via `getattr` and never calls `setattr` or
`object.__setattr__` on either — verified by `tests/test_pqc_pipeline.py`
`test_07_crypto_finding_not_mutated` and `test_08_risk_assessment_not_mutated_and_remains_frozen`,
which compare each object's field values before and after a `recommend()`
call and additionally confirm `RiskAssessment` still rejects direct
mutation (`FrozenInstanceError`).

---

## 4. Output Contract

`PQCRecommendation` (`analysis/intelligence/contracts/pqc_contract.py`) is
immutable (`frozen=True`) and fully tested. Full field reference, with each
field's actual source in the implementation:

| Field | Derived or pass-through? | Implementation source |
| :--- | :--- | :--- |
| `finding_id` | Pass-through | `strategies/operation_driven_mapping.py`: `finding.id` or `risk_assessment.finding_id` |
| `model_version` | Fixed constant | `PQC_MODEL_VERSION = "ECDAT_PQC_V1"`, validated by the contract's `__post_init__` |
| `input_algorithm` | Pass-through | Echo of `finding.algorithm` |
| `input_variant` | Pass-through | Echo of `finding.variant`, or `None` |
| `input_operation` | Pass-through | Echo of `finding.operation` (uppercased) |
| `quantum_vulnerability_status` | **Derived** | `quantum_vulnerability.py` / `policies/pqc_policy.classify_quantum_vulnerability_status()` |
| `recommended_action` | **Derived** | `mapping.resolve_base_action()` → `policies/pqc_policy.OPERATION_ROLE_MATRIX` |
| `primary_candidate` | **Derived** | Same matrix lookup |
| `alternate_candidates` | **Derived** | Matrix lookup, then `mapping.apply_slh_dsa_overlay()` for signature migrations |
| `migration_strategy` | **Derived** | Matrix lookup (`PURE_PQC` / `HYBRID_TRANSITIONAL` / `NOT_APPLICABLE`) |
| `migration_priority` | **Derived, but a literal pass-through** | `mapping.resolve_migration_priority()` — copies `RiskAssessment.overall_risk_classification` verbatim, or returns `NOT_APPLICABLE` |
| `risk_assessment_state` | Pass-through | Echo of `risk_assessment.assessment_state` |
| `confidence_score` | Pass-through | Echo of `risk_assessment.confidence_score` |
| `confidence_classification` | Pass-through | Echo of `risk_assessment.confidence_classification` |
| `requires_manual_review` | **Derived** | Set exhaustively per matrix row / classification branch in `mapping.py` |
| `policy_references` | **Derived** | Citation tuples defined in `policies/pqc_policy.py` |
| `unknown_factors` | **Derived** | Set per action in `mapping.py` (e.g. `("input_algorithm",)` for `UNKNOWN_ALGORITHM`) |
| `explanation` | **Derived** | `explanation.build_explanation()`, the 10-part deterministic narrative |

`RiskAssessmentState` and `ConfidenceClassification` are reused directly
from `risk_contract.py`/`evidence_contract.py` — confirmed unmodified
(Section 24).

---

## 5. Decision Pipeline

Implemented exactly in `OperationDrivenMappingStrategy.recommend()`
(`analysis/intelligence/pqc/strategies/operation_driven_mapping.py`):

```mermaid
flowchart TD
    A[Input validation] --> B[Algorithm normalization]
    B --> C[Quantum vulnerability classification]
    C --> D[Operation interpretation<br/>+ compatibility validation<br/>+ decision matrix lookup]
    D --> E[Candidate selection<br/>incl. SLH-DSA overlay]
    E --> F[Migration strategy selection]
    F --> G[Risk priority pass-through]
    G --> H[Confidence echo]
    H --> I[Manual review determination]
    I --> J[Explanation generation]
    J --> K[Construct immutable PQCRecommendation]
```

Steps D (operation interpretation and compatibility validation) are a
single implementation step: `mapping.resolve_base_action()` dispatches on
quantum vulnerability status and, for quantum-vulnerable algorithms,
`policies.pqc_policy.resolve_role_mapping()` looks up the
`(algorithm, operation)` pair in `OPERATION_ROLE_MATRIX`, which resolves the
role, `UNSUPPORTED_COMBINATION`, and `UNKNOWN_OPERATION` states in one pass.
No steps beyond this sequence exist in the implementation.

---

## 6. Quantum Vulnerability Classification

Implemented in `analysis/intelligence/pqc/quantum_vulnerability.py` and
`analysis/intelligence/pqc/policies/pqc_policy.py`
(`classify_quantum_vulnerability_status`), tested exhaustively in
`tests/test_pqc_quantum_vulnerability.py` (15 tests, including a test that
every algorithm in Discovery's `CANONICAL_ALGORITHMS` set resolves to a real
classification, never `UNKNOWN`):

| Category | Algorithms (as implemented) | Status returned |
| :--- | :--- | :--- |
| Shor-relevant vulnerability | `RSA`, `ECDSA`, `ECDH`, `DH` (forward-compat) | `QUANTUM_VULNERABLE` |
| Grover-related, not broken | `AES`, `SHA256` | `NOT_QUANTUM_VULNERABLE` |
| Classical weakness only | `MD5`, `SHA1`, `DES`, `TripleDES` | `CLASSICAL_WEAKNESS_ONLY` |
| Unrecognized | anything else | `UNKNOWN` |

The critical rule (spec §4 Principle 4, §11) — **not every cryptographic
weakness is a PQC migration requirement** — is enforced structurally:
`mapping.resolve_base_action()` routes `CLASSICAL_WEAKNESS_ONLY` algorithms
straight to `NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY` and never lets them
reach the candidate-selection code path at all (verified by
`tests/test_pqc_mapping.py::TestHashAndLegacySymmetricDispatch`).

---

## 7. Operation-Driven Decision Logic

Implemented via `policies/pqc_policy.OPERATION_ROLE_MATRIX`, a
`Dict[str, Dict[str, RoleMappingResult]]` keyed by algorithm then operation
— data, not a conditional chain (Section 8 details the representation).
Operations handled, exactly matching Discovery's frozen
`CANONICAL_OPERATIONS` set (`analysis/normalization/findings.py`): `SIGN`,
`VERIFY`, `ENCRYPT`, `DECRYPT`, `HASH`, `KEY_AGREEMENT`, `KEY_GENERATION`,
`UNKNOWN`.

`tests/test_pqc_role_mapping.py::test_15_matrix_exhaustiveness_no_silent_fallthrough`
asserts every one of the 8 operations resolves to a real action for every
one of the 4 quantum-vulnerable algorithm families (32 cells), with no
combination falling through to a default.

---

## 8. Decision Matrix Implementation

The finalized matrix (spec §9) is represented as **declarative data**:
`OPERATION_ROLE_MATRIX: Dict[str, Dict[str, RoleMappingResult]]` in
`policies/pqc_policy.py`, built from small factory functions
(`_signature_rule`, `_key_establishment_rule`, `_role_ambiguous_rule`,
`_unsupported_combination_rule`, `_unknown_operation_rule`) rather than
nested `if`/`elif` chains — mirroring exactly how the Risk Engine
represents its own 4×4 matrix as an explicit
`Dict[Tuple[str, str], OverallRisk]` in `analysis/intelligence/risk/decision.py`.

Representative rows, as actually implemented and verified against
`docs/pqc_golden_test_cases.json`:

| Algorithm | Operation | Recommended action | Primary candidate | Policy references |
| :--- | :--- | :--- | :--- | :--- |
| RSA | SIGN / VERIFY | `MIGRATE_TO_SIGNATURE_PQC` | ML-DSA | FIPS 204, FIPS 186-5, NIST IR 8547 |
| RSA | ENCRYPT / DECRYPT / KEY_AGREEMENT | `MIGRATE_TO_KEY_ESTABLISHMENT_PQC` | ML-KEM | FIPS 203, NIST SP 800-56B Rev. 2, NIST IR 8547 |
| RSA | KEY_GENERATION | `ROLE_AMBIGUOUS_MULTIPLE_CANDIDATES` | *(none)* | FIPS 203, FIPS 204, NIST IR 8547 |
| ECDSA | SIGN / VERIFY / KEY_GENERATION | `MIGRATE_TO_SIGNATURE_PQC` | ML-DSA | FIPS 204, NIST IR 8547 |
| ECDH | KEY_AGREEMENT | `MIGRATE_TO_KEY_ESTABLISHMENT_PQC` | ML-KEM | FIPS 203, NIST IR 8547 |
| AES (variant ≥ 256) | any | `NO_PQC_MIGRATION_REQUIRED` | *(none)* | NIST PQC FAQ |
| AES (variant < 256 / unspecified) | any | `SYMMETRIC_KEY_LENGTH_REVIEW` | *(none)* | NIST PQC FAQ |
| SHA256 | HASH | `NO_PQC_MIGRATION_REQUIRED` | *(none)* | NIST PQC FAQ |
| SHA1 / MD5 / TripleDES | any | `NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY` | *(none)* | NIST SP 800-131A Rev. 2 |
| DES | any | `NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY` | *(none)* | *(none — see Section 18)* |
| *(unrecognized string)* | any | `UNKNOWN_ALGORITHM` | *(none)* | *(none)* |
| *(recognized algorithm)* | UNKNOWN | `UNKNOWN_OPERATION` | *(none)* | *(none)* |
| ECDH / ECDSA | structurally impossible pairing (e.g. ECDH+SIGN, ECDSA+ENCRYPT) | `UNSUPPORTED_COMBINATION` | *(none)* | *(none)* |

**Implementation completion beyond the spec's explicit rows:** the spec's
Section 9 table does not enumerate a `HASH` row for RSA/ECDSA/ECDH/DH (none
of these algorithms hash). To satisfy matrix exhaustiveness with no silent
fallthrough (a requirement of this implementation task), `RSA+HASH`,
`ECDSA+HASH`, `ECDH+HASH`, and `DH+HASH` are resolved to
`UNSUPPORTED_COMBINATION` — a direct, non-inventive application of the same
principle the spec already uses for e.g. `ECDH+SIGN` (spec §8.5), not a new
decision rule.

---

## 9. Role Ambiguity

Implemented exactly per spec §8.3 / §9 rows 4, 7, 12:

- **RSA + KEY_GENERATION → role-ambiguous.** `_role_ambiguous_rule()` in
  `policies/pqc_policy.py` returns `recommended_action="ROLE_AMBIGUOUS_MULTIPLE_CANDIDATES"`,
  `primary_candidate=None`, `alternate_candidates=("ML-KEM", "ML-DSA")`,
  `requires_manual_review=True`. Verified by golden case `pqc_gc_013` and
  `tests/test_pqc_role_mapping.py::test_03_rsa_key_generation_is_role_ambiguous`.
- **ECDSA + KEY_GENERATION → unambiguous.** Resolves directly to
  `MIGRATE_TO_SIGNATURE_PQC` / `ML-DSA`. Verified by golden case
  `pqc_gc_014` and `test_06_ecdsa_sign_verify_key_generation_are_signature_migration`.
- **ECDH + KEY_GENERATION → unambiguous.** Resolves directly to
  `MIGRATE_TO_KEY_ESTABLISHMENT_PQC` / `ML-KEM`. Verified by
  `test_09_ecdh_key_agreement_encrypt_decrypt_keygen_are_key_establishment`.

`test_pqc_role_mapping.py` deliberately places the RSA (ambiguous) and
ECDSA (unambiguous) cases on the same `KEY_GENERATION` operation string to
demonstrate the implementation's algorithm-*and*-operation-aware reasoning,
not operation-alone reasoning.

---

## 10. Unknown and Unsupported States

All four states are implemented as **distinct, never-conflated** action
values, each with its own factory function in `policies/pqc_policy.py`:

| State | Implementation | `requires_manual_review` |
| :--- | :--- | :--- |
| `UNKNOWN_ALGORITHM` | `mapping.resolve_base_action()`, `status == "UNKNOWN"` branch | `True`, `unknown_factors=("input_algorithm",)` |
| `UNKNOWN_OPERATION` | `_unknown_operation_rule()`, matrix miss / literal `"UNKNOWN"` operation | `True`, `unknown_factors=("input_operation",)` |
| `ROLE_AMBIGUOUS_MULTIPLE_CANDIDATES` | `_role_ambiguous_rule()` | `True`, `unknown_factors=("cryptographic_role",)` |
| `UNSUPPORTED_COMBINATION` | `_unsupported_combination_rule()` | `True`, `unknown_factors=()` |

`requires_manual_review` is computed centrally (never guessed, never a
generic error flag) and is `True` for exactly these four action values,
`False` for all others — verified by
`tests/test_pqc_role_mapping.py`, `tests/test_pqc_mapping.py`, and all 18
golden cases (each case's `requires_manual_review` expectation matches
exactly).

An unrecognized operation string (outside `CANONICAL_OPERATIONS`) is treated
identically to the `"UNKNOWN"` sentinel by `resolve_role_mapping()`'s
dictionary lookup default — never guessed
(`test_16_unrecognized_operation_string_never_guessed`).

---

## 11. PQC Candidate Selection

`primary_candidate` and `alternate_candidates` are plain strings
(`ML-KEM`, `ML-DSA`, `SLH-DSA` constants defined once in
`policies/pqc_policy.py`), not validated against a fixed list by the
contract itself (`docs/contracts/pqc_contract.md` §6.2) — the Decision
Engine recommends mechanism *names*; it implements none of them.

Selection, as implemented:
- Signature role (`SIGN`/`VERIFY`, or unambiguous `KEY_GENERATION`) →
  primary candidate `ML-DSA`.
- Key-establishment role (`KEY_AGREEMENT`, `ENCRYPT`/`DECRYPT` on RSA, or
  unambiguous `KEY_GENERATION`) → primary candidate `ML-KEM`.
- Role-ambiguous (RSA + `KEY_GENERATION`) → no primary candidate; both
  `ML-KEM` and `ML-DSA` returned as alternates.

---

## 12. SLH-DSA Alternate Logic

Implemented in `mapping.apply_slh_dsa_overlay()`, driven by
`PQCConfiguration.should_surface_slh_dsa_alternate()`
(`analysis/intelligence/pqc/configuration.py`):

```python
DEFAULT_SLH_DSA_ALTERNATE_PRIORITIES = frozenset({"HIGH", "CRITICAL"})
```

The overlay applies **only** when `recommended_action == "MIGRATE_TO_SIGNATURE_PQC"`
and `migration_priority` is `HIGH` or `CRITICAL`; `ML-DSA` remains the
primary candidate in every case — the overlay only ever changes
`alternate_candidates`, never `primary_candidate` or `recommended_action`.
Verified in both directions:
- `tests/test_pqc_mapping.py::TestSLHDSAAlternateThreshold` (unit-level, all
  four priority tiers plus a no-op check for non-signature actions).
- Golden cases `pqc_gc_001` (HIGH → SLH-DSA added), `pqc_gc_002` (LOW → not
  added), `pqc_gc_005` (CRITICAL → added).

The threshold value itself lives in exactly one place
(`configuration.py`), per the requirement not to bury it across multiple
files.

---

## 13. Migration Strategy

Implemented as constants in `configuration.py`
(`DEFAULT_SIGNATURE_MIGRATION_STRATEGY = "PURE_PQC"`,
`DEFAULT_KEY_ESTABLISHMENT_MIGRATION_STRATEGY = "HYBRID_TRANSITIONAL"`),
applied per-row in `policies/pqc_policy.py`'s `_signature_rule()` and
`_key_establishment_rule()` factories. Every other action resolves to
`migration_strategy = "NOT_APPLICABLE"`. No additional strategy value
exists anywhere in the implementation.

---

## 14. Risk Integration

Implemented in `mapping.resolve_migration_priority()` — this is the most
important boundary in the implementation, and it is enforced by a single,
narrow function rather than scattered logic:

```python
_NO_PRIORITY_ACTIONS = frozenset({
    "NO_PQC_MIGRATION_REQUIRED",
    "SYMMETRIC_KEY_LENGTH_REVIEW",
    "NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY",
})

def resolve_migration_priority(recommended_action, overall_risk_classification):
    if recommended_action in _NO_PRIORITY_ACTIONS:
        return "NOT_APPLICABLE"
    return str(overall_risk_classification).strip().upper()  # validated
```

`overall_risk_classification` is never recomputed, weighted, or combined
with confidence — it is copied verbatim for every action *except* the three
above. This includes `ROLE_AMBIGUOUS_MULTIPLE_CANDIDATES`,
`UNKNOWN_ALGORITHM`, `UNKNOWN_OPERATION`, and `UNSUPPORTED_COMBINATION` —
these still carry a real, worth-reporting underlying risk classification
even though the PQC-specific recommendation itself is unresolved (verified
exactly against golden cases `pqc_gc_013`, `pqc_gc_015`, `pqc_gc_016`,
`pqc_gc_017`, and unit-tested explicitly in
`tests/test_pqc_mapping.py::TestRiskPriorityPassThrough::test_23_unknown_and_unsupported_states_still_pass_through_risk`).
This precision — that "PQC applicability is unresolved" is a different
condition from "PQC migration is definitively not required" — is the golden
JSON's exact, verified behavior; it is documented here in full because it
is easy to state more coarsely (and was stated more coarsely in this
project's implementation task prompt) than the frozen ground truth actually
requires.

`RiskAssessment.overall_risk_classification` and `PQCRecommendation` are
never mutated in the process — `resolve_migration_priority()` takes and
returns plain strings only.

---

## 15. Confidence Integration

`confidence_score` and `confidence_classification` are read once from
`risk_assessment` in `OperationDrivenMappingStrategy.recommend()` and
threaded through unchanged into the output `PQCRecommendation` and into
`explanation.build_explanation()`'s confidence-context sentence. No
confidence value is read anywhere inside `mapping.py` or
`policies/pqc_policy.py` — confidence physically cannot influence
`recommended_action`, `primary_candidate`, `migration_strategy`, or
`migration_priority`, because those modules never receive it as an
argument.

Verified by `tests/test_pqc_pipeline.py::test_03_confidence_orthogonality`:
an identical `RSA SIGN` finding evaluated at `confidence_score=0.95` vs.
`confidence_score=0.20` produces identical `recommended_action`,
`primary_candidate`, `alternate_candidates`, `migration_strategy`, and
`migration_priority` — only the echoed confidence fields differ.

---

## 16. Uncertain Risk Assessment

`risk_assessment.assessment_state` is echoed unmodified into
`risk_assessment_state` regardless of its value; the mapping pipeline never
branches on it. Verified by golden case `pqc_gc_018` (RSA SIGN with
`assessment_state = "UNCERTAIN"` still produces a full
`MIGRATE_TO_SIGNATURE_PQC` recommendation with `requires_manual_review = False`)
and `tests/test_pqc_pipeline.py::test_06_uncertain_risk_state_preserved_not_suppressed`.
`requires_manual_review` stays governed solely by algorithm/operation
resolution (Section 10) — risk-context uncertainty and PQC-mapping
ambiguity are deliberately never conflated.

---

## 17. Explanation Generation

Implemented in `analysis/intelligence/pqc/explanation.py`,
`build_explanation()` — pure string formatting, no LLM, no randomness, no
external state. Verified deterministic by
`tests/test_pqc_explanation.py::test_01_deterministic_repeatable_output`
(identical inputs called twice produce byte-identical output). All ten
required components (spec §14) are implemented as ordered sections in the
function body and individually asserted present by
`tests/test_pqc_explanation.py` (12 tests): finding summary, quantum
vulnerability rationale, operation-based reasoning, recommended mechanism(s),
migration strategy, migration priority (explicitly attributed to "the Risk
Engine's overall risk classification" in the generated text), confidence
context, unknown-factor disclosures, manual-review disclosure when
applicable, and the recommendation-only disclaimer (present in every
generated explanation, including all classical-weakness and no-migration
cases, per `test_11_recommendation_only_disclaimer_always_present`).

---

## 18. Policy References

Implemented as constants in `policies/pqc_policy.py`, attached per matrix
row/branch — never every reference on every recommendation:

| Category | Constant | References |
| :--- | :--- | :--- |
| RSA signature | `SIGNATURE_REFS_RSA` | FIPS 204, FIPS 186-5, NIST IR 8547 |
| ECDSA signature | `SIGNATURE_REFS_ECDSA` | FIPS 204, NIST IR 8547 |
| RSA key establishment | `KEY_ESTABLISHMENT_REFS_RSA` | FIPS 203, NIST SP 800-56B Rev. 2, NIST IR 8547 |
| ECDH / DH key establishment | `KEY_ESTABLISHMENT_REFS_ECDH` / `_DH` | FIPS 203, NIST IR 8547 |
| RSA role-ambiguous | `ROLE_AMBIGUOUS_REFS_RSA` | FIPS 203, FIPS 204, NIST IR 8547 |
| AES / SHA-256 | `NOT_QUANTUM_VULNERABLE_POLICY_REFERENCES` | NIST PQC FAQ |
| MD5 / SHA-1 / TripleDES | `CLASSICAL_WEAKNESS_POLICY_REFERENCES` | NIST SP 800-131A Rev. 2 |
| DES | `CLASSICAL_WEAKNESS_POLICY_REFERENCES["DES"]` | *(intentionally empty — see Section 18 note below)* |
| Unknown / unsupported / ambiguous-operation states | — | *(empty tuple)* |

Every reference tuple is verified character-for-character against the
corresponding golden case's `policy_references` expectation. Notably, even
though `SLH-DSA` is surfaced as an alternate in `pqc_gc_001`/`pqc_gc_005`,
`policy_references` for those cases does **not** include FIPS 205 — this
matches the golden JSON exactly and was not altered to "complete" the
citation.

**Single DES citation gap (implementation-observed, not resolved here):**
single DES intentionally receives `policy_references = ()`, per golden case
`pqc_gc_012`'s own note that single DES is not explicitly enumerated in the
Risk Engine's V1 policy registry (`docs/risk_model_specification.md` §9.3).
This is a pre-existing Risk Engine documentation gap, not something this
implementation can or should resolve.

---

## 19. Golden Case Validation

`tests/test_pqc_golden_cases.py` loads
[`docs/pqc_golden_test_cases.json`](pqc_golden_test_cases.json) at import
time and dynamically generates one test method per case (named
`test_pqc_gc_NNN`), so a regression in any single case fails with that
case's exact ID and description rather than a generic failure. All 18 cases
plus a count-check test (`test_00_golden_case_file_loads_and_has_expected_count`,
asserting exactly 18 cases) pass — **19/19**.

Categories covered and confirmed passing: RSA signature (HIGH and LOW
priority, proving the SLH-DSA threshold both ways), RSA key establishment
(ENCRYPT), RSA key generation (role-ambiguous), ECDSA signature and key
generation, ECDH key agreement, AES 256 vs. 128, SHA256, SHA1, MD5,
TripleDES, DES, unknown algorithm, unknown operation, unsupported
combination, and an `UNCERTAIN` risk-assessment-state case. The 11 fields
listed in the golden case schema (`quantum_vulnerability_status` through
`policy_references`) are asserted for every case; the JSON file itself was
not modified.

---

## 20. Testing Strategy

| Test file | Focus | Count |
| :--- | :--- | :--- |
| `tests/test_pqc_contract.py` | Contract validation, immutability, serialization, enum reuse | 43 |
| `tests/test_pqc_quantum_vulnerability.py` | Quantum vulnerability classification, exhaustiveness over Discovery's canonical algorithms | 15 |
| `tests/test_pqc_role_mapping.py` | Operation-driven role resolution, matrix exhaustiveness (32 algorithm×operation cells) | 16 |
| `tests/test_pqc_mapping.py` | AES boundary, classical/hash dispatch, SLH-DSA threshold, risk pass-through rule | 25 |
| `tests/test_pqc_explanation.py` | Determinism, all 10 explanation components | 17 |
| `tests/test_pqc_pipeline.py` | Real-contract integration, confidence orthogonality, risk pass-through, immutability, DIP strategy replacement, invalid input, batch | 16 |
| `tests/test_pqc_golden_cases.py` | All 18 finalized golden cases + count check | 19 |

Total PQC-specific: **151 tests**, all passing. Combined with the
pre-existing 158 (Discovery/Evidence/Confidence/Risk) test suite (some of
which use `subTest`, hence the pytest report distinguishing "tests" from
"subtests"), the complete suite reports **309 tests passed, 115 subtests
passed, 0 failures** (`.venv/bin/python -m pytest -q`).

Every finalized decision rule in the methodology has at least one
executable test; the golden cases serve as the end-to-end regression anchor
and the unit tests serve as the exhaustiveness/boundary anchor.

---

## 21. Determinism

`OperationDrivenMappingStrategy.recommend()` contains no randomness, no
LLM call, no external I/O, and no mutable module-level state — every
lookup is a pure dictionary read from `policies/pqc_policy.py`'s
module-level constants. `PQCRecommendation` itself is a frozen dataclass
with deterministic `to_dict`/`to_json`. Verified directly by
`tests/test_pqc_explanation.py::test_01_deterministic_repeatable_output`
and indirectly by every golden case (each asserts an exact expected value,
which would be impossible to satisfy repeatably under non-deterministic
behavior).

---

## 22. Traceability

```mermaid
flowchart LR
    A[CryptoFinding] --> B[RiskAssessment]
    B --> C[PQC decision rule<br/>mapping.py]
    C --> D[PQC candidate<br/>policies/pqc_policy.py]
    D --> E[Migration strategy]
    E --> F[Policy references]
    F --> G[PQCRecommendation]
```

Every field on the output `PQCRecommendation` traces to either an explicit
policy-table row (`policies/pqc_policy.py`) or an unmodified upstream value
(`RiskAssessment`) — there is no opaque score anywhere in the chain. This
supports auditability, analyst review, and (once built) downstream
Migration Intelligence, CBOM, and dashboard consumption — none of which are
implemented here.

---

## 23. Manual Review

`requires_manual_review` (a strict `bool` on the contract) is `True` for
exactly four `recommended_action` values — `UNKNOWN_ALGORITHM`,
`UNKNOWN_OPERATION`, `UNSUPPORTED_COMBINATION`,
`ROLE_AMBIGUOUS_MULTIPLE_CANDIDATES` — and `False` for every other action,
computed once per row in `policies/pqc_policy.py`'s factory functions and
never set dynamically elsewhere. It is not a Python exception and not a log
line: it is a first-class field on the returned object that a caller reads
and acts on, confirmed by every relevant golden case and by
`tests/test_pqc_role_mapping.py`/`tests/test_pqc_mapping.py`.

---

## 24. Non-Goals — Confirmed

The implementation does **not**, anywhere in `analysis/intelligence/pqc/`
or `analysis/intelligence/contracts/pqc_contract.py`:
- implement ML-KEM, ML-DSA, or SLH-DSA (no cryptographic primitive code
  exists in this package)
- perform cryptographic migration or modify application code
- generate certificates
- recompute risk (no formula from `docs/risk_model_specification.md`
  appears anywhere in `analysis/intelligence/pqc/`)
- recompute confidence or perform evidence fusion
- decrypt or inspect runtime traffic
- use an LLM for core decision logic (`explanation.py` is pure string
  formatting)
- silently guess missing or ambiguous information (Sections 9-10)

**Confirmation that frozen upstream components were not modified:**
`git status` shows every file under `analysis/discovery/`,
`analysis/intelligence/evidence/`, `analysis/intelligence/confidence/`,
`analysis/intelligence/risk/`, `analysis/normalization/`,
`analysis/intelligence/contracts/evidence_contract.py`, and
`analysis/intelligence/contracts/risk_contract.py` as unchanged. The PQC
contract (`analysis/intelligence/contracts/pqc_contract.py`) and the golden
test cases (`docs/pqc_golden_test_cases.json`) are likewise unmodified from
their previously finalized versions — the engine was built to conform to
them, not the reverse.

---

## 25. Implementation Limitations

1. **Registry duplication vs. reuse remains unresolved.** `quantum_vulnerability.py`
   maintains its own algorithm classification table
   (`policies/pqc_policy.py`) rather than reusing the Risk Engine's internal
   `SeverityPolicyRegistry` (`analysis/intelligence/risk/policies/severity_policy.py`),
   which computes a similar `is_quantum_vulnerable` fact internally but does
   not expose it on the `RiskAssessment` output contract. This was flagged
   as an open coordination item in the methodology (§6.3, §18) and remains
   open — the two tables must be kept manually consistent if either is
   updated.
2. **Plain DH is implemented for forward compatibility only** and is not
   reachable through the real pipeline today, because Discovery's frozen
   `CANONICAL_ALGORITHMS` set does not emit `"DH"`. It is fully covered by
   unit tests (`tests/test_pqc_role_mapping.py`) that construct the string
   directly, but no end-to-end path from a real repository scan reaches it.
3. **Single DES's policy citation gap** (Section 18) is inherited from the
   Risk Engine's own registry and is not something this implementation
   resolves.
4. **`resolve_migration_priority`'s precision relative to this
   implementation task's own prose** (Section 14) — the golden JSON's exact
   rule (only three actions yield `NOT_APPLICABLE`; unknown/unsupported/
   ambiguous states still pass through risk) is more precise than the
   simplified English description given when this engine was commissioned.
   The implementation follows the frozen golden JSON, per the explicit
   instruction that golden cases are authoritative ground truth and must
   not be weakened to match a paraphrase.
5. **No batch-level partial-failure handling.** `PQCEngine.recommend_batch()`
   silently skips a finding with no matching `RiskAssessment` rather than
   raising or collecting an error list — adequate for current test coverage
   but worth revisiting if used against real, incomplete Risk output.

---

## 26. Future Extensions

Not implemented here, and explicitly out of scope for this task:
1. Resolving the shared cryptographic policy registry question (Section 25,
   item 1).
2. Already-migrated PQC detection (recognizing ML-KEM/ML-DSA/SLH-DSA already
   in source, once Discovery is extended to detect them — it does not
   today).
3. Organization-specific `PQCConfiguration` overrides surfaced through a
   real configuration-loading mechanism (the dataclass supports it; nothing
   currently constructs a non-default instance outside tests).
4. Reaching plain DH through an actual Discovery scan, once/if Discovery
   adds it.
5. Richer runtime evidence feeding into PQC decisions (no runtime evidence
   collector exists anywhere in ECDAT today).
6. Broader language support (a Discovery-owned decision, not a PQC Engine
   one).
7. Dependency-aware migration intelligence and migration sequencing (the
   future Migration Intelligence layer — not started).
8. CBOM integration (a future, separate serialization layer — not started).

---

## 27. Final Implementation Summary

The ECDAT PQC Decision Engine is a deterministic, policy-driven,
operation-aware recommendation engine, implemented in full under
`analysis/intelligence/pqc/` and verified by 151 passing PQC-specific tests
(including all 18 finalized golden cases) alongside the pre-existing
158-test suite, for **309 tests passed, 115 subtests passed, 0 failures**
across the complete ECDAT test suite.

The layered responsibility model holds end to end, confirmed by
implementation:

- **Evidence** determines what was observed.
- **Confidence** determines how strongly that observation is supported.
- **Risk** determines priority.
- **PQC** determines what migration action should be considered.
- **Migration Intelligence** (future, not started) will determine how the
  migration should be executed.

Each layer answers a distinct question and reads, but never rewrites, the
layer before it — verified here, not merely asserted.
