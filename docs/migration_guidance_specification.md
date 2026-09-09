# ECDAT Migration Guidance V1 Specification

## 1. Purpose

Migration Guidance V1 converts an existing ECDAT cryptographic finding, evidential confidence, risk assessment, PQC recommendation, and available runtime context into deterministic, actionable, and human-readable engineering guidance.

The engine answers:

> Given what ECDAT knows about a cryptographic finding, what should an engineer investigate, prepare, migrate, validate, and verify next?

Migration Guidance is strictly downstream of Discovery, Evidence, Confidence, Risk, PQC, and Runtime. It provides advisory guidance only and does not perform automated cryptographic implementation, key generation, signing, encryption, source code modification, or production configuration changes.

## 2. Model Version

`ECDAT_MIGRATION_V1`

## 3. Architectural Position

```text
CryptoFinding
    ↓
EvidenceResult
    ↓
ConfidenceResult
    ↓
RiskAssessment
    ↓
PQCRecommendation
    ↓
MigrationGuidance
    ↓
Dashboard / Migration View
```

Runtime observations provide additional corroborating, shadow, runtime only, or mismatch context through a dedicated read-only adapter.

## 4. Core Principles

1. **Strict Downstream Consumption**: Migration Guidance consumes upstream intelligence and does not rediscover cryptography.
2. **Zero Recalculation of Risk**: Migration Guidance does not recalculate Risk or contextual priority scores.
3. **Zero Recalculation of Confidence**: Migration Guidance does not recalculate evidential confidence.
4. **Preservation of PQC Decisions**: Migration Guidance does not alter PQC recommendations, primary targets, or alternate candidates.
5. **Determinism**: Migration Guidance is completely deterministic. Identical inputs always produce identical guidance.
6. **No LLM in Core Decision Path**: All mappings, policies, and explanations are rule-driven and algorithmic.
7. **Explicit Ambiguity**: Ambiguity is surfaced (`MANUAL_REVIEW`) rather than silently guessed.
8. **Shadow Is Not Unused**: An unobserved finding (`SHADOW`) is never labeled as "unused".
9. **Confidence Orthogonality**: Confidence affects verification caution and manual review flags, never the underlying PQC target.
10. **Classical Separation**: Classical cryptographic weaknesses (MD5, SHA1, DES, TripleDES) are remediated classical issues, not PQC migrations.
11. **Advisory Boundary**: Guidance is advisory only. No automated source patching or key replacement is performed.
12. **Complete Explanation**: Every recommendation produces an eight-section deterministic justification ending with the mandatory advisory disclaimer.

## 5. Guidance Types

`DIRECT_PQC_MIGRATION`
Used when an unambiguous post-quantum migration target exists (e.g. RSA/ECDSA signature to ML-DSA).

`HYBRID_TRANSITION`
Used when transitional hybrid key establishment is advised (e.g. RSA/ECDH key establishment combining classical with ML-KEM).

`SYMMETRIC_KEY_REVIEW`
Used when symmetric key length requires review (e.g. AES < 256 bits or unspecified).

`CLASSICAL_REMEDIATION`
Used for classical weaknesses such as MD5, SHA1, DES, and TripleDES.

`MANUAL_REVIEW`
Used when available evidence, operational role, or primitive identity is ambiguous or incomplete (e.g. RSA key generation, unknown algorithm, unknown operation).

`NO_ACTION`
Used when no migration or remediation action is required by current standards (e.g. AES-256).

`UNSUPPORTED`
Used when the upstream PQC engine identifies an explicitly unsupported or structurally incompatible combination.

## 6. Contract

The canonical `MigrationGuidance` contract is an immutable, slotted dataclass containing:

1. `finding_id`: Identifier matching CryptoFinding.id.
2. `model_version`: Authoritative model version (`ECDAT_MIGRATION_V1`).
3. `current_algorithm`: Cryptographic algorithm from the finding.
4. `current_variant`: Key size or algorithm variant (if specified).
5. `current_operation`: Cryptographic operation performed.
6. `current_purpose`: Intended cryptographic purpose.
7. `current_location`: Source code location (`file:line`).
8. `guidance_type`: One of the 7 allowed GuidanceTypes.
9. `recommended_target`: Target algorithm name, or `None` if manual review, classical remediation, symmetric review, or no action.
10. `alternate_targets`: Tuple of alternate algorithm names (verbatim from PQCRecommendation, or `("ML-KEM", "ML-DSA")` for RSA key generation).
11. `migration_strategy`: Deployment strategy (`DIRECT_REPLACEMENT`, `HYBRID`, `NOT_APPLICABLE`).
12. `migration_priority`: Direct pass-through from `PQCRecommendation.migration_priority`.
13. `recommended_actions`: Sequence of concrete engineering steps.
14. `pre_migration_checks`: Sequence of prerequisite verification checks.
15. `compatibility_considerations`: Sequence of protocol and interoperability considerations.
16. `validation_steps`: Sequence of testing and verification criteria.
17. `runtime_status`: Adapted runtime context (`NOT_AVAILABLE`, `CORROBORATED`, `SHADOW`, `RUNTIME_ONLY`, `MISMATCH`, `UNKNOWN`).
18. `manual_review_required`: Strict boolean indicating whether human review is mandatory before implementation.
19. `confidence_score`: Float in [0.0, 1.0] from upstream Confidence.
20. `confidence_classification`: Qualitative confidence (`CONFIRMED`, `PROBABLE`, `POSSIBLE`, `UNKNOWN`).
21. `risk_assessment_state`: Assurance state from upstream Risk (`ASSESSED`, `UNCERTAIN`).
22. `unknown_factors`: Tuple of missing or unresolved factor names.
23. `policy_references`: Relevant standards citations (FIPS 203, FIPS 204, NIST SP 800-131A, etc.).
24. `explanation`: Structured 8-section deterministic explanation.

All collection fields are immutable tuples. Deterministic serialization to/from JSON is supported.

## 7. Migration Lifecycle

Migration Guidance organizes engineering recommendations across five stages:

### Understand
Identify algorithm, variant, operation, purpose, location, evidence, confidence, risk, PQC recommendation, and runtime context.

### Prepare
Identify APIs, libraries, protocols, certificates, keys, endpoints, dependencies, provider support, and interoperability constraints.

### Migrate
Describe the implementation direction without modifying source code or cryptographic material.

### Validate
Specify unit, integration, interoperability, repository rescanning, and runtime validation requirements.

### Verify
Confirm that the legacy usage is removed or intentionally retained, the target usage is verified, runtime behavior matches expectations, and ECDAT rescanning confirms compliance.

## 8. Policy Mapping Rules

### RSA SIGN / VERIFY
- Target: `ML-DSA`
- Guidance: `DIRECT_PQC_MIGRATION`
- Strategy: `DIRECT_REPLACEMENT`

### RSA ENCRYPT / DECRYPT
- Target: `ML-KEM`
- Guidance: `HYBRID_TRANSITION`
- Strategy: `HYBRID`

### RSA KEY GENERATION
- Guidance: `MANUAL_REVIEW`
- Target: `None`
- Alternates: `("ML-KEM", "ML-DSA")`
- Manual review required: `True`
- Reason: Key generation alone does not distinguish between digital signatures and key encapsulation/encryption.

### ECDSA SIGN / VERIFY
- Target: `ML-DSA`
- Guidance: `DIRECT_PQC_MIGRATION`
- Strategy: `DIRECT_REPLACEMENT`

### ECDSA KEY GENERATION
- Target: `ML-DSA`
- Guidance: `DIRECT_PQC_MIGRATION`
- Strategy: `DIRECT_REPLACEMENT`

### ECDH KEY AGREEMENT / KEY GENERATION
- Target: `ML-KEM`
- Guidance: `HYBRID_TRANSITION`
- Strategy: `HYBRID`

### AES 256
- Guidance: `NO_ACTION`
- Target: `None`
- Strategy: `NOT_APPLICABLE`

### AES below 256 bits or unspecified
- Guidance: `SYMMETRIC_KEY_REVIEW`
- Target: `None` (Does NOT automatically prescribe AES-256; instructs engineer to assess requirements)
- Strategy: `NOT_APPLICABLE`

### MD5, SHA1, DES, TripleDES
- Guidance: `CLASSICAL_REMEDIATION`
- Target: `None` (Does NOT automatically prescribe SHA-256 or AES-256; instructs engineer to determine appropriate replacement from context)
- Strategy: `NOT_APPLICABLE`

### Unknown Algorithm / Unknown Operation
- Guidance: `MANUAL_REVIEW`
- Target: `None`
- Manual review required: `True`

### Unsupported Combination
- Guidance: `UNSUPPORTED`
- Target: `None`
- Manual review required: `True`

## 9. Confidence Rules

1. Confidence is strictly read-only.
2. Confidence must never alter the `recommended_target` selected upstream.
3. For low confidence (`POSSIBLE`, `UNKNOWN`, or score < 0.6):
   - `manual_review_required = True`
   - Pre-migration checks instruct the engineer to manually verify the finding in source code before initiating implementation.
   - `unknown_factors` includes `"evidential_confidence"`.

## 10. Runtime Boundary and Rules

The Runtime layer is consumed read-only via `analysis/intelligence/migration/runtime_adapter.py`.

Upstream canonical outcomes map as follows:
- `CORROBORATED` → `RuntimeStatus.CORROBORATED`
  - Finding is observed active live.
  - Requires runtime validation as part of completion criteria.
- `STATIC_ONLY_UNVERIFIED` → `RuntimeStatus.SHADOW`
  - Finding was not observed during the observation window.
  - Never labeled as "unused".
  - Recommends investigating inactive, conditional, test, fallback, or unexercised paths.
- `RUNTIME_ONLY_UNMAPPED` → `RuntimeStatus.RUNTIME_ONLY`
  - Observed live with no matching static finding.
  - Requires manual investigation into generated code, external dependencies, or configuration.
- `NO_RUNTIME_COVERAGE` & `OUT_OF_RUNTIME_SCOPE` → `RuntimeStatus.NOT_AVAILABLE`
  - No runtime evidence exists.
- `MISMATCH` (when supplied directly by caller or drift context) → `RuntimeStatus.MISMATCH`
  - Configuration discrepancy requires investigation before migration is considered complete.
- `None` → `RuntimeStatus.NOT_AVAILABLE`
- Unknown inputs → `RuntimeStatus.UNKNOWN`

## 11. Migration Priority Pass-Through

Migration Guidance does NOT calculate migration priority. It passes through `PQCRecommendation.migration_priority` verbatim.

```text
Risk Engine
    ↓
RiskAssessment.overall_risk_classification
    ↓
PQC Decision Engine
    ↓
PQCRecommendation.migration_priority
    ↓
Migration Guidance
    ↓
MigrationGuidance.migration_priority
```

## 12. Explanation Structure

Every Migration Guidance result generates an 8-section deterministic explanation:

1. **Finding Summary**: Algorithm, variant, operation, purpose, location, finding ID.
2. **Current Cryptographic Role**: Role description or ambiguity note.
3. **Risk and Migration Priority Context**: Pass-through priority, risk state, confidence classification.
4. **Recommended Target**: Primary target, alternates, or explanation of review requirements.
5. **Reason for Guidance**: Rationale grounded in post-quantum, classical, or symmetric principles.
6. **Required Engineering Actions**: Concrete steps including pre-checks and runtime cautions.
7. **Validation and Completion Criteria**: Testing and validation requirements.
8. **Unknowns and Manual Review**: Review requirements and missing factor disclosures.

Every explanation concludes with the mandatory advisory disclaimer:

> ECDAT provides advisory migration guidance only and does not perform cryptographic implementation, key generation, signing, encryption, source modification, or production configuration changes.

## 13. Golden Cases

The implementation satisfies at minimum the 20 approved golden cases:

- **MG001**: RSA SIGN HIGH → `ML-DSA`, `DIRECT_PQC_MIGRATION`, priority HIGH
- **MG002**: RSA SIGN LOW → `ML-DSA`, `DIRECT_PQC_MIGRATION`, priority LOW
- **MG003**: RSA VERIFY HIGH → `ML-DSA`, `DIRECT_PQC_MIGRATION`, priority HIGH
- **MG004**: RSA ENCRYPT HIGH → `ML-KEM`, `HYBRID_TRANSITION`, priority HIGH
- **MG005**: RSA DECRYPT MEDIUM → `ML-KEM`, `HYBRID_TRANSITION`, priority MEDIUM
- **MG006**: RSA KEY GENERATION → `MANUAL_REVIEW`, target `None`, alternates `("ML-KEM", "ML-DSA")`
- **MG007**: ECDSA SIGN → `ML-DSA`, `DIRECT_PQC_MIGRATION`
- **MG008**: ECDSA VERIFY → `ML-DSA`, `DIRECT_PQC_MIGRATION`
- **MG009**: ECDSA KEY GENERATION → `ML-DSA`, `DIRECT_PQC_MIGRATION`
- **MG010**: ECDH KEY AGREEMENT → `ML-KEM`, `HYBRID_TRANSITION`
- **MG011**: ECDH KEY GENERATION → `ML-KEM`, `HYBRID_TRANSITION`
- **MG012**: AES 256 → `NO_ACTION`, target `None`
- **MG013**: AES 128 → `SYMMETRIC_KEY_REVIEW`, target `None`
- **MG014**: SHA1 → `CLASSICAL_REMEDIATION`, target `None`
- **MG015**: TripleDES → `CLASSICAL_REMEDIATION`, target `None`
- **MG016**: UNKNOWN ALGORITHM → `MANUAL_REVIEW`, target `None`
- **MG017**: UNKNOWN OPERATION → `MANUAL_REVIEW`, target `None`
- **MG018**: RSA SIGN + LOW CONFIDENCE + RUNTIME CORROBORATED → `ML-DSA`, `manual_review_required = True`, `runtime_status = CORROBORATED`, runtime validation required
- **MG019**: RSA SIGN + SHADOW → `ML-DSA`, `runtime_status = SHADOW`, verify actual invocation before implementation
- **MG020**: RSA RUNTIME ONLY → `MANUAL_REVIEW`, `runtime_status = RUNTIME_ONLY`, `manual_review_required = True`

## 14. Non-Goals

Migration Guidance V1 explicitly does NOT:
1. Modify source code or emit code patches.
2. Generate pull requests.
3. Implement cryptographic primitives.
4. Generate or manage cryptographic keys.
5. Generate, install, or rotate X.509 certificates.
6. Modify production runtime configuration.
7. Estimate developer effort or financial migration cost.
8. Assign work or manage organizational ownership.
9. Optimize migration waves or dependency graphs.
10. Use an LLM in the core decision or explanation path.
11. Recalculate Risk, Confidence, or PQC priorities.

