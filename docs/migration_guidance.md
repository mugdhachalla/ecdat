# ECDAT Migration Guidance V1 Specification

## 1. Purpose

Migration Guidance V1 converts an existing ECDAT cryptographic finding, evidential confidence, risk assessment, PQC recommendation, and available runtime context into deterministic and actionable engineering guidance.

The engine answers:

> Given what ECDAT knows about a cryptographic finding, what should an engineer investigate, prepare, migrate, validate, and verify next?

Migration Guidance is strictly downstream of Discovery, Evidence, Confidence, Risk, PQC, and Runtime.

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

Runtime observations may provide additional corroborating, shadow, runtime only, or mismatch context.

## 4. Core Principles

1. Migration Guidance consumes upstream intelligence and does not rediscover cryptography.
2. Migration Guidance does not recalculate Risk.
3. Migration Guidance does not recalculate Confidence.
4. Migration Guidance does not change a PQC recommendation.
5. Migration Guidance is deterministic.
6. Migration Guidance does not use an LLM in its core decision path.
7. Ambiguity must be exposed rather than silently resolved.
8. Unknown does not mean unused.
9. Confidence affects the caution and verification requirements of guidance, not the underlying PQC target.
10. Classical cryptographic weaknesses must not be incorrectly represented as PQC migrations.
11. Guidance is advisory and does not perform cryptographic implementation.
12. Every recommendation must explain why the guidance was generated.

## 5. Guidance Types

`DIRECT_PQC_MIGRATION`

Used when an unambiguous PQC migration target exists.

`HYBRID_TRANSITION`

Used when the PQC recommendation specifies transitional hybrid key establishment.

`SYMMETRIC_KEY_REVIEW`

Used when symmetric key length requires review.

`CLASSICAL_REMEDIATION`

Used for classical weaknesses such as MD5, SHA1, DES, and TripleDES.

`MANUAL_REVIEW`

Used when the available evidence or mapping is insufficient for a safe concrete migration path.

`NO_ACTION`

Used when no migration or remediation action is required by the current model.

`UNSUPPORTED`

Used when the upstream PQC engine identifies an explicitly unsupported combination.

## 6. Contract

MigrationGuidance contains:

```text
finding_id
model_version

current_algorithm
current_variant
current_operation
current_purpose
current_location

guidance_type

recommended_target
alternate_targets
migration_strategy
migration_priority

recommended_actions
pre_migration_checks
compatibility_considerations
validation_steps

runtime_status

manual_review_required

confidence_score
confidence_classification
risk_assessment_state

unknown_factors

policy_references

explanation
```

All collections are immutable tuples in the Python implementation.

The contract must support deterministic serialization to JSON.

## 7. Migration Lifecycle

Every migration guidance result is conceptually organized into five stages.

### Understand

Identify algorithm, variant, operation, location, purpose, evidence, confidence, risk, PQC recommendation, and runtime status.

### Prepare

Identify APIs, libraries, protocols, certificates, keys, endpoints, external dependencies, provider support, interoperability constraints, and configuration dependencies.

### Migrate

Describe the recommended implementation direction without modifying source code or cryptographic material.

### Validate

Specify unit, integration, interoperability, repository rescanning, and runtime validation requirements.

### Verify

Confirm that the old cryptographic usage is removed or intentionally retained, the new cryptographic usage is present where expected, runtime behavior matches the intended state, and the migration result is consistent with ECDAT observations.

## 8. PQC Mapping Rules

### RSA SIGN / VERIFY

Target: ML DSA

Guidance: DIRECT_PQC_MIGRATION

### RSA ENCRYPT / DECRYPT

Target: ML KEM

Guidance: HYBRID_TRANSITION

### RSA KEY GENERATION

Guidance: MANUAL_REVIEW

Reason: the cryptographic role cannot safely be inferred from key generation alone.

### ECDSA SIGN / VERIFY

Target: ML DSA

Guidance: DIRECT_PQC_MIGRATION

### ECDSA KEY GENERATION

Target: ML DSA

Guidance: DIRECT_PQC_MIGRATION

### ECDH KEY AGREEMENT

Target: ML KEM

Guidance: HYBRID_TRANSITION

### ECDH KEY GENERATION

Target: ML KEM

Guidance: HYBRID_TRANSITION

### AES 256

Guidance: NO_ACTION

### AES below 256 bits or unspecified

Guidance: SYMMETRIC_KEY_REVIEW

### SHA1

Guidance: CLASSICAL_REMEDIATION

### MD5

Guidance: CLASSICAL_REMEDIATION

### DES

Guidance: CLASSICAL_REMEDIATION

### TripleDES

Guidance: CLASSICAL_REMEDIATION

### Unknown algorithm

Guidance: MANUAL_REVIEW

### Unknown operation

Guidance: MANUAL_REVIEW

### Unsupported combination

Guidance: UNSUPPORTED or MANUAL_REVIEW depending on the upstream PQC recommendation.

## 9. Confidence Rules

Confidence is read only.

Confidence must never alter the PQC target selected upstream.

High confidence permits stronger migration readiness language.

Low or unknown confidence requires stronger verification and manual review language.

Example:

```text
RSA SIGN
Target: ML DSA
Confidence: UNKNOWN
```

must still retain:

```text
Target: ML DSA
```

but must require verification before implementation.

## 10. Runtime Rules

Runtime status may be:

```text
NOT_AVAILABLE
CORROBORATED
SHADOW
RUNTIME_ONLY
MISMATCH
UNKNOWN
```

### CORROBORATED

Treat the finding as an observed active migration target and require runtime validation during migration completion.

### SHADOW

Do not classify the finding as unused.

Require investigation of inactive, conditional, test, fallback, or unexercised code paths.

### RUNTIME_ONLY

Require manual investigation into generated code, dependencies, configuration, unsupported static surfaces, or other sources of the observed cryptography.

### MISMATCH

Require investigation before considering migration complete.

## 11. Manual Review

Manual review is required for:

1. Unknown algorithms.
2. Unknown operations.
3. Role ambiguity.
4. Unsupported combinations.
5. Low confidence where implementation action would otherwise be taken.
6. UNCERTAIN RiskAssessment state.
7. Runtime mismatch.
8. Runtime only findings.
9. Insufficient dependency or interoperability information.

Manual review does not necessarily remove an existing PQC target.

## 12. Recommended Actions

Actions should be deterministic and operation specific.

Typical actions include:

```text
Identify callers
Identify protocol dependencies
Identify endpoint dependencies
Identify certificate dependencies
Identify key storage dependencies
Check cryptographic provider support
Check interoperability requirements
Introduce or verify a crypto abstraction boundary
Implement target algorithm
Test compatibility
Run ECDAT rescan
Run runtime validation
Confirm old algorithm removal
Confirm fallback paths
Update cryptographic inventory
```

## 13. Explanation Structure

Every result must produce a deterministic explanation containing:

1. Finding summary.
2. Current cryptographic role.
3. Risk and migration priority context.
4. Recommended target.
5. Reason for the migration guidance.
6. Required engineering actions.
7. Validation and completion criteria.
8. Unknowns and manual review requirements.

The explanation must end with an advisory disclaimer stating that ECDAT does not perform the migration automatically.

## 14. Golden Cases

At minimum:

```text
MG001 RSA SIGN HIGH → ML DSA
MG002 RSA SIGN LOW → ML DSA
MG003 RSA VERIFY HIGH → ML DSA
MG004 RSA ENCRYPT HIGH → ML KEM hybrid
MG005 RSA DECRYPT MEDIUM → ML KEM hybrid
MG006 RSA KEY GENERATION → manual review
MG007 ECDSA SIGN → ML DSA
MG008 ECDSA VERIFY → ML DSA
MG009 ECDSA KEY GENERATION → ML DSA
MG010 ECDH KEY AGREEMENT → ML KEM hybrid
MG011 ECDH KEY GENERATION → ML KEM hybrid
MG012 AES 256 → no action
MG013 AES 128 → symmetric key review
MG014 SHA1 → classical remediation
MG015 TripleDES → classical remediation
MG016 unknown algorithm → manual review
MG017 unknown operation → manual review
MG018 RSA SIGN with low confidence and runtime corroboration
MG019 RSA SIGN with shadow runtime status
MG020 RSA runtime only
```

## 15. Test Requirements

The implementation must include:

1. Contract tests.
2. Golden case tests.
3. Complete PQC mapping coverage.
4. Confidence orthogonality tests.
5. Runtime status tests.
6. Unknown handling tests.
7. Manual review tests.
8. Explanation completeness tests.
9. Serialization round trip tests.
10. Determinism tests.
11. Immutability tests.
12. Pipeline integration tests.

The following invariants must be explicitly tested:

```text
RiskAssessment is never mutated.
CryptoFinding is never mutated.
PQCRecommendation is never mutated.
Risk is never recomputed.
Confidence is never recomputed.
PQC target is never changed.
Unknown is never silently converted to a known value.
Identical inputs always produce identical guidance.
```

## 16. File Architecture

```text
analysis/intelligence/migration/
    __init__.py
    base.py
    models.py
    guidance.py
    pipeline.py
    explanation.py

    policies/
        __init__.py
        signature.py
        key_establishment.py
        symmetric.py
        classical.py

    tests/
        __init__.py
        test_contract.py
        test_guidance.py
        test_confidence.py
        test_runtime.py
        test_explanation.py
        test_golden_cases.py
```

Documentation:

```text
docs/migration_guidance_specification.md
docs/contracts/migration_guidance_contract.md
```

## 17. Integration Boundary

The Migration Guidance pipeline consumes:

```text
CryptoFinding
ConfidenceResult
RiskAssessment
PQCRecommendation
Runtime status when available
```

It emits:

```text
MigrationGuidance
```

No upstream module is modified as part of the first implementation.

## 18. Explicit Non Goals

Migration Guidance V1 does not:

1. Modify source code.
2. Generate patches.
3. Generate pull requests.
4. Implement cryptographic algorithms.
5. Generate keys.
6. Generate certificates.
7. Modify certificates.
8. Change production configuration.
9. Estimate developer effort.
10. Estimate migration cost.
11. Assign work to engineers.
12. Determine organizational ownership.
13. Optimize migration waves.
14. Perform large scale migration sequencing.
15. Build dependency graphs.
16. Use an LLM in the core decision path.
17. Recalculate Risk.
18. Recalculate Confidence.
19. Override PQC recommendations.

## 19. Completion Criteria

Migration Guidance V1 is complete when:

```text
All contract tests pass.
All golden cases pass.
All existing project tests continue to pass.
No Risk files are modified.
No PQC files are modified.
No Discovery files are modified.
No Confidence files are modified.
No Runtime files are modified unless explicitly required
for read only integration.
The guidance output is deterministic.
The guidance is serializable.
The guidance can be generated from existing upstream contracts.
```
