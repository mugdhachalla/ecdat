# ECDAT

## Enterprise Cryptographic Discovery and Analysis Tool

### SIH 2026 | Problem Statement 164

ECDAT is an evidence driven cryptographic intelligence platform designed to help enterprises discover cryptographic usage, understand the evidence supporting each finding, evaluate confidence, assess cryptographic risk, and plan migration toward post quantum cryptography.

The central idea behind ECDAT is:

> Do not merely report that a cryptographic algorithm was found. Determine how strongly the available evidence supports that finding, explain why, identify uncertainty, and eventually connect the finding to risk and migration decisions.

ECDAT is being developed as a modular system so that each intelligence layer can evolve independently while sharing stable contracts.

---

# 1. Project Vision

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

# 2. Core Design Philosophy

ECDAT follows several important principles.

## 2.1 Evidence before intelligence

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

Only the first three intelligence layers are currently implemented:

```text
Discovery
    ↓
Evidence
    ↓
Confidence
```

Risk and subsequent layers are planned.

# 3. Current Project Status

## Implemented

The following components currently exist and are tested.

- ✓ Repository discovery
- ✓ Python static cryptographic analysis
- ✓ Java static cryptographic analysis
- ✓ JavaScript static cryptographic analysis
- ✓ Finding normalization
- ✓ Deterministic finding identifiers
- ✓ Evidence contract
- ✓ Source code evidence collection
- ✓ Configuration evidence collection
- ✓ Dependency capability evidence collection
- ✓ Evidence deduplication
- ✓ Evidence pipeline
- ✓ Confidence contract
- ✓ Replaceable confidence strategy architecture
- ✓ Dempster Shafer confidence fusion
- ✓ Evidence strength handling
- ✓ Source reliability handling
- ✓ Uncertainty representation
- ✓ Conflict measurement
- ✓ Confidence classification
- ✓ Deterministic confidence explanations
- ✓ Automated test suite
- ✓ Demo repository
- ✓ Ground truth validation

## Currently planned

- ○ Risk Engine
- ○ Cryptographic Knowledge Graph
- ○ PQC Decision Engine
- ○ Migration Intelligence
- ○ Runtime Observation
- ○ Shadow Detection
- ○ Cryptographic Drift Detection
- ○ CBOM generation
- ○ React dashboard
- ○ Executive posture view
- ○ Migration planner

These planned components should not be treated as implemented functionality.

# 4. Current Architecture

The current architecture is intentionally modular.

```text
                         ECDAT
                           │
                           ▼
                    Repository Input
                           │
                           ▼
                   Discovery Engine
                           │
                           ▼
                     CryptoFinding
                           │
                           ▼
                    Evidence Layer
                           │
                           ▼
                    EvidenceResult
                           │
                           ▼
                  Confidence Engine
                           │
                           ▼
                  ConfidenceResult
                           │
                           ▼
                      Risk Engine
                           │
                           ▼
                    PQC Decision
                           │
                           ▼
                 Migration Intelligence
                           │
                           ▼
                  Dashboard / Reports
```

The Risk Engine and everything after it are future layers.

# 5. Repository Structure

The current repository is organized as follows:

```text
ecdat/
│
├── analysis/
│   │
│   ├── normalization/
│   │   ├── __init__.py
│   │   ├── findings.py
│   │   └── id_generator.py
│   │
│   ├── discovery/
│   │   ├── __init__.py
│   │   ├── repository_scanner.py
│   │   │
│   │   └── scanners/
│   │       ├── __init__.py
│   │       ├── base.py
│   │       ├── python_scanner.py
│   │       ├── javascript_scanner.py
│   │       └── java_scanner.py
│   │
│   └── intelligence/
│       │
│       ├── __init__.py
│       │
│       ├── contracts/
│       │   ├── __init__.py
│       │   └── evidence_contract.py
│       │
│       ├── evidence/
│       │   ├── __init__.py
│       │   ├── evidence_pipeline.py
│       │   ├── fusion.py
│       │   │
│       │   └── collectors/
│       │       ├── __init__.py
│       │       ├── base.py
│       │       ├── source_code_collector.py
│       │       ├── configuration_collector.py
│       │       └── dependency_collector.py
│       │
│       └── confidence/
│           ├── __init__.py
│           ├── base.py
│           ├── models.py
│           ├── configuration.py
│           ├── classification.py
│           ├── explanation.py
│           ├── pipeline.py
│           │
│           └── strategies/
│               ├── __init__.py
│               └── dempster_shafer.py
│
├── backend/
│
├── data/
│
├── demo_repository/
│   ├── auth/
│   │   └── auth.py
│   ├── payments/
│   │   └── payments.py
│   ├── legacy/
│   │   └── legacy.py
│   ├── config/
│   │   └── security.conf
│   ├── ground_truth.json
│   ├── requirements.txt
│   └── validate_demo.py
│
├── docs/
│   ├── contracts/
│   │   └── evidence_confidence_contract.md
│   └── confidence_model.md
│
├── frontend/
│
├── runtime/
│
├── tests/
│   ├── test_contracts.py
│   ├── test_discovery.py
│   ├── test_evidence.py
│   └── test_confidence.py
│
├── .gitignore
│
└── README.md
```

Some directories are currently placeholders for future components.

# 6. Important Module Boundaries

The project is deliberately divided into layers.

## Discovery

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

# 7. Discovery Engine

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

# 8. Finding Normalization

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

# 9. Evidence Layer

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

# 10. Evidence Source Meaning

## SOURCE_CODE

Source code evidence represents direct static observation of cryptographic operations.

Example:
- RSA signing operation identified in `auth.py`

Current prototype strength:
- `STRONG`

## CONFIGURATION

Configuration evidence represents an actual configuration observation that corresponds to the finding.

Example:
- `security.conf` specifies an RSA related security setting

Current prototype strength:
- `MEDIUM`

Configuration evidence must represent something actually observed.

Missing configuration must never be interpreted as proof that cryptography is not being used.

## DEPENDENCY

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

# 11. Evidence Contract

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

# 12. EvidenceResult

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

# 13. Evidence Fusion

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

# 14. Confidence Engine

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

# 15. Confidence Is Not Risk

These concepts must remain separate.

For example:

### MD5

could have:
- Confidence: very high
- Risk: very high

because the system may have strong evidence that MD5 is genuinely used and MD5 may still represent significant cryptographic risk.

Similarly:

### AES 256

could have:
- Confidence: very high
- Risk: relatively low

Therefore:

> **Confidence ≠ Risk**

Confidence describes the strength of evidence.

Risk describes the security consequence.

# 16. Confidence Is Not Probability

The current Confidence Engine uses an evidence based score.

A confidence score such as:
- `0.88`

does not mean:

> There is an 88 percent probability that the finding is true.

It means that the Dempster Shafer model assigns:

$$ \text{Belief}(H) = 0.88 $$

under the configured evidence model.

The distinction is important because Dempster Shafer theory explicitly represents unresolved uncertainty.

# 17. Dempster Shafer Strategy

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

# 18. Confidence Strategy Architecture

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

# 19. Hypothesis Model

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

# 20. Evidence Strength

The current prototype uses these strength weights:

| Strength | Weight |
| :--- | :--- |
| STRONG | 0.85 |
| MEDIUM | 0.65 |
| WEAK | 0.25 |

These values are prototype calibration parameters.

They are not universal constants.

They should eventually be evaluated against labelled benchmark data.

# 21. Source Reliability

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

# 22. Intra Source Aggregation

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

# 23. Reliability Discounting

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

# 24. Dempster Combination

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

# 25. Belief, Plausibility and Uncertainty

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

# 26. Confidence Score

For the MVP:

$$ \text{confidence\_score} = \text{Belief}(H) $$

This choice is deliberate.

Belief represents evidence directly committed to the hypothesis.

Plausibility includes unresolved uncertainty and could therefore make a poorly supported finding appear more confident than the evidence warrants.

# 27. Confidence Classification

The current prototype maps scores to:

| Classification | Score |
| :--- | :--- |
| CONFIRMED | 0.80 or higher |
| PROBABLE | 0.60 to less than 0.80 |
| POSSIBLE | 0.30 to less than 0.60 |
| UNKNOWN | below 0.30 |

These are prototype thresholds.

They are subject to future empirical calibration.

# 28. Conflict Handling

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

# 29. Example Confidence Calculation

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

# 30. Demo Repository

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

# 31. Current Demo Cases

The current demonstration contains five main cases.

## Case A
### RSA 2048

Used for authentication signing.

Expected:
- High confidence
- High cryptographic concern
- PQC direction: ML DSA

## Case B
### AES 256

Used for payment related encryption.

Expected:
- High confidence
- Lower immediate quantum migration concern

AES 256 is not automatically replaced with ML KEM.

## Case C
### SHA1

Used as a legacy hashing example.

Expected:
- High confidence
- High cryptographic concern
- Migration toward stronger hashing

## Case D
### MD5

Used as a legacy hashing example.

Expected:
- High confidence
- High cryptographic concern
- Migration toward stronger hashing

## Case E
### TripleDES

Located in a legacy function.

The important demonstration concept is that static discovery can identify cryptographic code even when runtime execution has not been demonstrated.

The system must therefore not claim that static discovery proves runtime execution.

# 32. Ground Truth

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

# 33. Testing

The project currently has four major test groups.

- `tests/test_discovery.py`
- `tests/test_evidence.py`
- `tests/test_contracts.py`
- `tests/test_confidence.py`

Current total:

74 tests

The latest complete test run produced:

```text
74 passed in 0.21s
```

# 34. Test Breakdown

Current test distribution:

| Test Group | Count |
| :--- | :--- |
| Confidence tests | 36 |
| Contract tests | 10 |
| Discovery tests | 15 |
| Evidence tests | 13 |
| Total | 74 |

The full test suite should always be run before committing changes.

# 35. Python Environment Setup

The project currently uses Python.

Check Python:

```bash
python3 --version
```

The development environment uses uv.

Check uv:

```bash
uv --version
```

# 36. Create the Development Environment

From the project root:

```bash
uv venv
```

Activate it:

```bash
source .venv/bin/activate
```

The terminal should then show the active environment.

Install pytest:

```bash
uv pip install pytest
```

Verify:

```bash
pytest --version
```

Run all tests:

```bash
pytest
```

# 37. Running Tests

From the project root:

```bash
pytest
```

Expected current result:

```text
74 passed
```

To run only Confidence tests:

```bash
pytest tests/test_confidence.py
```

To run only Evidence tests:

```bash
pytest tests/test_evidence.py
```

To run only Discovery tests:

```bash
pytest tests/test_discovery.py
```

To run only Contract tests:

```bash
pytest tests/test_contracts.py
```

# 38. Test Development Rule

Whenever a new behavior is introduced:

1. Implement the behavior
2. Add tests
3. Run the relevant test file
4. Run the complete test suite
5. Inspect Git status
6. Commit only after everything passes

Do not rely only on manually checking that the application appears to work.

Automated tests are part of the implementation.

# 43. Shared Contract Rule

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

# 44. Evidence Layer Rules

The Evidence Layer should follow these rules.

- Evidence must represent an observation.
- Evidence must not invent facts.
- Missing evidence must not become negative evidence.
- Dependency capability must not be presented as proof of usage.
- Static source evidence must not be presented as runtime execution proof.
- Evidence collection must remain separate from confidence calculation.

# 45. Confidence Layer Rules

The Confidence Layer should follow these rules.

- Confidence must be derived from EvidenceResult.
- Confidence must not inspect raw source files directly.
- Confidence must not calculate cryptographic risk.
- Confidence must not make PQC migration decisions.
- Confidence must not modify the EvidenceResult.
- Confidence must remain replaceable through the strategy interface.
- Confidence score must not be described as calibrated probability.

# 46. Current Confidence Limitations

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

# 47. Future Machine Learning Integration

The architecture is intentionally designed so that machine learning can be introduced later.

There are two main integration paths.

## ML as an evidence producer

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

## ML as a confidence strategy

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

# 48. Future Confidence Evaluation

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

# 49. Planned Risk Engine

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

# 50. Mosca Urgency

The proposed quantum urgency model uses:

$$ X + Y > Z $$

where:
- X = data lifetime
- Y = migration time
- Z = estimated time until cryptographically relevant quantum computing

The model is intended to communicate urgency.

It must not be presented as a prediction of when a cryptographically relevant quantum computer will actually exist.

The value of Z must remain configurable.

# 51. Planned PQC Engine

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

# 52. Planned Runtime Layer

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

# 53. Static Versus Runtime Consistency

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

# 54. Planned Cryptographic Drift Detection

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

# 55. Planned Shadow Detection

Shadow detection is intended to identify cryptographic behavior that exists outside the expected static inventory.

For example:

Static scan:
- No RSA usage found

Runtime:
- RSA based TLS observed

ECDAT could report:

Shadow cryptographic usage detected

This is one of the important future demonstrations because it directly illustrates the value of combining multiple evidence sources.

# 56. Planned Cryptographic Knowledge Graph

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

# 57. Planned CBOM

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

# 58. Planned Dashboard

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

# 59. Planned Backend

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

# 60. Local First Architecture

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

# 61. Current Technology Direction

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

# 62. Code Quality Principles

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

# 63. What Each Layer Should Answer

A useful mental model for the team is:

### Discovery
"What cryptography did we find?"

### Evidence
"What observations support this finding?"

### Confidence
"How strongly do those observations support it?"

### Risk
"How dangerous or urgent is it?"

### PQC
"What migration direction is appropriate?"

### Runtime
"What cryptography is actually being observed?"

### Drift
"What changed?"

### Graph
"How are all these entities related?"

### Dashboard
"How do we communicate the intelligence?"

# 68. MVP Strategy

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

# 69. Important Non Goals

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

# 70. Research Positioning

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

# 71. Important Terminology

### Finding

A normalized cryptographic observation produced by Discovery.

### Evidence

An observable fact supporting or contextualizing a finding.

### Evidence Source

The origin of evidence.

Examples:
- `SOURCE_CODE`
- `CONFIGURATION`
- `DEPENDENCY`
- `CERTIFICATE`
- `RUNTIME`

### Confidence

The strength of evidential support for a finding.

### Risk

The potential security consequence or urgency associated with a finding.

### Uncertainty

Evidence that has not been committed to either the hypothesis or its negation.

### Conflict

Evidence that supports contradictory propositions.

### Shadow Finding

A finding observed by one evidence source but absent from the expected inventory.

### Drift

A meaningful change in cryptographic state between observations or snapshots.

### CBOM

Cryptography Bill of Materials.

### PQC

Post Quantum Cryptography.

# 72. Current Important Design Decisions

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

# 73. Current Test Requirement

Before creating a pull request or committing significant work:

```bash
pytest
```

All tests should pass.

Current baseline:

```text
74 passed
```

If the test count changes because new tests were intentionally added, document the reason.

If an existing test fails:
- Do not simply delete the test.
- Do not weaken the assertion without understanding why.
- Do not ignore the failure.
- Investigate the implementation or the test assumption.

# 76. Quick Start

```bash
git clone <repository>
cd ecdat

uv venv

source .venv/bin/activate

uv pip install pytest

pytest
```

Expected current result:

```text
74 passed
```

Then read:
- `README.md`
- `docs/contracts/evidence_confidence_contract.md`
- `docs/confidence_model.md`

Then inspect:
- `analysis/discovery/`
- `analysis/intelligence/evidence/`
- `analysis/intelligence/confidence/`
- `tests/`
- `demo_repository/`\n