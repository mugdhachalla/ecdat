# ECDAT Risk Engine Specification: Versioned Cryptographic Policy, Continuous Mosca Urgency & Contextual Risk Engine

**ECDAT — Enterprise Cryptographic Discovery & Analysis Tool**  
**Smart India Hackathon 2026 | Problem Statement 164**

---

## 1. Document Overview & Metadata

| Metadata Attribute | Specification Value |
| :--- | :--- |
| **Document Title** | ECDAT Risk Engine Specification |
| **Document Type** | Official Source of Truth Architecture & Mathematical Specification |
| **Document Version** | `1.0.0` |
| **Target Engine Version** | `ECDAT_RISK_V1` |
| **Implementation Status** | **Approved Design / Frozen Contract Baseline** (Pre-Implementation) |
| **Upstream Dependency** | `ConfidenceResult` (`analysis/intelligence/confidence/`) |
| **Downstream Consumers** | Planned PQC Decision Engine, Migration Intelligence, Executive Dashboard |
| **Authoritative Scope** | Risk assessment, quantum urgency calculation, contextual prioritization, explainability |

---

## 2. Status and Model Version

The official model version defined by this specification is:

$$\text{Model Version} = \mathbf{ECDAT\_RISK\_V1}$$

- Every risk assessment emitted by ECDAT must permanently bind and record this model version identifier.
- Any material modification to policy registries, mathematical formulas, weighting coefficients, normalization mappings, classification thresholds, or combination matrices requires formal architectural review and the issuance of a subsequent version (e.g., `ECDAT_RISK_V2`).
- Historical risk assessments stored in databases, reports, or CBOM artifacts must retain the model version under which they were computed for auditability and compliance tracking.

---

## 3. Purpose

The Risk Engine is the intelligence layer in ECDAT responsible for answering two primary executive and operational security questions:

> *"How serious is this cryptographic finding, and how urgently must the organization remediate or migrate it?"*

While the Discovery Layer identifies cryptographic assets and the Evidence & Confidence Engines measure how strongly observed empirical facts substantiate each finding, the Risk Engine evaluates the **operational consequence, vulnerability status, quantum exposure, and organizational priority** of the asset.

The Risk Engine enforces a rigorous separation of concerns:
- It isolates **intrinsic cryptographic weakness** from **organizational context**.
- It isolates **evidential confidence** from **impact severity**.
- It implements a mathematically grounded, continuous formulation of Mosca's quantum risk theorem.
- It produces fully deterministic, auditable, and human-comprehensible risk decisions without black-box heuristics or ungrounded machine learning inference.

---

## 4. Project Context

ECDAT is an evidence-driven cryptographic intelligence platform designed to transition organizations from opaque, manual cryptographic inventories into structured, auditable cryptographic posture management.

```text
Repository Input
    ↓
Discovery Engine (AST, Tree-Sitter, Regex Scanners)
    ↓ [CryptoFinding]
Finding Normalization (Deterministic ID Generator)
    ↓ [Normalized Finding]
Evidence Layer (Source Code, Configuration, Dependency Collectors)
    ↓ [EvidenceResult]
Confidence Engine (Dempster-Shafer Evidence Fusion)
    ↓ [ConfidenceResult]
Risk Engine (ECDAT_RISK_V1: Policy + Mosca Urgency + Context Matrix)
    ↓ [RiskAssessment]
Planned PQC Decision Engine (NIST FIPS 203/204/205 Mapping)
    ↓ [MigrationGuidance]
Planned Migration Intelligence (Work breakdown, complexity, dependency graph)
    ↓ [Remediation Plan]
Planned Runtime & Drift Intelligence (Dynamic TLS observation, shadow detection)
    ↓
Dashboard & CBOM Generation (CycloneDX, Executive Posture)
```

Within this lifecycle:
- **Discovery Engine**: Answers *"What candidate cryptography exists in the code?"*
- **Evidence Engine**: Answers *"What observable facts support or contextualize this discovery?"*
- **Confidence Engine**: Answers *"How strongly does the evidence prove this finding exists?"*
- **Risk Engine**: Answers *"How dangerous is this finding, how urgent is quantum exposure, and what is its priority to our business?"*

The Risk Engine is an independent architectural layer that consumes `ConfidenceResult` alongside organizational risk context and produces an immutable `RiskAssessment`.

---

## 5. Current Implementation State

The current ECDAT codebase has frozen the preceding layers:
1. **Discovery Engine**: Operational and frozen across Python AST, Java, and JavaScript scanners.
2. **Finding Normalization**: Generates deterministic SHA-256 finding hashes across file, algorithm, operation, and line number.
3. **Evidence & Confidence Contracts**: Fully standardized in `analysis/intelligence/contracts/evidence_contract.py`.
4. **Evidence Engine**: Operational collectors for `SOURCE_CODE`, `CONFIGURATION`, and `DEPENDENCY` capability evidence with deduplication pipeline.
5. **Confidence Engine**: Operational Dempster-Shafer evidence fusion with mass assignments, intra-source maximum-support aggregation, reliability discounting, conflict $K$ detection, and safety demotions. 74 automated unit tests pass in the core repository.

The Risk Engine builds directly on top of these verified components. It consumes `ConfidenceResult` without modifying any upstream behavior.

---

## 6. Core Design Principles

The ECDAT Risk Engine is governed by five mandatory design principles:

### Principle 1: Separation of Intrinsic Severity from Contextual Priority
An algorithm's mathematical weakness (e.g., MD5 collision vulnerability or RSA susceptibility to Shor's algorithm) is an **intrinsic cryptographic property**. The hosting application's business importance, data sensitivity, and network exposure represent **contextual deployment properties**. These two dimensions must never be conflated into an uninterpretable single score.

### Principle 2: The Severity Floor Principle
Organizational context can escalate risk, but context **cannot casually downgrade** a severe intrinsic cryptographic condition. A broken cryptographic algorithm (such as MD5 or single DES) remains fundamentally compromised regardless of whether the system is internal or low-traffic.

### Principle 3: Orthogonality of Risk and Confidence
**Risk describes consequence; Confidence describes evidential support.**
A critical vulnerability detected with weak evidence has **high potential risk** and **low confidence**, meaning it requires urgent manual verification. Multiplying risk by confidence would dangerously lower the score, hiding critical uncorroborated risks from security teams.

### Principle 4: Explicit Representation of Ignorance ("Unknown $\neq$ Low")
Missing information represents **epistemic uncertainty**, not safety. If business criticality, data sensitivity, or migration timelines are unknown, the system must explicitly track them as `UNKNOWN` and mark the assessment as `UNCERTAIN`. It must **never** default unknown inputs to zero or `LOW`.

### Principle 5: Determinism and Auditability
All calculations must be deterministic, transparent, and reproducible. Every score must be accompanied by an explainability breakdown linking decisions to documented policy entries and mathematical equations.

---

## 7. Research Foundation

The ECDAT Risk Model is grounded in international cryptographic standards, post-quantum migration frameworks, and peer-reviewed risk methodologies:

1. **Mosca's Quantum Risk Theorem (2015)**:  
   *Michele Mosca, "Cybersecurity in an Era with Quantum Computers: Will We Be Ready?"* IACR Cryptology ePrint Archive, Report 2015/1075.  
   Establishes the fundamental canonical inequality:
   $$X + Y > Z$$
   where $X$ is data protection lifetime, $Y$ is migration time, and $Z$ is time until a cryptographically relevant quantum computer (CRQC) emerges.
2. **Global Risk Institute (GRI) Quantum Risk Methodology (2023)**:  
   *An Updated Methodology for Quantum Risk Assessment.*  
   Provides structured elicitation and planning horizon methodologies for quantum vulnerability management.
3. **NIST SP 800-131A Rev. 2 (2019)**:  
   *Transitioning the Use of Cryptographic Algorithms and Key Lengths.*  
   Authoritative guidance on deprecated, restricted, and legacy-use symmetric and asymmetric algorithms (MD5, SHA-1, Triple-DES, 2-key TDEA, RSA key lengths).
4. **NIST SP 800-30 Rev. 1 (2012)**:  
   *Guide for Conducting Risk Assessments.*  
   Defines standard assessment dimensions: threat likelihood, vulnerability severity, impact consequence, and organizational context.
5. **NIST IR 8547 (Initial Public Draft, 2024)**:  
   *Transition to Post-Quantum Cryptography Standards.*  
   Specifies migration roadmaps from vulnerable public-key mechanisms to post-quantum standards (ML-KEM/FIPS 203, ML-DSA/FIPS 204, SLH-DSA/FIPS 205).
6. **NIST National Cybersecurity Center of Excellence (NCCoE)**:  
   *Migration to Post-Quantum Cryptography.*  
   Practical migration playbooks for enterprise cryptographic discovery, inventorying, and dependency mapping.
7. **NIST Post-Quantum Cryptography Standardization (2024)**:  
   FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA).
8. **CARAF: Crypto Agility Risk Assessment Framework (2021)**:  
   *Oxford Journal of Cybersecurity, 7(1).*  
   Systematizes algorithmic risk, crypto agility, implementation coupling, and organizational blast radius.
9. **Comcast CARAF Open Source Implementation (2021)**:  
   Reference models for contextual risk scoring of enterprise cryptographic assets.

> [!NOTE]
> **Citation Boundary Disclaimer**:  
> While the ECDAT Risk Engine is directly informed by the conceptual frameworks of NIST, Mosca, GRI, and CARAF, ECDAT does **not** claim that its specific weights, normalization intervals, or policy thresholds are directly mandated by these standards. The parameters defined herein represent ECDAT V1 engineering policy baselines.

---

## 8. The Frozen Risk Model Architecture

The `ECDAT_RISK_V1` evaluation pipeline executes four sequential evaluation phases:

```text
ConfidenceResult + Finding Metadata + Organizational Context
                            ↓
[Phase 1] Policy Registry Lookup → Intrinsic Cryptographic Severity
                            ↓
[Phase 2] Continuous Mosca Formula → Quantum Urgency & Exposure Ratio
                            ↓
[Phase 3] Weighted Context Scoring → Contextual Priority
                            ↓
[Phase 4] Severity Floor Decision Matrix → Final Risk Classification
                            ↓
[Phase 5] Assessment State & Explanation Assembly → Immutable RiskAssessment
```

---

## 9. Frozen Decision 1: Intrinsic Cryptographic Severity

### 9.1 Concept and Registry Architecture
Intrinsic Cryptographic Severity evaluates the mathematical and cryptanalytic posture of an algorithm and its operational mode, completely independent of where or how it is deployed.

Intrinsic severity is determined via a **deterministic, versioned Cryptographic Policy Registry**.
- The registry is strictly rule-based and version-controlled.
- **Under no circumstances may an LLM be used to decide whether an algorithm is weak.**
- The registry maintains explicit metadata for each cryptographic primitive:
  - `algorithm_name`: Canonical identifier (e.g., `MD5`, `RSA`, `AES`).
  - `variant`: Key length or curve (e.g., `2048`, `3072`, `256`, `P-256`).
  - `operation`: Cryptographic primitive (e.g., `SIGNING`, `ENCRYPTION`, `HASHING`, `KEY_EXCHANGE`).
  - `classical_security_status`: Posture against classical computing cryptanalysis.
  - `quantum_security_status`: Posture against quantum cryptanalysis (Shor's and Grover's algorithms).
  - `intrinsic_severity`: Quantitative assignment (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`, `UNKNOWN`).
  - `rationale`: Authoritative explanation of the failure mode or vulnerability.
  - `policy_reference`: Formal standard citation (e.g., NIST SP 800-131A Rev. 2).
  - `policy_version`: Policy registry version tracking identifier.

### 9.2 Severity Classifications
The frozen severity categories are:
- `LOW`: Strong, modern algorithms with no known practical classical weaknesses and post-quantum resistance (or sufficient quantum security margin, such as AES-256).
- `MEDIUM`: Algorithms with reduced security margins, legacy status, or operational constraints, but not broken under standard deployment.
- `HIGH`: Algorithms with demonstrated mathematical weaknesses (e.g., SHA-1 collision attacks, Triple-DES small block size) OR asymmetric algorithms completely vulnerable to polynomial-time quantum attacks (e.g., RSA, ECDSA, ECDH).
- `CRITICAL`: Cryptographically broken algorithms with practical, real-world attacks (e.g., MD5 collision generation in seconds, single DES).
- `UNKNOWN`: Unrecognized primitives, custom algorithms, or findings with missing parameterizations.

### 9.3 Initial MVP Policy Registry (ECDAT V1)

| Algorithm | Variant / Mode | Operation | Classical Status | Quantum Status | Intrinsic Severity | Primary Rationale & Policy Reference |
| :--- | :--- | :--- | :--- | :--- | :---: | :--- |
| **MD5** | Any | `HASHING` / `SIGNATURE` | Broken | Broken | `CRITICAL` | Complete collision resistance breakdown. Exploitable in seconds. (NIST SP 800-131A Rev. 2 §3). |
| **SHA1** | Any | `HASHING` / `SIGNATURE` | Deprecated / Broken | Broken | `HIGH` | Practical collision attacks (SHAttered, 2017). Disallowed by NIST for digital signatures (SP 800-131A Rev. 2). |
| **TripleDES** | 2-key / 3-key | `ENCRYPTION` | Legacy / Disallowed | Broken (Short Block) | `HIGH` | 64-bit block size vulnerable to Sweet32 birthday attacks. Disallowed after 2023 (NIST SP 800-131A Rev. 2). |
| **RSA** | $\le 2048$ bit | `SIGNING` / `ENCRYPTION` | Acceptable ($\ge 2048$) | **Vulnerable** | `HIGH` | Completely broken by Shor's algorithm on a CRQC. (NIST IR 8547, FIPS 204). |
| **ECDSA** | P-256 / P-384 | `SIGNING` | Acceptable | **Vulnerable** | `HIGH` | Discrete logarithm broken by Shor's algorithm on a CRQC. (NIST IR 8547, FIPS 204). |
| **ECDH** | P-256 / P-384 | `KEY_EXCHANGE` | Acceptable | **Vulnerable** | `HIGH` | Vulnerable to "Harvest Now, Decrypt Later" (HNDL) and Shor's algorithm. (NIST IR 8547, FIPS 203). |
| **AES** | 256-bit | `ENCRYPTION` | Strong | Secure (Grover Margin) | `LOW` | 128-bit post-quantum security level under Grover's search algorithm. (NIST PQC FAQ). |
| **SHA256** | 256-bit | `HASHING` | Strong | Secure (Preimage Margin) | `LOW` | Preimage resistance reduced to $2^{128}$ under Grover's algorithm, maintaining robust security margin. |

### 9.4 Crucial Distinction: Classical Cryptographic Weakness vs. Quantum Vulnerability
The specification strictly forbids equating classical weakness with quantum vulnerability:
- **Classical Cryptographic Weakness**: The algorithm's mathematical foundations are broken under classical computing today (e.g., MD5 collision attacks, Triple-DES Sweet32). MD5 poses an **immediate, active security hazard** in classical systems.
- **Quantum Vulnerability**: The algorithm is classically robust today (e.g., RSA-2048, ECDSA P-256), but possesses zero mathematical security against a cryptographically relevant quantum computer executing Shor's algorithm. RSA poses a **future and retroactive interception hazard ("Harvest Now, Decrypt Later")**, but does not suffer from classical collision or factorization attacks today.

> [!WARNING]
> **Policy Enforcement**:  
> Explanations and dashboard reports must never describe MD5 and RSA as sharing the same failure mode. MD5 is an **active classical failure**; RSA is a **quantum-vulnerable primitive subject to transition timelines**.

---

## 10. Frozen Decision 2: Continuous Quantum Urgency

### 10.1 Conceptual Foundation & Inputs
Quantum Urgency models the temporal risk of cryptographic obsolescence under quantum cryptanalysis. It is based on **Mosca's Theorem ($X + Y > Z$)**, extended by ECDAT into a continuous, quantitative **Quantum Exposure Ratio ($QER$)**.

The three canonical inputs are:
1. **Protection Lifetime ($X$)**: The duration (in years) that the protected data, transaction, or session key must remain confidential or authenticated.
   - *Example*: Healthcare records or state secrets may require $X = 25\text{ years}$; ephemeral session tokens require $X = 0.01\text{ years}$.
2. **Migration Time ($Y$)**: The estimated time (in years) required for the organization to engineer, test, and deploy a post-quantum replacement across the codebase and infrastructure.
   - *Example*: Hardcoded crypto in embedded systems may require $Y = 7\text{ years}$; modular agile microservices may require $Y = 1\text{ year}$.
3. **Quantum Planning Horizon ($Z$)**: The organization's selected planning horizon (in years) representing the conservative timeline threshold for planning post-quantum defense.
   - *Example*: A financial institution planning against an aggressive 10-year horizon sets $Z = 10\text{ years}$.

> [!IMPORTANT]
> **Definition of Quantum Planning Horizon ($Z$)**:  
> The Quantum Planning Horizon ($Z$) is **NOT** a scientific prediction of when a physical cryptographically relevant quantum computer (CRQC) will be constructed. It is a **configurable enterprise risk planning parameter** reflecting the organization's risk tolerance and planning baseline.

### 10.2 Mathematical Formulation

#### Step 1: Required Protection Window
$$\text{Required Protection Window} = X + Y = \text{Protection Lifetime} + \text{Migration Time}$$

#### Step 2: Quantum Exposure Ratio ($QER$)
$$\text{Quantum Exposure Ratio } (QER) = \frac{X + Y}{Z} = \frac{\text{Protection Lifetime} + \text{Migration Time}}{\text{Quantum Planning Horizon}}$$

### 10.3 Frozen Quantum Urgency Classification Thresholds

The continuous ratio $QER$ maps to discrete qualitative categories via frozen thresholds:

$$\text{Quantum Urgency} = \begin{cases} 
\text{LOW} & \text{if } QER < 0.50 \\
\text{MODERATE} & \text{if } 0.50 \le QER < 0.75 \\
\text{HIGH} & \text{if } 0.75 \le QER < 1.00 \\
\text{CRITICAL} & \text{if } QER \ge 1.00 
\end{cases}$$

| Exposure Ratio ($QER$) Interval | Classification | Operational Meaning |
| :---: | :---: | :--- |
| $[0.00, 0.50)$ | `LOW` | Substantial buffer ($X + Y$ consumes less than half the planning horizon). |
| $[0.50, 0.75)$ | `MODERATE` | Moderate buffer; planning and crypto-agility inventory should commence. |
| $[0.75, 1.00)$ | `HIGH` | Tight margin; migration project must be actively scheduled immediately. |
| $\ge 1.00$ | `CRITICAL` | **Negative Security Margin** ($X + Y \ge Z$). Data compromised under HNDL before migration completes. |

#### Calibration Benchmarks:
- $QER = 0.40 \implies \text{LOW}$
- $QER = 0.70 \implies \text{MODERATE}$
- $QER = 0.90 \implies \text{HIGH}$
- $QER = 1.20 \implies \text{CRITICAL}$

### 10.4 Non-Quantum-Vulnerable Primitives
If an algorithm is verified by the policy registry as **quantum-resistant** or **not quantum-vulnerable** (e.g., AES-256, SHA-256, ML-KEM, ML-DSA):
$$\text{Quantum Urgency} = \mathbf{LOW}$$
$$\text{Quantum Exposure Ratio} = 0.00$$
*(The assessment explicitly records that the primitive is not subject to Shor's algorithm).*

### 10.5 Missing or Unknown Quantum Parameters
If any required input ($X$, $Y$, or $Z$) is unknown:
- The system must **never** assume $X=0$, $Y=0$, or invent arbitrary numbers.
- $\text{Quantum Urgency} = \mathbf{UNKNOWN}$.
- $\text{Quantum Exposure Ratio} = \text{None}$ (or `null`).
- The assessment must record the specific missing variables in `unknown_factors` (e.g., `["protection_lifetime", "migration_time"]`).

---

## 11. Frozen Decision 3: Contextual Priority

### 11.1 Purpose
Contextual Priority answers:
> *"Regardless of the algorithm's mathematical flaw, how critical is this specific finding to the organization's business, assets, and threat exposure?"*

### 11.2 Contextual Factors
Contextual Priority combines four orthogonal factors:
1. **Quantum Urgency ($QU$)**: Weight $40\%$ ($0.40$). Derived from the Quantum Exposure Ratio (or manual policy input if external).
2. **Business Criticality ($BC$)**: Weight $25\%$ ($0.25$). Operational importance of the enclosing application or service.
3. **Data Sensitivity ($DS$)**: Weight $20\%$ ($0.20$). Regulatory or classification level of the protected data (PII, financial, credentials, public).
4. **External Exposure ($EE$)**: Weight $15\%$ ($0.15$). Accessibility of the cryptographic endpoint to external adversaries.

### 11.3 Context Normalization Mapping
All contextual inputs are mapped to the interval $[0.0, 1.0]$:

#### Standard Severity-Style Factors ($QU, BC, DS$):
$$\text{Normalized Value} = \begin{cases} 
0.00 & \text{for } \text{LOW} \\
0.33 & \text{for } \text{MODERATE} \\
0.67 & \text{for } \text{HIGH} \\
1.00 & \text{for } \text{CRITICAL} 
\end{cases}$$

#### External Exposure ($EE$):
$$\text{Normalized Value} = \begin{cases} 
0.00 & \text{for } \text{INTERNAL} \text{ (isolated network, no external access)} \\
0.33 & \text{for } \text{LIMITED} \text{ (partner/VPC internal network)} \\
0.67 & \text{for } \text{EXTERNAL} \text{ (publicly resolvable, authenticated)} \\
1.00 & \text{for } \text{INTERNET\_FACING} \text{ (public, unauthenticated perimeter)} 
\end{cases}$$

### 11.4 Mathematical Formulation of Contextual Priority

$$\text{Contextual Priority Score} = 0.40 \cdot QU + 0.25 \cdot BC + 0.20 \cdot DS + 0.15 \cdot EE$$

$$0.0 \le \text{Contextual Priority Score} \le 1.0$$

> [!NOTE]
> **Configurability**:  
> The weights $(0.40, 0.25, 0.20, 0.15)$ and mapping points $(0.00, 0.33, 0.67, 1.00)$ are ECDAT V1 policy parameters. They are not immutable mathematical laws and must be configurable in implementation via `RiskConfiguration`.

---

## 12. Frozen Decision 4: Contextual Priority Classification Thresholds

The scalar Contextual Priority Score maps to qualitative classifications via frozen intervals:

$$\text{Contextual Priority Classification} = \begin{cases} 
\text{LOW} & \text{if } 0.00 \le \text{Score} < 0.25 \\
\text{MODERATE} & \text{if } 0.25 \le \text{Score} < 0.50 \\
\text{HIGH} & \text{if } 0.50 \le \text{Score} < 0.75 \\
\text{CRITICAL} & \text{if } 0.75 \le \text{Score} \le 1.00 
\end{cases}$$

| Score Range | Qualitative Category | Operational Meaning |
| :---: | :---: | :--- |
| $[0.00, 0.25)$ | `LOW` | Minimal organizational impact; low priority deployment. |
| $[0.25, 0.50)$ | `MODERATE` | Secondary business system or internal exposure. |
| $[0.50, 0.75)$ | `HIGH` | High-value asset, sensitive data, or high quantum urgency. |
| $[0.75, 1.00]$ | `CRITICAL` | Core business mission, critical data, or active Internet perimeter. |

---

## 13. Frozen Decision 5: Final Risk Decision Matrix

### 13.1 The Severity Floor Principle
The Final Risk decision synthesizes **Intrinsic Cryptographic Severity** with **Contextual Priority**.

The decision logic enforces an inviolable security invariant:
> **The Severity Floor**: Context can escalate risk, but context can **never casually downgrade** a severe intrinsic cryptographic condition.

### 13.2 The Exact 4×4 Decision Matrix

| Intrinsic Cryptographic Severity | Contextual Priority: `LOW` | Contextual Priority: `MODERATE` | Contextual Priority: `HIGH` | Contextual Priority: `CRITICAL` |
| :--- | :---: | :---: | :---: | :---: |
| **`LOW`** | `LOW` | `LOW` | `MEDIUM` | `HIGH` |
| **`MEDIUM`** | `MEDIUM` | `MEDIUM` | `HIGH` | `HIGH` |
| **`HIGH`** | `HIGH` | `HIGH` | `HIGH` | `CRITICAL` |
| **`CRITICAL`** | `CRITICAL` | `CRITICAL` | `CRITICAL` | `CRITICAL` |

### 13.3 Analysis of Matrix Invariants
1. **Critical Invariance**: If Intrinsic Severity is `CRITICAL` (e.g., MD5), the final risk is **always `CRITICAL`**, regardless of whether Contextual Priority is `LOW` or `CRITICAL`.
2. **High Severity Floor**: If Intrinsic Severity is `HIGH` (e.g., RSA-2048), the final risk is **at least `HIGH`**. High Contextual Priority maintains `HIGH`, while Critical Contextual Priority escalates it to `CRITICAL`. It can **never** drop to `MEDIUM` or `LOW`.
3. **Escalation by Context**: If Intrinsic Severity is `LOW` (e.g., AES-256), a high or critical deployment context escalates overall risk to `MEDIUM` or `HIGH` (reflecting system operational importance), while dashboard views continue to show Intrinsic Severity as `LOW` to prevent confusion.
4. **No `MINIMAL` Risk Category**: ECDAT V1 defines exactly four final risk tiers: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`. The introduction of `MINIMAL` is strictly prohibited.

### 13.4 Handling UNKNOWN Intrinsic Cryptographic Severity
When a cryptographic finding cannot be recognized or mapped to the Cryptographic Policy Registry (e.g., proprietary cipher strings, uncharacterized wrappers, or unsupported algorithms), its Intrinsic Cryptographic Severity evaluates to `UNKNOWN`.

Because `UNKNOWN` has no intrinsic severity score, the standard Severity Floor cannot be calculated from the $4 \times 4$ matrix. Furthermore, the `OverallRisk` domain in ECDAT V1 defines strictly four actionable risk tiers (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) and intentionally excludes `UNKNOWN` so that operational and enterprise dashboards receive actionable risk classifications.

To resolve this condition deterministically without inventing an arbitrary intrinsic severity floor:
1. **Contextual Priority as Provisional Overall Risk Indicator**:
   The engine provisionally maps Contextual Priority directly to Overall Risk:

   | Intrinsic Severity | Contextual Priority | Provisional Overall Risk Classification | Rationale |
   | :--- | :--- | :--- | :--- |
   | `UNKNOWN` | `LOW` | `LOW` | Minimal operational exposure/criticality; provisional risk remains low pending algorithm verification. |
   | `UNKNOWN` | `MODERATE` | `MEDIUM` | Moderate exposure/criticality indicates medium enterprise risk. |
   | `UNKNOWN` | `HIGH` | `HIGH` | High business criticality, data sensitivity, or external exposure elevates provisional risk. |
   | `UNKNOWN` | `CRITICAL` | `CRITICAL` | Mission-critical system, critical data, or Internet perimeter demands critical provisional prioritization. |

2. **Semantic Invariant ("UNKNOWN is NOT LOW")**:
   This provisional mapping must **never** be interpreted or described as equating `UNKNOWN` severity with `LOW` severity ($UNKNOWN \neq LOW$). Intrinsic severity is unquantified; the provisional risk classification reflects strictly the observable contextual exposure of the asset hosting the unverified cryptography.

3. **Preservation of Epistemic Uncertainty**:
   Whenever Intrinsic Severity is `UNKNOWN`:
   - `assessment_state` **must permanently set** to `UNCERTAIN`.
   - `"algorithm_policy"` **must be explicitly recorded** in `unknown_factors`.
   - The deterministic explanation must clearly state that cryptographic severity is uncharacterized and manual verification is required.

---

## 14. Frozen Decision 6: Confidence Interaction

### 14.1 Complete Independence of Dimensions
Confidence and Risk are orthogonal mathematical and conceptual entities:

$$\text{Confidence} \quad \perp \quad \text{Risk}$$

- **Confidence Engine**: Emits `confidence_score` ($\text{Belief}(H) \in [0, 1]$) and qualitative `confidence_classification` (`CONFIRMED`, `PROBABLE`, `POSSIBLE`, `UNKNOWN`). Answers: *"How strongly is this finding supported by empirical evidence?"*
- **Risk Engine**: Evaluates impact, urgency, and consequence. Answers: *"If this finding is present, how dangerous and urgent is it?"*

### 14.2 Negative Constraints on Confidence in the Risk Engine
The Risk Engine is strictly prohibited from:
- **Multiplying Risk by Confidence**: Evaluating $\text{Risk} \times \text{Confidence}$ is forbidden. (e.g., $\text{Critical Risk (1.0)} \times \text{Low Confidence (0.2)} = 0.20 \implies \text{Low Risk}$ is a fatal vulnerability suppression failure).
- **Treating Confidence as a 5th Contextual Weight**: Confidence is not an organizational attribute; it cannot be weighted alongside business criticality or data sensitivity.
- **Recalculating Dempster-Shafer masses**: The Risk Engine consumes `ConfidenceResult` as an upstream contract; it must not execute evidential combinations.
- **Treating Low Confidence as Low Risk**: Uncorroborated evidence of a catastrophic flaw requires urgent investigation, not dismissive deprioritization.

### 14.3 How Confidence is Represented in Risk Output
When confidence is low or uncertain:
- The **Potential Risk** remains unmuted at its full matrix value (e.g., `HIGH`).
- The **Confidence** is clearly displayed alongside it (`score = 0.28`, `classification = UNKNOWN`).
- The **Assessment State** is marked as `UNCERTAIN`.
- The dashboard highlights: *"Potential High Risk detected with low evidential support — manual verification recommended."*

---

## 15. Frozen Decision 7: Unknown Handling ("Unknown $\neq$ Low")

### 15.1 Principle of Explicit Epistemic Uncertainty
In traditional scoring systems, missing values are silently coerced to `0.0` or `LOW`. In ECDAT, this is classified as a design defect.
- If Business Criticality is unknown, it is **NOT** `LOW`.
- If Migration Time is unknown, it is **NOT** $0\text{ years}$.
- If Protection Lifetime is unknown, it is **NOT** $0\text{ years}$.

### 15.2 Tracking Unknown Inputs
Every evaluation maintains an explicit collection of missing attributes:
$$\text{unknown\_factors} \subseteq \{\text{"business\_criticality"}, \text{"data\_sensitivity"}, \text{"external\_exposure"}, \text{"protection\_lifetime"}, \text{"migration\_time"}, \text{"quantum\_planning\_horizon"}, \text{"algorithm\_policy"}\}$$

### 15.3 Partial Evaluation Policy
When some contextual attributes are available while others are unknown:
1. The engine may compute a provisional Contextual Priority using the available normalized weights, renormalizing over known factors:
   $$\text{Provisional Score} = \frac{\sum_{i \in \text{known}} w_i \cdot \text{Factor}_i}{\sum_{i \in \text{known}} w_i}$$
2. The final assessment **must permanently set** `assessment_state = UNCERTAIN`.
3. The assessment must record the missing factors in `unknown_factors`.
4. The output must never present a partially informed assessment as a fully confirmed calculation.

### 15.4 All Contextual Factors Missing
When an organization provides no contextual attributes (i.e., Business Criticality, Data Sensitivity, and External Exposure are all `None`/unspecified, and Quantum Urgency is `0.00` or missing):
1. **Continuous Score**: The weighted contextual priority score evaluates to `0.00`.
2. **Contract-Compatible Placeholder**: The qualitative `contextual_priority_classification` is assigned `LOW` **strictly as a contract-compatible placeholder**, because the `ContextualPriority` domain in ECDAT V1 defines only `[LOW, MODERATE, HIGH, CRITICAL]` (no `UNKNOWN` contextual priority enum exists).
3. **Semantic Invariant ("Placeholder $\neq$ Empirical Low Context")**:
   This `LOW` classification must **never** be cited, logged, or interpreted as empirical evidence that contextual risk is low. It reflects the complete absence of organizational deployment data.
4. **Preservation of Epistemic Uncertainty**:
   - `assessment_state` **must permanently set** to `UNCERTAIN`.
   - All missing attributes (`"business_criticality"`, `"data_sensitivity"`, `"external_exposure"`, and `"quantum_urgency"` when quantum parameters are missing) must be explicitly recorded in `unknown_factors`.
5. **Final Risk Resolution via Severity Floor Matrix**:
   When Contextual Priority is placeholder `LOW`, lookup in the $4 \times 4$ Severity Floor Decision Matrix (§13.2) resolves directly to Intrinsic Cryptographic Severity:
   $$\text{Matrix}[\text{Severity}, \text{LOW}] \longrightarrow \text{Severity}$$
   - $(\text{LOW}, \text{LOW}) \longrightarrow \text{LOW}$
   - $(\text{MEDIUM}, \text{LOW}) \longrightarrow \text{MEDIUM}$
   - $(\text{HIGH}, \text{LOW}) \longrightarrow \text{HIGH}$
   - $(\text{CRITICAL}, \text{LOW}) \longrightarrow \text{CRITICAL}$

   Consequently, final overall risk is **driven entirely by Intrinsic Cryptographic Severity**, guaranteeing that missing organizational context cannot suppress or downgrade known cryptographic vulnerabilities.

---

## 16. Assessment States

The qualitative state of a `RiskAssessment` in ECDAT V1 is strictly partitioned into two MVP states:

1. **`ASSESSED`**:
   - All cryptographic properties are recognized by the policy registry.
   - All quantum inputs ($X, Y, Z$) are provided and calculated.
   - All contextual inputs ($BC, DS, EE$) are known.
   - Confidence is established (`PROBABLE` or `CONFIRMED`).
2. **`UNCERTAIN`**:
   - One or more contextual factors are `UNKNOWN`.
   - One or more quantum inputs are missing or unquantified.
   - The algorithm is unrecognized by the policy registry.
   - Evidential confidence is `UNKNOWN` or `POSSIBLE` (or $K \ge 0.50$ conflicted).

*(Future states reserved for post-MVP: `CONFLICTED`, `INCOMPLETE`, `REQUIRES_REVIEW`).*

---

## 17. Conceptual RiskAssessment Contract

While the concrete Python dataclass contract will be implemented separately in `analysis/intelligence/contracts/risk_contract.py`, this specification freezes the required conceptual fields:

```python
# Conceptual Specification for RiskAssessment (Not implementation code)
class RiskAssessment:
    finding_id: str                          # Canonical SHA-256 finding identifier
    model_version: str                       # Must equal "ECDAT_RISK_V1"
    cryptographic_severity: str              # LOW | MEDIUM | HIGH | CRITICAL | UNKNOWN
    quantum_urgency: str                     # LOW | MODERATE | HIGH | CRITICAL | UNKNOWN
    quantum_exposure_ratio: float | None     # Continuous (X + Y) / Z or None if unknown
    contextual_priority_score: float         # Normalized [0.0, 1.0]
    contextual_priority_classification: str  # LOW | MODERATE | HIGH | CRITICAL
    overall_risk_classification: str         # LOW | MEDIUM | HIGH | CRITICAL
    confidence_score: float                  # Consumed directly from ConfidenceResult.confidence_score
    confidence_classification: str           # Consumed directly from ConfidenceResult.confidence_classification
    assessment_state: str                    # ASSESSED | UNCERTAIN
    risk_factors: dict                       # Key-value map of all normalized factors
    unknown_factors: list[str]               # Explicit list of unavailable inputs
    explanation: str                         # Deterministic human-readable explanation
```

---

## 18. Worked Examples

### Case 1: RSA-2048 with Low Context (The Severity Floor in Action)
- **Finding**: `RSA-2048` used for token signing in an internal microservice.
- **Inputs**:
  - Intrinsic Severity: `HIGH` (vulnerable to Shor's algorithm; classical acceptable).
  - Quantum Inputs: $X = 1\text{ yr}, Y = 1\text{ yr}, Z = 10\text{ yrs} \implies QER = 0.20 \implies \text{LOW } (0.00)$.
  - Business Criticality: `LOW` ($0.00$).
  - Data Sensitivity: `LOW` ($0.00$).
  - External Exposure: `INTERNAL` ($0.00$).
- **Contextual Priority Calculation**:
  $$\text{Score} = 0.40(0.00) + 0.25(0.00) + 0.20(0.00) + 0.15(0.00) = 0.00 \implies \text{LOW}$$
- **Final Risk Matrix Lookup**:
  - Intrinsic: `HIGH`
  - Context: `LOW`
  - Matrix Entry: **`HIGH`**
- **Outcome**: Overall Risk is `HIGH`. Even with zero contextual exposure, the intrinsic cryptographic severity guarantees that a high-concern cryptographic asset is not minimized.

---

### Case 2: RSA-2048 on Internet-Facing Critical Service (Context Escalation)
- **Finding**: `RSA-2048` securing user login authentication.
- **Inputs**:
  - Intrinsic Severity: `HIGH`.
  - Quantum Inputs: $X = 10\text{ yrs}, Y = 3\text{ yrs}, Z = 10\text{ yrs} \implies QER = 1.30 \implies \text{CRITICAL } (1.00)$.
  - Business Criticality: `CRITICAL` ($1.00$).
  - Data Sensitivity: `CRITICAL` ($1.00$).
  - External Exposure: `INTERNET_FACING` ($1.00$).
- **Contextual Priority Calculation**:
  $$\text{Score} = 0.40(1.00) + 0.25(1.00) + 0.20(1.00) + 0.15(1.00) = 1.00 \implies \text{CRITICAL}$$
- **Final Risk Matrix Lookup**:
  - Intrinsic: `HIGH`
  - Context: `CRITICAL`
  - Matrix Entry: **`CRITICAL`**
- **Outcome**: Overall Risk escalates to `CRITICAL`. Quantum exposure ratio exceeding $1.0$ combined with public perimeter exposure triggers maximum priority.

---

### Case 3: AES-256 in Mission-Critical Core System (No Cryptographic Weakness)
- **Finding**: `AES-256-GCM` encrypting the primary core banking ledger.
- **Inputs**:
  - Intrinsic Severity: `LOW` (Post-quantum resistant, strong classical cipher).
  - Quantum Urgency: `LOW` ($0.00$, non-quantum-vulnerable primitive).
  - Business Criticality: `CRITICAL` ($1.00$).
  - Data Sensitivity: `CRITICAL` ($1.00$).
  - External Exposure: `INTERNAL` ($0.00$).
- **Contextual Priority Calculation**:
  $$\text{Score} = 0.40(0.00) + 0.25(1.00) + 0.20(1.00) + 0.15(0.00) = 0.45 \implies \text{MODERATE}$$
  *(If external exposure were also high, Contextual Priority would be `HIGH` at $0.60$).*
- **Assuming Contextual Priority is `HIGH` ($0.60$)**:
  - Intrinsic Severity: `LOW`
  - Contextual Priority: `HIGH`
  - Matrix Entry: **`MEDIUM`**
- **Dashboard Presentation**:
  - Cryptographic Severity: `LOW`
  - Contextual Priority: `HIGH`
  - Overall Risk: `MEDIUM`
- **Outcome**: The dashboard clearly explains that the cipher itself is cryptographically sound, but operational monitoring is classified as `MEDIUM` because of the system's extreme business criticality. This avoids misleading engineers into believing AES-256 is broken.

---

### Case 4: MD5 on Legacy Internal Script (Broken Primitive)
- **Finding**: `MD5` checksum in an unexposed developer script.
- **Inputs**:
  - Intrinsic Severity: `CRITICAL` (collision resistance broken).
  - Quantum Inputs: $QU = \text{LOW}$ ($0.00$).
  - Business Criticality: `LOW` ($0.00$).
  - Data Sensitivity: `LOW` ($0.00$).
  - External Exposure: `INTERNAL` ($0.00$).
- **Contextual Priority Calculation**: $\text{Score} = 0.00 \implies \text{LOW}$.
- **Final Risk Matrix Lookup**:
  - Intrinsic: `CRITICAL`
  - Context: `LOW`
  - Matrix Entry: **`CRITICAL`**
- **Outcome**: Overall Risk is `CRITICAL`. A completely broken algorithm cannot be demoted by internal or low-priority context.

---

### Case 5: RSA-2048 with Unknown Business Criticality (Handling Missing Data)
- **Finding**: `RSA-2048` in newly discovered repository service.
- **Inputs**:
  - Intrinsic Severity: `HIGH`.
  - Quantum Inputs: $X = 5, Y = 2, Z = 10 \implies QER = 0.70 \implies \text{MODERATE } (0.33)$.
  - Business Criticality: `UNKNOWN`.
  - Data Sensitivity: `HIGH` ($0.67$).
  - External Exposure: `EXTERNAL` ($0.67$).
- **Engine Behavior**:
  - Does **NOT** set $BC = 0.00$.
  - Computes provisional context over known weights ($0.40 + 0.20 + 0.15 = 0.75$):
    $$\text{Provisional Score} = \frac{0.40(0.33) + 0.20(0.67) + 0.15(0.67)}{0.75} = \frac{0.132 + 0.134 + 0.1005}{0.75} = 0.4886 \implies \text{MODERATE}$$
  - Matrix Entry: Intrinsic `HIGH` + Context `MODERATE` $\implies$ **`HIGH`**.
  - `unknown_factors` = `["business_criticality"]`.
  - `assessment_state` = **`UNCERTAIN`**.
- **Outcome**: The assessment indicates `HIGH` potential risk while explicitly informing the operator that business criticality could not be determined.

---

### Case 6: High Potential Risk with Low Evidential Confidence
- **Finding**: Static pattern match for `TripleDES` in legacy build artifact.
- **Inputs**:
  - Upstream Confidence: `confidence_score = 0.28`, `classification = UNKNOWN` (single weak dependency capability).
  - Intrinsic Severity: `HIGH` (Sweet32 vulnerability, deprecated).
  - Contextual Priority: `HIGH`.
- **Engine Behavior**:
  - Potential Risk: **`HIGH`** (from Matrix: Intrinsic `HIGH` + Context `HIGH`).
  - `confidence_score`: `0.28`.
  - `confidence_classification`: `UNKNOWN`.
  - `assessment_state`: **`UNCERTAIN`**.
- **Outcome**: The Risk Engine does **not** suppress the risk to `LOW`. It presents a clear triage alert: *"Potential HIGH Risk detected with UNKNOWN confidence. High-severity finding requires evidentiary verification."*

---

## 19. Explainability & Deterministic Narrative Generation

### 19.1 Explainability Architecture
Every `RiskAssessment` must generate a **deterministic, human-readable structured explanation**.
- **No LLMs are required or permitted for baseline explanation generation.**
- An LLM may be integrated later as an optional presentation layer, but the core explanation must be synthesized purely through deterministic string formatting of structured variables.

### 19.2 Required Explanation Components
The explanation string must contain nine structured audit items:
1. **Finding Summary**: Algorithm, operation, and file location.
2. **Intrinsic Severity Justification**: Policy registry classification and reference citation.
3. **Classical vs. Quantum Status**: Explicit statement separating classical attack surface from quantum vulnerability.
4. **Quantum Calculation Breakdown**: Explicit display of $X, Y, Z$, the computed $QER$, and urgency threshold.
5. **Contextual Factor Breakdown**: Individual values and normalization points for $QU, BC, DS, EE$.
6. **Contextual Priority Score**: Weighted sum arithmetic and qualitative classification.
7. **Severity Floor & Matrix Mapping**: Explicit statement of how the final classification was reached.
8. **Evidential Confidence Status**: Direct attribution of `ConfidenceResult`.
9. **Unknown Disclosures**: Itemized list of missing inputs and impact on assessment state.

---

## 20. Model Versioning & Evolution Governance

### 20.1 Version Identifier: `ECDAT_RISK_V1`
The model defined herein is the official baseline `ECDAT_RISK_V1`.

### 20.2 Invariant Change Control
Any modification to:
- Intrinsic severity classifications in the policy registry,
- Quantum Urgency equations or threshold intervals,
- Contextual factor weightings ($40/25/20/15$),
- Contextual normalization mapping values,
- Final Risk Decision Matrix cells,
- Assessment state transitions or unknown handling rules,

constitutes a **material model change**. Such changes require:
1. A formal Architecture Decision Record (ADR),
2. Release of a new versioned specification (`ECDAT_RISK_V2`),
3. Preservation of the `ECDAT_RISK_V1` strategy for backward compatibility and historical audit verification.

---

## 21. Conceptual Architecture & SOLID Strategy Pattern

The Risk Engine is designed under the **Single Responsibility** and **Open-Closed** principles, mirroring the replaceable strategy pattern established in the Confidence Engine:

```text
analysis/intelligence/risk/
├── __init__.py
├── base.py                 # Abstract Base Class: RiskStrategy
├── models.py               # Immutable domain models (RiskAssessment, RiskContext)
├── configuration.py        # Configurable weights, thresholds, policy paths
├── severity.py             # Policy registry loader & algorithm lookup
├── quantum_urgency.py      # Mosca formula & QER calculator
├── scoring.py              # Weighted contextual priority aggregator
├── classification.py       # Final risk matrix lookup & severity floor enforcer
├── explanation.py          # Deterministic explanation synthesizer
├── pipeline.py             # RiskPipeline coordinator
└── strategies/
    ├── __init__.py
    └── weighted_risk.py    # Concrete ECDAT_RISK_V1 implementation
```

### Extensibility & Replaceable Strategies
`RiskPipeline` delegates execution to an abstract `RiskStrategy` interface:
```python
# Conceptual Interface
class RiskStrategy(ABC):
    @abstractmethod
    def assess(self, confidence_result: ConfidenceResult, context: RiskContext) -> RiskAssessment:
        pass
```
Future strategies (e.g., `BayesianRiskStrategy`, `GraphRiskStrategy`, `MLRiskStrategy`) can be added without modifying the core pipeline orchestration.

---

## 22. What the Risk Engine Must NOT Do

To preserve architectural integrity, the Risk Engine is strictly prohibited from performing any of the following activities:
1. **Must NOT discover cryptography**: Discovery is strictly owned by `analysis/discovery/`.
2. **Must NOT collect evidence**: Evidential collection is strictly owned by `analysis/intelligence/evidence/`.
3. **Must NOT recalculate Confidence**: Evidential fusion is strictly owned by `analysis/intelligence/confidence/`.
4. **Must NOT select PQC algorithms**: PQC target algorithm selection (e.g., ML-KEM vs. SLH-DSA) is strictly owned by the future `PQCDecisionEngine`.
5. **Must NOT generate migration work breakdown structures**: Migration sequencing is strictly owned by the future `MigrationEngine`.
6. **Must NOT instrument runtime traffic**: Dynamic capture is strictly owned by the planned `RuntimeLayer`.
7. **Must NOT detect shadow cryptography or drift**: Drift analysis is performed by comparing temporal snapshots across versions.
8. **Must NOT generate CBOMs**: Bill of Materials synthesis is an output serialization layer.
9. **Must NOT use an LLM for classification**: Risk decisions must remain deterministic and auditable.
10. **Must NOT invent missing business or data context**: Missing context must be reported as `UNKNOWN`.
11. **Must NOT silently coerce `UNKNOWN` to `LOW`**: Epistemic uncertainty must be explicitly preserved.
12. **Must NOT multiply Risk by Confidence**: Consequence and evidential proof must remain separate.

---

## 23. Testing & Verification Requirements

When implemented, the Risk Engine test suite must provide comprehensive unit and property-based test coverage across all mathematical boundaries:

### 23.1 Boundary Condition Tests
1. **Contextual Priority Score Boundaries**:
   - $0.00$ (`LOW`)
   - $0.2499$ (`LOW`)
   - $0.2500$ (`MODERATE`)
   - $0.4999$ (`MODERATE`)
   - $0.5000$ (`HIGH`)
   - $0.7499$ (`HIGH`)
   - $0.7500$ (`CRITICAL`)
   - $1.0000$ (`CRITICAL`)
2. **Quantum Exposure Ratio Boundaries**:
   - $0.00$ (`LOW`)
   - $0.4999$ (`LOW`)
   - $0.5000$ (`MODERATE`)
   - $0.7499$ (`MODERATE`)
   - $0.7500$ (`HIGH`)
   - $0.9999$ (`HIGH`)
   - $1.0000$ (`CRITICAL`)
   - $> 1.00$ (e.g., $1.50$, $2.50$) (`CRITICAL`)
3. **Matrix Exhaustion**:
   - Explicit tests validating every single cell of the $4 \times 4$ Final Risk Matrix (16 test cases).
4. **Severity Floor Validation**:
   - Assert that Intrinsic `CRITICAL` yields Overall `CRITICAL` for all four contextual priority states.
   - Assert that Intrinsic `HIGH` yields Overall `HIGH` or `CRITICAL`, never dropping to `MEDIUM` or `LOW`.
5. **Zero and Extreme Quantum Values**:
   - $X = 0, Y = 0, Z = 10 \implies QER = 0.0 \implies \text{LOW}$.
   - $Z = 0$ (Handling division by zero safely $\implies$ raises explicit validation error or yields `UNKNOWN`).
   - Extreme lifetimes ($X = 100\text{ yrs}, Y = 10\text{ yrs}, Z = 5\text{ yrs} \implies QER = 22.0 \implies \text{CRITICAL}$).
6. **Missing Input Handling**:
   - Missing $X, Y$, or $Z \implies QU = \text{UNKNOWN}$, `unknown_factors` recorded.
   - Missing $BC, DS$, or $EE \implies$ Provisional scoring with `assessment_state = UNCERTAIN`.
   - All contextual factors missing $\implies$ Contextual Priority = `LOW` (contract-compatible placeholder), `assessment_state = UNCERTAIN`, missing factors tracked in `unknown_factors`, overall risk equals intrinsic severity via Severity Floor matrix lookup $(\text{Severity}, \text{LOW}) \to \text{Severity}$.
7. **Independence of Confidence**:
   - Identical finding evaluated under `Confidence = 1.00` vs. `Confidence = 0.05` produces identical `overall_risk_classification` while differing only in `confidence_score` and `assessment_state`.
8. **Policy Registry Determinism**:
   - Unknown algorithm string $\implies$ Intrinsic Severity `UNKNOWN`.
   - Verified MD5 $\implies$ `CRITICAL`, RSA $\implies$ `HIGH`, AES-256 $\implies$ `LOW`.
9. **Explanation Completeness**:
   - Explanation contains all 9 required structured tokens and strings.

---

## 24. Future Extensions & Research Roadmap (Post-MVP)

The following capabilities are reserved for future engine versions:
1. **Cryptographic Knowledge Graph Integration**:
   - Evaluating dependency centrality: A crypto library imported by 50 internal services incurs higher systemic blast radius than an isolated script.
   - Graph representation: `Application -> Service -> Endpoint -> Certificate -> Algorithm`.
2. **Crypto Agility Scoring (CARAF Alignment)**:
   - Quantifying implementation coupling: Hardcoded algorithm strings vs. configurable provider architectures (e.g., JCA/JCE providers).
3. **CMDB and Asset Tagging Connectors**:
   - Automated ingestion of business criticality and data classification tags from enterprise configuration management databases.
4. **Runtime Verification Differential**:
   - Cross-referencing static risk against live TLS intercept data: Flagging "Active Shadow Usage" when high-risk cryptography is detected in live handshakes but absent from source manifests.
5. **Temporal Drift Tracking**:
   - Snapshot-over-snapshot risk diffing: Tracking whether an application's net cryptographic risk posture is degrading or improving across releases.
6. **Bayesian and Machine Learning Risk Strategies**:
   - Training empirical risk models on large-scale, ground-truth-labeled enterprise incident datasets once sufficient verifiable telemetry exists.

---

## 25. Summary of Frozen Architectural Decisions

| Decision # | Core Architectural Element | Frozen Specification Summary |
| :---: | :--- | :--- |
| **FD 1** | **Intrinsic Severity** | Versioned deterministic policy registry. MD5=CRITICAL, SHA1=HIGH, 3DES=HIGH, RSA=HIGH, ECDSA=HIGH, ECDH=HIGH, AES256=LOW, SHA256=LOW. No LLM. Distinguish classical vs. quantum. |
| **FD 2** | **Quantum Urgency** | Continuous Mosca formula: $QER = (X + Y) / Z$. Thresholds: $<0.50$ (LOW), $[0.50, 0.75)$ (MODERATE), $[0.75, 1.00)$ (HIGH), $\ge 1.00$ (CRITICAL). Missing inputs $\to$ UNKNOWN. |
| **FD 3** | **Contextual Priority** | Weighted sum: $0.40 QU + 0.25 BC + 0.20 DS + 0.15 EE$. Normalization: LOW=0.00, MODERATE=0.33, HIGH=0.67, CRITICAL=1.00. Configurable baseline. |
| **FD 4** | **Context Thresholds** | $[0.00, 0.25)$ LOW, $[0.25, 0.50)$ MODERATE, $[0.50, 0.75)$ HIGH, $[0.75, 1.00]$ CRITICAL. |
| **FD 5** | **Final Risk Matrix** | $4 \times 4$ matrix combining Intrinsic Severity and Contextual Priority. **Severity floor**: Context escalates, never downgrades intrinsic severity. No MINIMAL category. |
| **FD 6** | **Confidence Separation** | Confidence is orthogonal. Never multiply Risk by Confidence. Never treat low confidence as low risk. Muted confidence results in UNCERTAIN state. |
| **FD 7** | **Unknown Handling** | Unknown $\neq$ Low. Explicit tracking in `unknown_factors`. Partial scoring allowed but must flag `assessment_state = UNCERTAIN`. |

---

## 26. References

1. **Mosca, M. (2015)**. *Cybersecurity in an Era with Quantum Computers: Will We Be Ready?* IACR Cryptology ePrint Archive, Report 2015/1075. [https://eprint.iacr.org/2015/1075](https://eprint.iacr.org/2015/1075)
2. **Global Risk Institute (2023)**. *An Updated Methodology for Quantum Risk Assessment*. [https://globalriskinstitute.org/publication/an-updated-methodology-for-quantum-risk-assessment/](https://globalriskinstitute.org/publication/an-updated-methodology-for-quantum-risk-assessment/)
3. **National Institute of Standards and Technology (2019)**. *Transitioning the Use of Cryptographic Algorithms and Key Lengths*. NIST Special Publication 800-131A Revision 2. [https://csrc.nist.gov/pubs/sp/800/131/a/r2/final](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final)
4. **National Institute of Standards and Technology (2012)**. *Guide for Conducting Risk Assessments*. NIST Special Publication 800-30 Revision 1. [https://csrc.nist.gov/pubs/sp/800/30/r1/final](https://csrc.nist.gov/pubs/sp/800/30/r1/final)
5. **National Institute of Standards and Technology (2024)**. *Transition to Post-Quantum Cryptography Standards*. NIST IR 8547 (Initial Public Draft). [https://csrc.nist.gov/pubs/ir/8547/ipd](https://csrc.nist.gov/pubs/ir/8547/ipd)
6. **National Institute of Standards and Technology (2024)**. *Post-Quantum Cryptography Standardization*. FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA). [https://csrc.nist.gov/projects/post-quantum-cryptography](https://csrc.nist.gov/projects/post-quantum-cryptography)
7. **NIST National Cybersecurity Center of Excellence (NCCoE)**. *Migration to Post-Quantum Cryptography*. [https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc](https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc)
8. **Oxford Journal of Cybersecurity (2021)**. *Crypto Agility Risk Assessment Framework (CARAF)*. Vol. 7, Issue 1. [https://academic.oup.com/cybersecurity/article/7/1/tyab013](https://academic.oup.com/cybersecurity/article/7/1/tyab013)
9. **Comcast CARAF Project (2021)**. *Crypto Agility Risk Assessment Framework Reference Implementation*. [https://github.com/Comcast/CARAF](https://github.com/Comcast/CARAF)
10. **Shafer, G. (1976)**. *A Mathematical Theory of Evidence*. Princeton University Press.

