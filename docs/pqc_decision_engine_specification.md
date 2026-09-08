# ECDAT PQC Decision Engine: Methodology, Decision Matrix & Proposed Contract

**ECDAT — Enterprise Cryptographic Discovery & Analysis Tool**
**Smart India Hackathon 2026 | Problem Statement 164**

---

## 0. Status of This Document

**This is a research and design document, not an implementation.** No code under
`analysis/` is created or modified by this document. Per explicit instruction, the
PQC Decision Engine will only be implemented after this methodology, decision
matrix, contract proposal, and golden test cases are reviewed and agreed upon.

Throughout this document, every non-trivial claim is tagged with one of three
labels so the reasoning is auditable and defensible:

- **[NIST-GROUNDED]** — directly supported by a cited NIST publication (FIPS,
  SP, IR) or an equivalent authoritative standard.
- **[ECDAT DESIGN DECISION]** — an engineering policy choice made by this
  project. Reasonable, but not mandated by any standard. Subject to review.
- **[OPEN DECISION]** — genuinely ambiguous in the standards or in the current
  ECDAT architecture. Explicitly not resolved here; flagged for team decision.

This mirrors the same discipline `docs/risk_model_specification.md` used for its
own Citation Boundary Disclaimer (see that document, Section 7 note) and is
applied here with the same rigor.

---

## 1. Document Overview & Metadata

| Metadata Attribute | Value |
| :--- | :--- |
| **Document Title** | ECDAT PQC Decision Engine Specification |
| **Document Type** | Research, Methodology & Proposed Contract (Pre-Implementation) |
| **Target Engine Version** | `ECDAT_PQC_V1` (proposed) |
| **Implementation Status** | **Proposed / Awaiting Review** — no code exists yet |
| **Upstream Dependencies** | `CryptoFinding` (`analysis/normalization/findings.py`), `RiskAssessment` (`analysis/intelligence/contracts/risk_contract.py`) |
| **Downstream Consumers (Future)** | Migration Intelligence, Executive Dashboard, CBOM export |
| **Authoritative Scope** | Mapping a quantum-vulnerable cryptographic finding + its operation to a NIST-standardized PQC migration action, with explicit priority pass-through from the Risk Engine |

---

## 2. Purpose

The PQC Decision Engine answers exactly one question:

> *"Given a cryptographic finding and its risk assessment, what post-quantum
> migration action should ECDAT recommend?"*

It does **not** decide how dangerous a finding is (that is the Risk Engine's job,
already frozen as `ECDAT_RISK_V1`) and it does **not** implement any
cryptographic primitive. It is a **decision and recommendation engine** that sits
strictly downstream of Risk:

```text
CryptoFinding + ConfidenceResult + RiskAssessment
                    ↓
         PQC Decision Engine (ECDAT_PQC_V1, proposed)
                    ↓
              PQCRecommendation (proposed)
                    ↓
   Future Migration Intelligence / CBOM / Dashboard
```

---

## 3. Explicit Non-Goals (Confirmed Before Any Design Work)

The PQC Engine must **NOT**:

1. Recompute `cryptographic_severity`, `quantum_urgency`, `quantum_exposure_ratio`,
   `contextual_priority_score`/`classification`, `overall_risk_classification`,
   `confidence_score`, or `confidence_classification`. These are read-only inputs.
2. Re-run Dempster-Shafer evidence fusion or re-derive `ConfidenceResult`.
3. Modify, wrap, or "improve" the `RiskAssessment` object in any way.
4. Implement ML-KEM, ML-DSA, SLH-DSA, or any cryptographic primitive, encryption,
   signing, or key-generation routine.
5. Perform migration work-breakdown, sequencing, or effort estimation (that is the
   future Migration Engine's job).
6. Use an LLM for the core decision logic. Like the Risk Engine, the mapping must
   be deterministic, versioned, and auditable **[ECDAT DESIGN DECISION — inherited
   directly from Risk Engine Principle 5 and Section 22.9]**.
7. Silently guess a single answer when the algorithm or operation is unknown or
   ambiguous (see Section 12).

---

## 4. Core Design Principles

### Principle 1: Operation-Driven Mapping, Not Algorithm-Name Mapping
The same algorithm can serve structurally different cryptographic roles (RSA
signs *and* wraps keys; ECDH only ever agrees keys; ECDSA only ever signs). The
PQC target depends on **what the algorithm is doing** (`CryptoFinding.operation`),
not on the algorithm name in isolation. This is the central methodological
requirement of this document and is treated as non-negotiable.

### Principle 2: Strict Read-Only Consumption of Risk
The PQC Engine reads `RiskAssessment` fields but never writes new risk
judgments. Its own `migration_priority` output field is a **direct pass-through**
of `overall_risk_classification` — never an independently computed score. See
Section 13.

### Principle 3: Explicit Ambiguity Over Silent Inference
When the operation or algorithm cannot unambiguously resolve to one PQC target,
the engine presents multiple candidates or an explicit "requires manual review"
flag rather than picking one guess. This directly extends the Risk Engine's own
"Unknown ≠ Low" principle (Risk Spec Section 15) into "Unknown/ambiguous ≠
arbitrary PQC choice" **[ECDAT DESIGN DECISION]**.

### Principle 4: Scope Boundary — Quantum Vulnerability Only
The PQC Engine's scope is *post-quantum* migration. A **classical** cryptographic
weakness (MD5 collisions, SHA-1 collisions, DES/3DES small block size) is not a
quantum-migration question at all — Shor's and Grover's algorithms are irrelevant
to why those primitives are broken. The Risk Engine has already correctly
classified these as `HIGH`/`CRITICAL` intrinsic severity (Risk Spec Section 9.4);
the PQC Engine must not invent a "PQC replacement" for a purely classical failure,
because none exists. This mirrors the Risk Spec's own explicit warning
(Section 9.4, "Policy Enforcement") not to conflate classical weakness with
quantum vulnerability — applied here in the opposite direction.

### Principle 5: Every Mapping Is Traceable
Every cell in the decision matrix (Section 9) carries a citation or an explicit
`[ECDAT DESIGN DECISION]` / `[OPEN DECISION]` label. No mapping is asserted as
self-evidently correct.

---

## 5. Research Foundation & Standards

1. **FIPS 203 (2024)** — *Module-Lattice-Based Key-Encapsulation Mechanism
   Standard (ML-KEM)*. NIST. Defines ML-KEM as a KEM for establishing a shared
   secret between two parties. **[NIST-GROUNDED]** basis for all
   "key establishment → ML-KEM" mappings.
2. **FIPS 204 (2024)** — *Module-Lattice-Based Digital Signature Standard
   (ML-DSA)*. NIST. Defines ML-DSA as the primary general-purpose post-quantum
   digital signature standard. **[NIST-GROUNDED]** basis for
   "signing/authentication → ML-DSA" mappings.
3. **FIPS 205 (2024)** — *Stateless Hash-Based Digital Signature Standard
   (SLH-DSA)*. NIST. Standardized specifically to provide a signature mechanism
   whose security rests on hash-function security rather than structured-lattice
   hardness, as an explicit diversification/hedge option alongside ML-DSA.
   **[NIST-GROUNDED]** basis for "SLH-DSA as an alternate, not universal
   default, signature candidate."
4. **NIST IR 8547 (Initial Public Draft, 2024)** — *Transition to Post-Quantum
   Cryptography Standards*. Specifies migration roadmaps from RSA/ECDSA/ECDH/DH
   to ML-KEM/ML-DSA/SLH-DSA. **[NIST-GROUNDED]** basis for treating RSA, ECDSA,
   ECDH, and (by extension) finite-field DH as quantum-vulnerable and in-scope
   for migration.
5. **NIST SP 800-56B Rev. 2 (2019)** — *Recommendation for Pair-Wise
   Key-Establishment Using Integer Factorization Cryptography*. Governs RSA used
   for **key establishment** (key transport / key wrapping) as a distinct
   standards track from RSA digital signatures. **[NIST-GROUNDED]** basis for
   this document's treatment of `RSA + ENCRYPT/DECRYPT` as a key-establishment
   role rather than a bulk-encryption role (see Section 8.2).
6. **FIPS 186-5 (2023)** — *Digital Signature Standard (DSS)*. Governs RSA and
   ECDSA used for **signatures**, as the counterpart standards track to SP
   800-56B. Reinforces the same RSA role-split cited above. **[NIST-GROUNDED]**.
7. **NIST SP 800-131A Rev. 2 (2019)** — *Transitioning the Use of Cryptographic
   Algorithms and Key Lengths*. Already the primary citation for MD5/SHA-1/3DES
   classical deprecation in the Risk Engine spec; reused here only to justify
   *excluding* these from PQC scope (Section 11). **[NIST-GROUNDED]**.
8. **NIST PQC FAQ / CSRC PQC Project pages (ongoing)** — General guidance that
   Grover's algorithm provides only a quadratic (not exponential) speedup
   against symmetric ciphers and hash functions, so AES-256 and SHA-256 retain
   adequate security margins and are not part of the FIPS 203/204/205
   replacement scope. **[NIST-GROUNDED]** basis for Section 11.
9. **NIST NCCoE — Migration to Post-Quantum Cryptography** project. Discusses
   hybrid (classical + PQC) key exchange as a risk-mitigation transition
   strategy during the early PQC rollout period. **[NIST-GROUNDED]** directional
   support for the `HYBRID_TRANSITIONAL` migration strategy (Section 10);
   the specific rule for when ECDAT defaults to it is **[ECDAT DESIGN DECISION]**.
10. **IETF draft-ietf-tls-hybrid-design** and public hybrid KEX deployments
    (e.g., X25519Kyber768 in mainstream browsers/TLS stacks) — industry-practice
    corroboration that hybrid key exchange is a real, currently-deployed
    transition pattern, not a hypothetical. Cited as **supporting industry
    practice**, not a NIST standard itself.
11. **`docs/risk_model_specification.md`** (ECDAT, frozen `ECDAT_RISK_V1`) —
    upstream contract and design-principle precedent this document deliberately
    mirrors in structure and rigor.

> **Citation Boundary Disclaimer** (mirroring Risk Spec Section 7 note): ECDAT
> does not claim NIST mandates the *exact* trigger thresholds used below (e.g.,
> when to surface SLH-DSA as an alternate, or when to default to hybrid vs pure
> PQC). NIST establishes *what the algorithms are for*; ECDAT's specific
> selection policy on top of that is engineering judgment, labeled as such.

---

## 6. Relationship to Upstream Contracts

### 6.1 `CryptoFinding` fields consumed (read-only)
From `analysis/normalization/findings.py` (frozen, Discovery-owned):
`algorithm`, `variant`, `operation`, `purpose`, `file`, `id`. The PQC Engine
never writes to or reconstructs a `CryptoFinding`.

### 6.2 `RiskAssessment` fields consumed (read-only)
From `analysis/intelligence/contracts/risk_contract.py` (frozen,
`ECDAT_RISK_V1`): `overall_risk_classification`, `quantum_urgency`,
`quantum_exposure_ratio`, `assessment_state`, `confidence_score`,
`confidence_classification`, `finding_id`. The PQC Engine never modifies any of
these values; it only reads and republishes selected ones (see Section 13).

### 6.3 Why the PQC Engine needs its *own* quantum-vulnerability lookup
This is an important architectural clarification. `RiskAssessment` exposes
`quantum_urgency` (a **temporal/contextual** derived value — it can legitimately
be `LOW` for a quantum-vulnerable algorithm if the organization's exposure
ratio is small) and `cryptographic_severity` (a **general** severity value that
also captures purely classical weaknesses like MD5). Neither field is a clean
"is this algorithm/operation broken by Shor's or Grover's algorithm, yes or no"
signal on its own.

The PQC Engine therefore maintains its **own small, independently versioned**
quantum-vulnerability classification (Section 7) — conceptually overlapping with
metadata the Risk Engine's internal policy registry already tracks
(`quantum_security_status`, per Risk Spec Section 9.1), but that metadata is
**not exposed** on the frozen `RiskAssessment` output contract, so it cannot be
consumed directly. **[ECDAT DESIGN DECISION, flagged as OPEN DECISION for
coordination]**: this creates two independently maintained tables that must
agree on basic facts (e.g., "RSA is Shor-broken"). We recommend the team
consider, as a follow-up architectural item, whether to factor out a single
shared "quantum hardness assumption registry" consumed by both the Risk Engine
and the PQC Engine, to prevent silent drift if a new algorithm is ever added to
one table and not the other. This is **not resolved in this document** and is
listed again in Section 18.

---

## 7. Quantum Vulnerability Classification Methodology

Cryptographic mechanisms fall into exactly three categories relevant to PQC
migration **[NIST-GROUNDED — this three-way split is the standard framing used
throughout NIST IR 8547 and the PQC FAQ]**:

| Category | Underlying Math | Quantum Attack | Consequence |
| :--- | :--- | :--- | :--- |
| **Shor-broken public-key primitives** | Integer factorization (RSA) or discrete logarithm (DSA, ECDSA, DH, ECDH) | Shor's algorithm solves both in polynomial time on a CRQC | Completely broken; no key-length increase can fix this. Requires an **algorithm replacement** (ML-KEM / ML-DSA / SLH-DSA). |
| **Grover-weakened symmetric primitives** | Exhaustive key/preimage search (AES, SHA-2 family) | Grover's algorithm gives only a quadratic speedup | Not broken; effective security is *halved in exponent* (e.g., AES-256 → 128-bit post-quantum margin). Requires, at most, a **key/output-length adequacy check**, never an algorithm replacement. |
| **Classically broken primitives** | Collision/structural weaknesses unrelated to quantum computing (MD5, SHA-1, single DES, 3DES/Sweet32) | Not a quantum concern; already broken today | Out of PQC Engine scope entirely. Already correctly flagged by the Risk Engine as `HIGH`/`CRITICAL` intrinsic severity via classical criteria. |

This table is the foundation for the `quantum_vulnerability_status` field in the
proposed contract (Section 15): `QUANTUM_VULNERABLE` (row 1),
`NOT_QUANTUM_VULNERABLE` (row 2), `CLASSICAL_WEAKNESS_ONLY` (row 3), or
`UNKNOWN` (algorithm unrecognized).

---

## 8. Operation-Aware Mapping Methodology

This section walks through the reasoning that Section 9's matrix encodes. The
key move is: **first ask what mathematical role the operation plays, then pick
the PQC family that replaces that role** — never map straight from algorithm
name to PQC name.

### 8.1 Signing / Authentication role → ML-DSA family
`operation ∈ {SIGN, VERIFY}` on a Shor-broken algorithm (RSA, ECDSA) is a
digital-signature role. **[NIST-GROUNDED]**: FIPS 204 is titled and scoped
exactly for this role. Primary candidate: **ML-DSA**. See Section 10 for when
**SLH-DSA** is additionally surfaced as an alternate.

### 8.2 Key establishment role → ML-KEM
`operation ∈ {KEY_AGREEMENT}` (ECDH, DH) is unambiguously a key-establishment
role. **[NIST-GROUNDED]** basis: FIPS 203.

`operation ∈ {ENCRYPT, DECRYPT}` on **RSA specifically** requires an additional
inference step: RSA's message-size limits mean it is essentially never used to
encrypt bulk application data directly — in real deployments RSA-OAEP/PKCS1
"encryption" almost always wraps a symmetric key or session secret. NIST codifies
this exact distinction by governing RSA key-transport under **SP 800-56B Rev. 2**
separately from RSA signatures under **FIPS 186-5**. **[NIST-GROUNDED, with
one ECDAT inference layered on top]**: ECDAT treats `RSA + ENCRYPT/DECRYPT` as
a key-establishment role and maps it to ML-KEM, on the grounds that this
matches SP 800-56B's own framing of what RSA "encryption" is used for in
practice. This inference is reasonable but is explicitly not something FIPS
itself states in these exact words — it is our reading of the standards
structure, so it is labeled **[ECDAT DESIGN DECISION, standards-informed]**.

### 8.3 Key generation role → resolved *only* when the algorithm is single-role
`operation == KEY_GENERATION` alone does not tell you what the key will be used
for — **unless the algorithm itself only has one possible role**.

- `ECDSA + KEY_GENERATION` is unambiguous: ECDSA has no encryption/key-agreement
  mode, so any ECDSA key pair is being generated for signing. → resolves
  directly to `MIGRATE_TO_SIGNATURE_PQC`. **[ECDAT DESIGN DECISION, but
  mathematically forced, not a guess]**.
- `ECDH + KEY_GENERATION` is unambiguous for the same reason in the opposite
  direction → resolves to `MIGRATE_TO_KEY_ESTABLISHMENT_PQC`.
- `RSA + KEY_GENERATION` is **genuinely ambiguous** — an RSA key pair can go on
  to sign or to receive key-wrapped material, and nothing in the
  `KEY_GENERATION` finding itself distinguishes these. → this is the canonical
  case for presenting **multiple candidates** (Section 10) rather than guessing.
  **[ECDAT DESIGN DECISION]**.

### 8.4 Operation explicitly `UNKNOWN`
When Discovery/normalization itself could not determine the operation
(`CryptoFinding.operation == "UNKNOWN"`, the sentinel defined in
`analysis/normalization/findings.py`), ECDAT does **not** attempt to infer a
role even for single-role algorithms like ECDSA/ECDH. This is deliberately more
conservative than Section 8.3's key-generation handling: `UNKNOWN` specifically
signals that the upstream layer itself lost operational context, which is
precisely the situation where an automated PQC guess is least trustworthy.
**[ECDAT DESIGN DECISION]** — flagged as `UNKNOWN_OPERATION`, always requiring
manual review, never resolved by algorithm-only inference, even where that
inference would be technically valid per Section 8.3.

### 8.5 Structurally nonsensical combinations
Some `(algorithm, operation)` pairs cannot occur in real cryptography (e.g.,
`ECDH + SIGN` — ECDH has no signing mode at all). If such a pair is ever seen
(most likely a Discovery/normalization edge case or a future scanner bug), the
PQC Engine must not silently map it to *anything* — it should surface as
`UNSUPPORTED_COMBINATION`, an explicit anomaly for investigation.
**[ECDAT DESIGN DECISION]** — this is a sanity/defensive layer, not a
standards question.

---

## 9. The Decision Matrix

Scope note: rows are defined for every algorithm currently in Discovery's frozen
`CANONICAL_ALGORITHMS` set (`analysis/normalization/findings.py`) — `RSA`,
`ECDSA`, `ECDH`, `AES`, `DES`, `TripleDES`, `MD5`, `SHA1`, `SHA256` — crossed
with the frozen `CANONICAL_OPERATIONS` set. Plain (finite-field) `DH` is not
currently emitted by Discovery's canonical algorithm set at all; it is included
below **for forward compatibility only**, marked accordingly.

| # | Algorithm | Operation | Quantum Vulnerability | Recommended Action | Primary Candidate | Alternate(s) | Migration Strategy | Basis |
| :-: | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | RSA | SIGN / VERIFY | QUANTUM_VULNERABLE | `MIGRATE_TO_SIGNATURE_PQC` | ML-DSA | SLH-DSA (conditional, §10) | PURE_PQC | FIPS 204, FIPS 186-5, NIST IR 8547 **[NIST-GROUNDED]** |
| 2 | RSA | ENCRYPT / DECRYPT | QUANTUM_VULNERABLE | `MIGRATE_TO_KEY_ESTABLISHMENT_PQC` | ML-KEM | — | HYBRID_TRANSITIONAL (default) | FIPS 203, SP 800-56B Rev.2, NIST IR 8547 **[NIST-GROUNDED + §8.2 inference]** |
| 3 | RSA | KEY_AGREEMENT | QUANTUM_VULNERABLE | `MIGRATE_TO_KEY_ESTABLISHMENT_PQC` | ML-KEM | — | HYBRID_TRANSITIONAL | Operation is authoritative even though atypical for RSA **[ECDAT DESIGN DECISION]** |
| 4 | RSA | KEY_GENERATION | QUANTUM_VULNERABLE (role ambiguous) | `ROLE_AMBIGUOUS_MULTIPLE_CANDIDATES` | — | ML-KEM, ML-DSA (both, unordered) | N/A pending review | §8.3 **[ECDAT DESIGN DECISION]** |
| 5 | RSA | UNKNOWN | QUANTUM_VULNERABLE (unresolved) | `UNKNOWN_OPERATION` | — | — | N/A | §8.4 **[ECDAT DESIGN DECISION]** |
| 6 | ECDSA | SIGN / VERIFY | QUANTUM_VULNERABLE | `MIGRATE_TO_SIGNATURE_PQC` | ML-DSA | SLH-DSA (conditional, §10) | PURE_PQC | FIPS 204, NIST IR 8547 **[NIST-GROUNDED]** |
| 7 | ECDSA | KEY_GENERATION | QUANTUM_VULNERABLE | `MIGRATE_TO_SIGNATURE_PQC` | ML-DSA | SLH-DSA (conditional, §10) | PURE_PQC | Single-role algorithm, §8.3 **[ECDAT DESIGN DECISION, math-forced]** |
| 8 | ECDSA | ENCRYPT / DECRYPT / KEY_AGREEMENT | N/A | `UNSUPPORTED_COMBINATION` | — | — | N/A | §8.5 **[ECDAT DESIGN DECISION]** |
| 9 | ECDSA | UNKNOWN | QUANTUM_VULNERABLE (unresolved) | `UNKNOWN_OPERATION` | — | — | N/A | §8.4 **[ECDAT DESIGN DECISION]** |
| 10 | ECDH | KEY_AGREEMENT | QUANTUM_VULNERABLE | `MIGRATE_TO_KEY_ESTABLISHMENT_PQC` | ML-KEM | — | HYBRID_TRANSITIONAL (default) | FIPS 203, NIST IR 8547 **[NIST-GROUNDED]** |
| 11 | ECDH | ENCRYPT / DECRYPT | QUANTUM_VULNERABLE | `MIGRATE_TO_KEY_ESTABLISHMENT_PQC` | ML-KEM | — | HYBRID_TRANSITIONAL | ECDH's only real role is key establishment regardless of scanner-assigned operation label **[ECDAT DESIGN DECISION]** |
| 12 | ECDH | KEY_GENERATION | QUANTUM_VULNERABLE | `MIGRATE_TO_KEY_ESTABLISHMENT_PQC` | ML-KEM | — | HYBRID_TRANSITIONAL | Single-role algorithm, §8.3 **[ECDAT DESIGN DECISION, math-forced]** |
| 13 | ECDH | SIGN / VERIFY | N/A | `UNSUPPORTED_COMBINATION` | — | — | N/A | §8.5 **[ECDAT DESIGN DECISION]** |
| 14 | ECDH | UNKNOWN | QUANTUM_VULNERABLE (unresolved) | `UNKNOWN_OPERATION` | — | — | N/A | §8.4 **[ECDAT DESIGN DECISION]** |
| 15 | DH *(forward-compat only — not yet in Discovery's canonical set)* | KEY_AGREEMENT | QUANTUM_VULNERABLE | `MIGRATE_TO_KEY_ESTABLISHMENT_PQC` | ML-KEM | — | HYBRID_TRANSITIONAL | Discrete-log broken by Shor's algorithm regardless of group representation, FIPS 203, NIST IR 8547 **[NIST-GROUNDED]**; not currently reachable — **[OPEN DECISION: coordinate with Discovery owner if/when plain DH detection is added]** |
| 16 | AES | any (variant ≥ 256) | NOT_QUANTUM_VULNERABLE | `NO_PQC_MIGRATION_REQUIRED` | — | — | N/A | Grover margin sufficient, NIST PQC FAQ **[NIST-GROUNDED]** |
| 17 | AES | any (variant < 256 or unspecified) | NOT_QUANTUM_VULNERABLE (reduced margin) | `SYMMETRIC_KEY_LENGTH_REVIEW` | — | — | N/A | Recommend AES-256 for long-lived data; NIST PQC FAQ Grover-margin guidance **[NIST-GROUNDED guidance, ECDAT threshold choice of "256" as the review trigger is [ECDAT DESIGN DECISION]]** |
| 18 | DES | any | N/A (classical) | `NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY` | — | — | N/A | Already broken classically; not a quantum question. **[ECDAT DESIGN DECISION]** — note: single DES is not explicitly enumerated in the Risk Engine's V1 policy registry table (Risk Spec §9.3); flagged in §18 as a coordination item, not something this document can resolve unilaterally. |
| 19 | TripleDES | any | N/A (classical, Sweet32) | `NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY` | — | — | N/A | Risk Spec §9.3 already classifies as classical/Sweet32 `HIGH`; supplementary note that its ~56-bit Grover-reduced margin is also inadequate long-term, but this does not change the action category **[ECDAT DESIGN DECISION]** |
| 20 | MD5 | any | N/A (classical) | `NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY` | — | — | N/A | Risk Spec §9.3, NIST SP 800-131A Rev.2 **[NIST-GROUNDED for classical status; PQC-scope exclusion is [ECDAT DESIGN DECISION]]** |
| 21 | SHA1 | any | N/A (classical) | `NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY` | — | — | N/A | Same as MD5. See §11.3 for the important note on SHA-1-inside-a-signature. |
| 22 | SHA256 | any | NOT_QUANTUM_VULNERABLE | `NO_PQC_MIGRATION_REQUIRED` | — | — | N/A | NIST PQC FAQ Grover-margin guidance **[NIST-GROUNDED]** |
| 23 | *(unrecognized string)* | any | UNKNOWN | `UNKNOWN_ALGORITHM` | — | — | N/A | `canonicalize_algorithm()` falls through to the raw string when unrecognized (verified against `analysis/normalization/findings.py`); PQC Engine must not guess **[ECDAT DESIGN DECISION]** |

---

## 10. Multiple-Candidate Policy

Three distinct situations produce more than one PQC candidate or an explicit
non-choice, and they must not be conflated:

### 10.1 Genuine role ambiguity (forced, not optional)
`RSA + KEY_GENERATION` (row 4): both ML-KEM and ML-DSA are listed as candidates
with `requires_manual_review = true` because the finding itself cannot resolve
which role applies. This is not a "hedge" — it is a statement that ECDAT does
not yet know enough to pick one. **[ECDAT DESIGN DECISION]**.

### 10.2 Deliberate algorithmic diversification hedge (signatures only)
NIST standardized SLH-DSA specifically to offer a signature scheme whose
security does not depend on the structured-lattice assumption underlying
ML-DSA — an explicit, stated diversification goal **[NIST-GROUNDED, per FIPS
205's own background rationale and CSRC PQC project materials]**. ECDAT
therefore defines the **SLH-DSA Alternate Surfacing Rule**:

> When `recommended_action == MIGRATE_TO_SIGNATURE_PQC` **and**
> `migration_priority ∈ {HIGH, CRITICAL}` (i.e., the pass-through
> `overall_risk_classification` is HIGH or CRITICAL — see Section 13), SLH-DSA
> is surfaced as an `alternate_candidate` alongside the primary ML-DSA
> recommendation. For LOW/MEDIUM priority signature findings, only ML-DSA is
> returned, to avoid over-alerting on low-priority findings.

The *existence* of SLH-DSA as a legitimate alternate is NIST-grounded; the
*exact HIGH/CRITICAL threshold trigger* is **[ECDAT DESIGN DECISION]**, explicitly
open for review and easy to recalibrate without touching the underlying
standards mapping.

### 10.3 Migration strategy choice (pure vs. hybrid) — an orthogonal axis
For key-establishment recommendations, `migration_strategy` defaults to
`HYBRID_TRANSITIONAL` (classical ECDH/RSA key exchange combined with ML-KEM)
rather than `PURE_PQC`, reflecting NIST NCCoE's and IETF's documented
transition-period risk mitigation practice **[NIST-GROUNDED directionally]**.
The default-to-hybrid *policy itself* is **[ECDAT DESIGN DECISION]** — a future
configuration flag (e.g., "organization has completed PQC validation, prefer
pure PQC") is listed as an **[OPEN DECISION]** for a later version, not designed
here.

Signature recommendations default to `PURE_PQC` because mature hybrid-signature
combiner standards are less established industry-wide at the time of writing
**[OPEN DECISION — revisit if/when a hybrid signature combiner standard
matures]**.

---

## 11. Symmetric & Hash Algorithm Handling (Scope Boundary)

### 11.1 AES
Not part of the FIPS 203/204/205 replacement scope at all — there is no NIST
PQC symmetric cipher, because Grover's algorithm only halves the effective
security exponent, not eliminates it **[NIST-GROUNDED]**. The PQC Engine's only
action for AES is a **key-length adequacy signal**, structurally distinct from
a "migrate to X" recommendation:
- variant ≥ 256 → `NO_PQC_MIGRATION_REQUIRED`.
- variant < 256 (e.g., AES-128) or unspecified → `SYMMETRIC_KEY_LENGTH_REVIEW`,
  suggesting AES-256 for new/long-lived-data designs. This is advisory, not a
  PQC migration in the FIPS 203/204/205 sense, and the contract's
  `primary_candidate` field is left `null` for this action to avoid implying a
  named PQC standard applies.

### 11.2 SHA-256
Same reasoning as AES: preimage/collision resistance under Grover drops from
2^256/2^128 to 2^128/2^64-equivalent respectively, which remains an accepted
security margin **[NIST-GROUNDED, NIST PQC FAQ]**. → `NO_PQC_MIGRATION_REQUIRED`.

### 11.3 SHA-1 and MD5 — explicitly out of PQC scope
SHA-1 and MD5 are broken **classically** (collision attacks), which has nothing
to do with quantum computing. Per Principle 4 (Section 4), the PQC Engine
returns `NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY` and explicitly defers to the
Risk Engine's already-correct classical severity classification rather than
inventing a "quantum-safe hash migration" recommendation that no standard
defines.

**Verified cross-check with Discovery's actual implementation**: a hash
algorithm used purely as the internal digest inside a signature call (e.g.
`SHA256` inside `private_key.sign(data, padding.PSS(...), hashes.SHA256())`) is
**not** emitted as a separate standalone `HASH` finding by the current Python
scanner — `analysis/discovery/scanners/python_scanner.py`'s
`is_inside_signature_or_cipher()` check suppresses it. This means a
"SHA1withRSA"-style signature scenario naturally decomposes into a single
`RSA + SIGN` finding at the Discovery layer, not a spurious extra `SHA1 + HASH`
finding requiring special-casing here. This was confirmed by reading the
scanner source directly, not assumed.

### 11.4 TripleDES and DES
Both are classically broken (Sweet32 for 3DES; brute-force/legacy status for
single DES) — `NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY`. See Section 9, rows 18–19,
and the coordination note in Section 18 about the Risk Engine's V1 registry not
explicitly enumerating single DES.

---

## 12. Unknown & Unsupported Handling Rules — Consolidated

| Condition | `recommended_action` | `requires_manual_review` | Candidates returned |
| :--- | :--- | :--- | :--- |
| Algorithm not recognized by the PQC registry (`canonicalize_algorithm()` returns an unrecognized raw string) | `UNKNOWN_ALGORITHM` | `true` | none |
| Algorithm recognized and quantum-vulnerable, but `operation == "UNKNOWN"` | `UNKNOWN_OPERATION` | `true` | none |
| Algorithm recognized, quantum-vulnerable, operation recognized but role-ambiguous (RSA + KEY_GENERATION) | `ROLE_AMBIGUOUS_MULTIPLE_CANDIDATES` | `true` | ML-KEM, ML-DSA |
| `(algorithm, operation)` pair is structurally impossible (ECDH+SIGN, ECDSA+ENCRYPT, etc.) | `UNSUPPORTED_COMBINATION` | `true` | none |

All four states share the same governing rule, stated once so it cannot drift
per-branch: **the engine never fabricates a primary candidate when it lacks a
deterministic basis for one.** This is the direct PQC-domain analogue of the
Risk Engine's own Principle 4 ("Unknown ≠ Low").

---

## 13. Migration Priority: Pass-Through, Never Recomputation

`migration_priority` is defined as a **literal, unmodified copy** of
`RiskAssessment.overall_risk_classification` for any finding where a PQC action
applies (rows with `recommended_action` in
`{MIGRATE_TO_SIGNATURE_PQC, MIGRATE_TO_KEY_ESTABLISHMENT_PQC,
ROLE_AMBIGUOUS_MULTIPLE_CANDIDATES}`). For all other actions
(`NO_PQC_MIGRATION_REQUIRED`, `SYMMETRIC_KEY_LENGTH_REVIEW`,
`NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY`, `UNKNOWN_*`,
`UNSUPPORTED_COMBINATION`), `migration_priority` is set to the sentinel value
`NOT_APPLICABLE` — there is no PQC migration to prioritize.

The PQC Engine additionally republishes (never recomputes) `assessment_state`
from `RiskAssessment` as `risk_assessment_state`, so a downstream reader can see
whether the priority number itself rests on complete information.

**Explicit "Must Not" list (directly extending Risk Spec Section 22 and Section
14.2's prohibitions into the PQC layer):**
1. Must NOT compute a second, independent priority score from QER, confidence,
   or any other raw factor.
2. Must NOT multiply, average, or otherwise combine `overall_risk_classification`
   with `confidence_score` — confidence and risk remain orthogonal all the way
   through the pipeline, exactly as Risk Spec Section 14 mandates upstream.
3. Must NOT suppress or downgrade a recommendation because confidence is low;
   it must instead surface the low confidence in the explanation and leave
   `risk_assessment_state`/`confidence_classification` visible (see golden test
   case in Section 17 exercising this).
4. Must NOT invent a `migration_priority` value not literally present in
   `ALLOWED_OVERALL_RISKS` plus the single `NOT_APPLICABLE` sentinel this
   document adds.

---

## 14. Explainability Requirements

Every `PQCRecommendation` must generate a **deterministic, human-readable**
explanation (no LLM in the core decision path, mirroring Risk Spec Section 19.1)
containing these nine structured components, directly modeled on the Risk
Engine's own nine-part explanation structure (Risk Spec Section 19.2):

1. **Finding summary**: algorithm, variant, operation, file location (from
   `CryptoFinding`).
2. **Quantum vulnerability classification and rationale**, with citation
   (Section 7 category + why).
3. **Operation-based reasoning statement**: an explicit sentence naming the
   *operation* as the basis for the choice (e.g., "this recommendation is based
   on the KEY_AGREEMENT operation, not the ECDH algorithm name alone") —
   directly satisfying the user's core requirement that the explanation must
   show purpose-driven, not name-driven, reasoning.
4. **Recommended PQC mechanism(s)**: primary candidate and any alternates, each
   tied to its FIPS number.
5. **Migration strategy**: pure vs. hybrid-transitional, where applicable, with
   rationale.
6. **Migration priority**: the pass-through value, plus the upstream
   `quantum_urgency`/`quantum_exposure_ratio` for context (never recomputed,
   always attributed to the Risk Engine).
7. **Evidential confidence attribution**: direct pass-through of
   `confidence_score`/`confidence_classification`, exactly as Risk Spec Section
   14.3 does for risk.
8. **Unknown/ambiguity disclosures**: itemized list of what could not be
   determined and why multiple candidates (if any) are shown.
9. **Non-implementation disclaimer**: explicit statement that this is a
   recommendation only; ECDAT performs no cryptographic implementation, key
   generation, signing, or encryption.

---

## 15. Proposed `PQCRecommendation` Contract (Conceptual — Not Implementation Code)

```python
# Conceptual Specification for PQCRecommendation (Not implementation code)
# Proposed model version: ECDAT_PQC_V1

class QuantumVulnerabilityStatus(str, Enum):
    QUANTUM_VULNERABLE = "QUANTUM_VULNERABLE"
    NOT_QUANTUM_VULNERABLE = "NOT_QUANTUM_VULNERABLE"
    CLASSICAL_WEAKNESS_ONLY = "CLASSICAL_WEAKNESS_ONLY"
    UNKNOWN = "UNKNOWN"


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


class PQCMigrationStrategy(str, Enum):
    PURE_PQC = "PURE_PQC"
    HYBRID_TRANSITIONAL = "HYBRID_TRANSITIONAL"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class PQCRecommendation:
    finding_id: str                             # matches CryptoFinding.id / RiskAssessment.finding_id
    model_version: str                          # must equal "ECDAT_PQC_V1"

    # Read-only echo of the inputs actually consumed (never re-derived elsewhere)
    input_algorithm: str
    input_variant: Optional[str]
    input_operation: str

    quantum_vulnerability_status: str           # QuantumVulnerabilityStatus
    recommended_action: str                     # PQCRecommendedAction

    primary_candidate: Optional[str]            # "ML-KEM" | "ML-DSA" | "SLH-DSA" | None
    alternate_candidates: Tuple[str, ...]        # e.g. ("SLH-DSA",) or () 
    migration_strategy: str                     # PQCMigrationStrategy

    # Pass-through only -- never recomputed (Section 13)
    migration_priority: str                     # LOW | MEDIUM | HIGH | CRITICAL | NOT_APPLICABLE
    risk_assessment_state: str                  # ASSESSED | UNCERTAIN (echoed from RiskAssessment)
    confidence_score: float                     # echoed from ConfidenceResult via RiskAssessment
    confidence_classification: str              # echoed from ConfidenceResult via RiskAssessment

    requires_manual_review: bool
    policy_references: Tuple[str, ...]          # e.g. ("FIPS 203", "NIST IR 8547")
    unknown_factors: Tuple[str, ...]            # mirrors RiskAssessment.unknown_factors pattern
    explanation: str                            # deterministic, 9-part structure (Section 14)
```

Design notes on this proposal:
- Mirrors `RiskAssessment`'s own shape deliberately (frozen dataclass semantics,
  `unknown_factors` tuple, `model_version` constant, `to_dict`/`to_json`
  round-trip methods would follow the same pattern as
  `analysis/intelligence/contracts/risk_contract.py`) so a reviewer already
  familiar with that contract can read this one immediately.
- `primary_candidate`/`alternate_candidates` are plain strings, not a
  cryptographic object — reinforcing that this is a recommendation label, never
  an implementation.
- `NOT_APPLICABLE` is added to the `migration_priority` domain specifically
  because `ALLOWED_OVERALL_RISKS` (Risk Contract) has no such value and must
  not be extended to add one — the PQC Engine's own contract carries the
  extra sentinel instead, keeping the Risk contract untouched.

**[OPEN DECISION]**: whether `PQCRecommendation` should also carry the raw
`quantum_exposure_ratio` value (not just priority) for dashboard use, or whether
the dashboard should fetch `RiskAssessment` separately for that. Left open
pending Migration Intelligence / Dashboard design.

---

## 16. Worked Examples

### Example 1: RSA-2048 Signing, High Priority (mirrors the user's own example)
- **Input**: `RSA`, variant `2048`, operation `SIGN`, file `auth/auth.py`.
- **RiskAssessment**: `overall_risk_classification = HIGH`.
- **Reasoning**: operation is `SIGN` → signature role → row 1 of the matrix.
  `migration_priority = HIGH` triggers the SLH-DSA Alternate Surfacing Rule
  (Section 10.2).
- **Output**: `recommended_action = MIGRATE_TO_SIGNATURE_PQC`,
  `primary_candidate = "ML-DSA"`, `alternate_candidates = ("SLH-DSA",)`,
  `migration_strategy = "PURE_PQC"`, `migration_priority = "HIGH"`.
- **Explanation** (illustrative): *"RSA-2048 is being used for digital
  signing (operation = SIGN) in auth/auth.py. This role, not the RSA algorithm
  name alone, is why a signature-family PQC mechanism is recommended. RSA
  signing is broken in polynomial time by Shor's algorithm on a cryptographically
  relevant quantum computer (FIPS 204, NIST IR 8547). Recommend migration to
  ML-DSA (FIPS 204). Because migration priority is HIGH, SLH-DSA (FIPS 205) is
  also presented as an algorithmically independent alternate for
  diversification. Migration priority HIGH is inherited unmodified from the
  Risk Engine's overall_risk_classification. Evidential confidence for this
  finding is CONFIRMED (score 0.88). No unknowns were encountered. This is a
  recommendation only; ECDAT does not implement ML-DSA or perform any
  signing operation."*

### Example 2: ECDH Key Agreement, Moderate Priority
- **Input**: `ECDH`, operation `KEY_AGREEMENT`.
- **RiskAssessment**: `overall_risk_classification = MEDIUM`.
- **Output**: `recommended_action = MIGRATE_TO_KEY_ESTABLISHMENT_PQC`,
  `primary_candidate = "ML-KEM"`, `alternate_candidates = ()`,
  `migration_strategy = "HYBRID_TRANSITIONAL"`, `migration_priority = "MEDIUM"`.

### Example 3: AES-128 Encryption
- **Input**: `AES`, variant `128`, operation `ENCRYPT`.
- **Output**: `recommended_action = SYMMETRIC_KEY_LENGTH_REVIEW`,
  `primary_candidate = None`, `migration_priority = "NOT_APPLICABLE"`
  (there is no PQC migration here — a key-length note only).

### Example 4: RSA Key Generation (Ambiguous Role)
- **Input**: `RSA`, operation `KEY_GENERATION`.
- **Output**: `recommended_action = ROLE_AMBIGUOUS_MULTIPLE_CANDIDATES`,
  `alternate_candidates = ("ML-KEM", "ML-DSA")` (both listed, no single
  `primary_candidate`), `requires_manual_review = True`.

### Example 5: Low Confidence, High Risk (Orthogonality Check)
- **Input**: `TripleDES`, operation `ENCRYPT`, `confidence_score = 0.28`,
  `confidence_classification = UNKNOWN`, `overall_risk_classification = HIGH`.
- **Reasoning**: TripleDES is a *classical* weakness (Sweet32) — out of PQC
  scope regardless of confidence.
- **Output**: `recommended_action = NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY`,
  `migration_priority = "NOT_APPLICABLE"`, but `confidence_score = 0.28` and
  `confidence_classification = "UNKNOWN"` are still faithfully echoed —
  demonstrating that low confidence never suppresses or alters the
  classification, exactly mirroring Risk Spec Case 6.

---

## 17. Golden Test Cases

A full machine-readable set of 18 golden test cases is provided in
[`docs/pqc_golden_test_cases.json`](pqc_golden_test_cases.json), covering:

- Every distinct `recommended_action` value at least once.
- The RSA role-ambiguity vs. ECDSA role-certainty contrast (Section 8.3).
- The SLH-DSA Alternate Surfacing Rule at both HIGH/CRITICAL and LOW/MEDIUM
  priority (to prove the threshold behavior in both directions).
- AES at variant 256 vs. 128 (to prove the `NO_PQC_MIGRATION_REQUIRED` vs.
  `SYMMETRIC_KEY_LENGTH_REVIEW` boundary).
- All three classical-weakness algorithms (MD5, SHA1, TripleDES) plus DES.
- `UNKNOWN_ALGORITHM`, `UNKNOWN_OPERATION`, and `UNSUPPORTED_COMBINATION`.
- The low-confidence / high-risk orthogonality case (Example 5 above).
- An `assessment_state = UNCERTAIN` pass-through case, proving
  `risk_assessment_state` is echoed rather than resolved.

Each case includes a synthetic `finding` and `risk_assessment` input (not
requiring a live Discovery/Risk run) and the expected `PQCRecommendation`
fields, so the future engine's unit tests can consume this file directly —
following the same "ground truth is independent of the implementation" pattern
already established in `demo_scenarios/README.md` for this project.

---

## 18. Open Decisions & Coordination Items

These are genuinely unresolved and require team input before or during
implementation:

1. **Registry duplication risk** (Section 6.3): should the PQC Engine's
   quantum-vulnerability lookup and the Risk Engine's internal policy
   registry's `quantum_security_status` metadata be unified into one shared,
   independently versioned table to prevent drift? Not resolved here.
2. **Plain DH forward compatibility** (Section 9, row 15): Discovery's frozen
   `CANONICAL_ALGORITHMS` set does not currently include finite-field DH. The
   mapping is defined for when/if it is added, but adding it is a Discovery-owned
   decision, not a PQC Engine decision.
3. **Single DES in the Risk Engine's V1 registry**: `docs/risk_model_specification.md`
   Section 9.3's policy registry table does not explicitly enumerate single DES
   (only TripleDES). This document defines the PQC-side handling for DES
   independently of that gap, but the gap itself is a Risk Engine coordination
   item, not something resolved here.
4. **Exact SLH-DSA surfacing threshold** (Section 10.2): the HIGH/CRITICAL
   trigger is a first proposal, easy to recalibrate, and should be reviewed by
   the team rather than treated as final.
5. **Hybrid vs. pure PQC default configurability** (Section 10.3): whether a
   future `PQCConfiguration` object (mirroring `ConfidenceConfig`/
   `RiskConfiguration`) should let an organization flip the default away from
   `HYBRID_TRANSITIONAL` is not designed here.
6. **Hybrid signature combiners**: not defaulted to, pending industry
   standardization maturity — revisit in a future version.
7. **Already-migrated detection**: if Discovery is ever extended to recognize
   ML-KEM/ML-DSA/SLH-DSA usage directly in source code (it does not today —
   these names are not in `CANONICAL_ALGORITHMS`), the PQC Engine should treat
   that as `NO_PQC_MIGRATION_REQUIRED` with an explanation noting the finding
   is already post-quantum. This is a forward-looking note only, not
   implementable against the current Discovery contract.
8. **Whether `PQCRecommendation` should carry the raw QER** (Section 15's
   closing note).

---

## 19. What the PQC Engine Must NOT Do (Summary)

1. Must NOT discover cryptography (Discovery-owned).
2. Must NOT collect evidence or recompute confidence (Evidence/Confidence-owned).
3. Must NOT compute or alter `cryptographic_severity`, `quantum_urgency`,
   `quantum_exposure_ratio`, `contextual_priority_*`, or
   `overall_risk_classification` (Risk Engine-owned, frozen `ECDAT_RISK_V1`).
4. Must NOT implement ML-KEM, ML-DSA, SLH-DSA, or any cryptographic primitive.
5. Must NOT perform migration sequencing, effort estimation, or work-breakdown
   (future Migration Engine-owned).
6. Must NOT use an LLM in the core deterministic decision path.
7. Must NOT silently resolve ambiguous or unknown algorithm/operation
   combinations to a single guessed candidate.
8. Must NOT suppress, mute, or alter a recommendation based on confidence
   (orthogonality preserved, exactly as Risk Spec Section 14 requires upstream).
9. Must NOT recommend a "PQC algorithm" for a purely classical weakness
   (MD5, SHA-1, DES, TripleDES) — no such NIST standard exists for that case.
10. Must NOT invent a `migration_priority` value outside
    `ALLOWED_OVERALL_RISKS ∪ {NOT_APPLICABLE}`.

---

## 20. Testing & Verification Requirements (For Future Implementation)

When implemented, the PQC Engine test suite must cover, at minimum:

1. **Matrix exhaustion**: every row of Section 9 as an explicit test case
   (the 18 golden cases in Section 17 are a starting subset, not the full set).
2. **Role-ambiguity contrast**: `RSA+KEY_GENERATION` (ambiguous) vs.
   `ECDSA+KEY_GENERATION` / `ECDH+KEY_GENERATION` (both unambiguous) resolving
   to opposite behaviors on the same operation string.
3. **SLH-DSA threshold boundary**: signature findings at each of
   LOW/MEDIUM/HIGH/CRITICAL `migration_priority`, confirming the alternate only
   appears at HIGH/CRITICAL.
4. **AES variant boundary**: 128 vs. 192 vs. 256, confirming the
   `NO_PQC_MIGRATION_REQUIRED` / `SYMMETRIC_KEY_LENGTH_REVIEW` split.
5. **Orthogonality of confidence**: identical finding + risk evaluated under
   `confidence_score = 1.00` vs. `0.05` must produce an identical
   `recommended_action`/`primary_candidate`, differing only in the echoed
   confidence fields — directly analogous to Risk Spec Section 23.1 item 7.
6. **Read-only contract enforcement**: a test asserting that no field on the
   input `RiskAssessment` or `CryptoFinding` object is mutated during
   evaluation (e.g., by comparing object identity/hash before and after, since
   both are frozen dataclasses already).
7. **Unknown/unsupported exhaustiveness**: `UNKNOWN_ALGORITHM`,
   `UNKNOWN_OPERATION`, `UNSUPPORTED_COMBINATION`, and
   `ROLE_AMBIGUOUS_MULTIPLE_CANDIDATES` each independently triggered and
   asserted to never return a `primary_candidate`.
8. **Explanation completeness**: explanation string contains all nine
   structured components from Section 14, mirroring Risk Spec Section 23.1
   item 9's approach for `RiskAssessment.explanation`.

---

## 21. Model Versioning & Evolution Governance

The model version defined by this document is proposed as:

$$\text{Model Version} = \mathbf{ECDAT\_PQC\_V1}$$

Following the exact governance pattern of `ECDAT_RISK_V1` (Risk Spec Section 20):
any change to the decision matrix (Section 9), the SLH-DSA surfacing threshold
(Section 10.2), the hybrid-default policy (Section 10.3), or the unknown/
unsupported action taxonomy (Section 12) constitutes a material model change
requiring a new version (`ECDAT_PQC_V2`) and preservation of `ECDAT_PQC_V1` for
historical audit reproducibility — mirroring Risk Spec Section 20.2 verbatim in
spirit.

---

## 22. Proposed Module Layout (Not Yet Created)

Mirroring the Risk Engine's own SOLID strategy-pattern layout (Risk Spec
Section 21), proposed for review only:

```text
analysis/intelligence/pqc/
├── __init__.py
├── base.py                 # Abstract PQCMappingStrategy interface
├── models.py                # Internal models (mirrors confidence/models.py, risk models)
├── configuration.py         # SLH-DSA threshold, hybrid-default policy (configurable, not hardcoded)
├── quantum_vulnerability.py # The Section 7 lookup table (independently versioned, see Section 6.3 open item)
├── mapping.py                # The Section 9 decision matrix as data, not nested if/else
├── explanation.py            # Deterministic 9-part explanation synthesizer (Section 14)
├── pipeline.py                # PQCPipeline coordinator: consumes CryptoFinding + RiskAssessment
└── strategies/
    ├── __init__.py
    └── operation_driven_mapping.py  # Concrete ECDAT_PQC_V1 implementation
```

This layout is proposed for consistency with the existing Confidence
(`analysis/intelligence/confidence/`) and Risk (`analysis/intelligence/risk/`,
per Risk Spec Section 21) module structures, and is not created by this
document.

---

## 23. References

1. National Institute of Standards and Technology (2024). *Module-Lattice-Based
   Key-Encapsulation Mechanism Standard*. FIPS 203.
   https://csrc.nist.gov/pubs/fips/203/final
2. National Institute of Standards and Technology (2024). *Module-Lattice-Based
   Digital Signature Standard*. FIPS 204.
   https://csrc.nist.gov/pubs/fips/204/final
3. National Institute of Standards and Technology (2024). *Stateless
   Hash-Based Digital Signature Standard*. FIPS 205.
   https://csrc.nist.gov/pubs/fips/205/final
4. National Institute of Standards and Technology (2023). *Digital Signature
   Standard (DSS)*. FIPS 186-5. https://csrc.nist.gov/pubs/fips/186-5/final
5. National Institute of Standards and Technology (2019). *Recommendation for
   Pair-Wise Key-Establishment Using Integer Factorization Cryptography*.
   NIST SP 800-56B Rev. 2. https://csrc.nist.gov/pubs/sp/800/56/b/r2/final
6. National Institute of Standards and Technology (2024). *Transition to
   Post-Quantum Cryptography Standards*. NIST IR 8547 (Initial Public Draft).
   https://csrc.nist.gov/pubs/ir/8547/ipd
7. National Institute of Standards and Technology (2019). *Transitioning the
   Use of Cryptographic Algorithms and Key Lengths*. NIST SP 800-131A Rev. 2.
   https://csrc.nist.gov/pubs/sp/800/131/a/r2/final
8. NIST National Cybersecurity Center of Excellence (NCCoE). *Migration to
   Post-Quantum Cryptography*.
   https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc
9. National Institute of Standards and Technology. *Post-Quantum Cryptography
   Standardization / PQC FAQ*. https://csrc.nist.gov/projects/post-quantum-cryptography
10. IETF. *Hybrid key exchange in TLS 1.3* (draft-ietf-tls-hybrid-design).
    https://datatracker.ietf.org/doc/draft-ietf-tls-hybrid-design/
11. `docs/risk_model_specification.md` (ECDAT, `ECDAT_RISK_V1`) — upstream
    frozen specification this document builds on and structurally mirrors.
12. `docs/contracts/risk_contract.md` and
    `analysis/intelligence/contracts/risk_contract.py` (ECDAT) — frozen
    upstream data contract consumed read-only by this proposal.
