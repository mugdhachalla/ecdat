# Shared Architectural Contract: Evidence Layer & Confidence Engine
**ECDAT — Enterprise Cryptographic Discovery & Analysis Tool (SIH 2026 PS 164)**

---

## 1. Purpose

This document establishes the authoritative, frozen architectural contract between:
- **Component A: Evidence Layer** (`analysis/intelligence/evidence/`)
- **Component B: Confidence Engine** (`analysis/intelligence/confidence/`)

The objective is to decouple the two components completely so that two engineers can develop, test, and maintain their respective modules in parallel without modifying each other's files or introducing hidden dependencies.

---

## 2. Pipeline Overview

ECDAT operates as an evidence-driven, stage-gated intelligence pipeline:

```
Local Repository
       ↓
Discovery Engine (Frozen)
       ↓
Normalized CryptoFinding[]
       ↓
Evidence Layer (Component A)
       ↓
EvidenceResult[]
       ↓
Confidence Engine (Component B)
       ↓
ConfidenceResult[]
       ↓
Future Risk Engine (Future Stage)
       ↓
Future PQC Decision Engine (Future Stage)
       ↓
Dashboard / Reports / CBOM Export
```

Each stage operates strictly on the contract emitted by its predecessor.

---

## 3. Existing CryptoFinding Contract (Frozen)

The upstream Discovery Layer produces normalized `CryptoFinding` structures defined in [`analysis/normalization/findings.py`](file:///home/medhachalla/ecdat/analysis/normalization/findings.py):

```json
{
  "id": "crypto_1764ba28bb33",
  "asset": "auth",
  "algorithm": "RSA",
  "variant": "2048",
  "operation": "SIGN",
  "purpose": "AUTHENTICATION",
  "file": "auth/auth.py",
  "line": 29,
  "evidence_sources": [
    "SOURCE_CODE"
  ]
}
```

### Frozen Discovery Boundary Rules
- **Do NOT add confidence fields** to `CryptoFinding`.
- **Do NOT add evidence objects** to `CryptoFinding`.
- **Do NOT add risk fields** to `CryptoFinding`.
- **Do NOT add PQC recommendation fields** to `CryptoFinding`.
- **Do NOT change field names, meanings, or ID generation** in the Discovery Layer.
- `CryptoFinding` represents a discovered cryptographic usage and remains decoupled from downstream analysis.

---

## 4. EvidenceResult Contract

`EvidenceResult` aggregates all empirical observations supporting a specific `CryptoFinding`.

### Schema
```json
{
  "finding_id": "crypto_1764ba28bb33",
  "evidence_items": [
    {
      "source": "SOURCE_CODE",
      "type": "STATIC_CODE",
      "description": "RSA 2048 signing operation detected in auth/auth.py",
      "location": "auth/auth.py:29",
      "strength": "STRONG"
    },
    {
      "source": "CONFIGURATION",
      "type": "CONFIG_SETTING",
      "description": "Configuration defines SIGNATURE_ALGORITHM = RSA2048",
      "location": "config/security.conf:9",
      "strength": "MEDIUM"
    }
  ]
}
```

### Coupling Boundary
- `EvidenceResult` references `CryptoFinding` solely through `finding_id == CryptoFinding.id`.
- `EvidenceResult` does not duplicate, wrap, or embed the entire `CryptoFinding`.
- `EvidenceResult` does **not** contain a confidence score or classification.

---

## 5. EvidenceItem Contract

An `EvidenceItem` models an atomic empirical observation from an analysis source.

### Schema Attributes
| Field | Type | Description | Example |
| :--- | :--- | :--- | :--- |
| `source` | `string` | Categorical source of observation. Must be in `ALLOWED_EVIDENCE_SOURCES`. | `"SOURCE_CODE"` |
| `type` | `string` | Nature of observation (extensible string). | `"STATIC_CODE"`, `"CONFIG_SETTING"` |
| `description`| `string` | Human-readable description of the actual observation. | `"RSA signing operation detected"` |
| `location` | `string` | Exact origin of observation (file, file:line, URL, or identifier). | `"auth/auth.py:29"` |
| `strength` | `string` | Empirical strength of **this single item** (`"STRONG"`, `"MEDIUM"`, `"WEAK"`). | `"STRONG"` |

> [!IMPORTANT]
> `strength` represents the reliability or weight of **this individual evidence item only**. It must **NEVER** represent the overall confidence of the finding. Overall confidence is exclusively computed by the Confidence Engine.

---

## 6. Allowed Evidence Sources

The shared contract defines five canonical source categories:

```python
class EvidenceSource(str, Enum):
    SOURCE_CODE = "SOURCE_CODE"
    CONFIGURATION = "CONFIGURATION"
    DEPENDENCY = "DEPENDENCY"
    CERTIFICATE = "CERTIFICATE"
    RUNTIME = "RUNTIME"
```

Only these five string values are valid in `EvidenceItem.source` and `ConfidenceResult.supporting_evidence`.

---

## 7. Evidence Source Meanings

| Source | Meaning | Empirical Scope |
| :--- | :--- | :--- |
| `SOURCE_CODE` | Code-level observations. | AST nodes, function calls, API instantiations, variable bindings, imports. |
| `CONFIGURATION` | Declarative system configuration. | `.conf`, `.ini`, `.yaml`, `.env`, web server or framework configuration directives. |
| `DEPENDENCY` | Dependency manifests and build files. | `requirements.txt`, `package.json`, `pom.xml`, lockfiles, binary linkage references. |
| `CERTIFICATE` | Digital certificate metadata. | X.509 cert properties, SAN, key algorithms, validity periods, CA chains. |
| `RUNTIME` | Controlled dynamic observation. | Observed TLS handshakes, active cipher suites, passive network inspection. |

> [!CAUTION]
> Evidence sources must reflect **actual analysis performed**. If an evidence source has not been analyzed or observed, it must **NEVER** be fabricated. If only static source analysis has been run, only `"SOURCE_CODE"` may be reported.

---

## 8. ConfidenceResult Contract

`ConfidenceResult` is the output produced by the Confidence Engine evaluating an `EvidenceResult`.

### Schema
```json
{
  "finding_id": "crypto_1764ba28bb33",
  "confidence_score": 0.85,
  "classification": "PROBABLE",
  "supporting_evidence": [
    "SOURCE_CODE",
    "CONFIGURATION"
  ],
  "explanation": "Verified via static AST detection in auth/auth.py and corroborated by security.conf configuration."
}
```

### Attributes
- `finding_id`: Matches `CryptoFinding.id` and `EvidenceResult.finding_id`.
- `confidence_score`: Normalized numerical float between `0.0` and `1.0` inclusive.
- `classification`: Qualitative category (`CONFIRMED`, `PROBABLE`, `POSSIBLE`, `UNKNOWN`).
- `supporting_evidence`: List of distinct `EvidenceSource` values that corroborated the score.
- `explanation`: Clear human-readable justification of the scoring rationale.

> [!NOTE]
> The shared contract defines `confidence_score` as a normalized float in `[0.0, 1.0]`. The contract does **NOT** prescribe the calculation formula or hardcode classification thresholds (e.g. `0.80 = CONFIRMED`). All threshold calibration belongs to the Confidence Engine implementation.

---

## 9. Confidence Classifications

| Classification | Meaning |
| :--- | :--- |
| `CONFIRMED` | Evidence is sufficiently strong and/or independently supported across multiple uncorrelated sources to treat the finding as highly reliable according to the confidence model. |
| `PROBABLE` | Meaningful supporting evidence exists from reliable sources, but minor uncertainty or lack of multi-source corroboration remains. |
| `POSSIBLE` | Indication of cryptographic usage exists, but evidence is weak, indirect, incomplete, or single-source uncorroborated. |
| `UNKNOWN` | Insufficient or contradictory evidence exists to make a reliable confidence assessment. |

---

## 10. Responsibility Boundaries

The ECDAT intelligence architecture enforces strict separation of concerns:

| Artifact | Core Question Answered | Responsible Component |
| :--- | :--- | :--- |
| `CryptoFinding` | *"What cryptographic usage did discovery identify?"* | Discovery Engine |
| `EvidenceResult` | *"What empirical observations support this finding?"* | Evidence Layer |
| `ConfidenceResult`| *"How strongly do those observations support the finding?"*| Confidence Engine |
| `RiskResult` (Future) | *"How dangerous or urgent is this finding?"* | Risk Engine |
| `PQCRecommendation` (Future)| *"What quantum-safe migration action should be taken?"* | PQC Engine |

These concepts must never be collapsed into a single hybrid model.

---

## 11. No Invented Evidence Rule

1. **Evidence requires empirical observation**: The Evidence Layer must only record evidence that was directly parsed, extracted, or observed by an actual analyzer.
2. **Static code does not imply runtime usage**: The presence of an API call in source code (e.g. `Cipher(TripleDES)` in `unused_crypto_function`) is static evidence only (`"SOURCE_CODE"`). The system must never claim or infer `"RUNTIME"` evidence without an actual runtime observer.
3. **Risk is not evidence**: Theoretical algorithm weakness (e.g., *"RSA is quantum vulnerable"*, *"MD5 is broken"*) is risk context, not execution evidence. The Confidence Engine must never create or synthesize evidence based on algorithm weakness.

---

## 12. Evidence Independence Rule

Multiple records from the same source do **not** imply independent corroboration:
- Four AST matches in `legacy.py` represent four observations within one file, **not** four independent evidence sources.
- True independence requires source diversity (e.g., `SOURCE_CODE` + `CONFIGURATION` + `RUNTIME`).
- The Confidence Engine is responsible for modeling evidence diversity, correlation, and discounting redundant signals. The Evidence Layer merely reports what was observed.

---

## 13. Runtime Evidence Boundary

In ECDAT, runtime evidence refers exclusively to **non-invasive, passive, or controlled telemetry**:
- TLS protocol version (e.g. TLS 1.2 vs TLS 1.3)
- Negotiated cipher suite (e.g. `AES256-SHA256`)
- Server certificate metadata and chain
- Cryptographic provider endpoint and timestamp

Runtime evidence must **NEVER** imply or attempt:
- Payload interception or decryption
- Private key extraction or memory dumping
- Secret / credential harvesting

---

## 14. File Ownership & Boundaries

```
analysis/
    normalization/                  [FROZEN - Discovery Owner]
    discovery/                      [FROZEN - Discovery Owner]
    intelligence/
        contracts/                  [SHARED - Contract Owners]
            __init__.py
            evidence_contract.py
        evidence/                   [OWNED - Evidence Layer Developer]
            ...
        confidence/                 [OWNED - Confidence Engine Developer]
            ...
docs/
    contracts/                      [SHARED - Contract Owners]
        evidence_confidence_contract.md
```

- **Discovery Owner**: Owns `analysis/normalization/` and `analysis/discovery/`.
- **Evidence Developer**: Develops inside `analysis/intelligence/evidence/`. Depends only on `CryptoFinding` and `evidence_contract.py`.
- **Confidence Developer**: Develops inside `analysis/intelligence/confidence/`. Consumes `EvidenceResult` via `evidence_contract.py`.

---

## 15. Change Policy

1. **Immutability of Frozen Layers**: Neither developer may modify `CryptoFinding`, `repository_scanner.py`, or existing demo ground truth files.
2. **Contract Modification Protocol**: Any modification to `evidence_contract.py` or this specification requires mutual written approval between both Evidence and Confidence module owners.
3. **Additive-Only Evolution**: Any future additions to `EvidenceSource` or `ConfidenceClassification` must be backward-compatible and preserve existing enum semantics.

---

## 16. Concrete Example

### A. Input: Discovered `CryptoFinding`
```json
{
  "id": "crypto_1764ba28bb33",
  "asset": "auth",
  "algorithm": "RSA",
  "variant": "2048",
  "operation": "SIGN",
  "purpose": "AUTHENTICATION",
  "file": "auth/auth.py",
  "line": 29,
  "evidence_sources": [
    "SOURCE_CODE"
  ]
}
```

### B. Intermediate: `EvidenceResult` (Produced by Evidence Layer)
```json
{
  "finding_id": "crypto_1764ba28bb33",
  "evidence_items": [
    {
      "source": "SOURCE_CODE",
      "type": "STATIC_CODE",
      "description": "RSA 2048 signing operation detected in auth/auth.py",
      "location": "auth/auth.py:29",
      "strength": "STRONG"
    },
    {
      "source": "CONFIGURATION",
      "type": "CONFIG_SETTING",
      "description": "Config declares SIGNATURE_ALGORITHM = RSA2048",
      "location": "config/security.conf:9",
      "strength": "MEDIUM"
    }
  ]
}
```

### C. Output: `ConfidenceResult` (Produced by Confidence Engine)
```json
{
  "finding_id": "crypto_1764ba28bb33",
  "confidence_score": 0.85,
  "classification": "PROBABLE",
  "supporting_evidence": [
    "SOURCE_CODE",
    "CONFIGURATION"
  ],
  "explanation": "Static code analysis identified RSA signing, corroborated by security configuration."
}
```

*(Note: The score `0.85` and classification `PROBABLE` above are illustrative only. Exact scoring logic is owned by the Confidence Engine.)*

---

## 17. Integration Code Example

This pattern illustrates how future Evidence and Confidence modules integrate cleanly without tight coupling:

```python
from analysis.intelligence.contracts import (
    EvidenceItem,
    EvidenceResult,
    ConfidenceResult,
    EvidenceSource,
    ConfidenceClassification,
)

# --- Component A: Evidence Layer Producer ---
def collect_evidence_for_finding(finding_id: str) -> EvidenceResult:
    items = (
        EvidenceItem(
            source=EvidenceSource.SOURCE_CODE.value,
            type="STATIC_CODE",
            description="RSA 2048 signing call in auth/auth.py",
            location="auth/auth.py:29",
            strength="STRONG",
        ),
        EvidenceItem(
            source=EvidenceSource.CONFIGURATION.value,
            type="CONFIG_SETTING",
            description="security.conf specifies SIGNATURE_ALGORITHM = RSA2048",
            location="config/security.conf:9",
            strength="MEDIUM",
        ),
    )
    return EvidenceResult(finding_id=finding_id, evidence_items=items)


# --- Component B: Confidence Engine Consumer ---
def evaluate_confidence(evidence: EvidenceResult) -> ConfidenceResult:
    # Example internal heuristic owned by Confidence Engine
    sources = tuple(sorted({item.source for item in evidence.evidence_items}))
    
    # Model evaluation (thresholds owned by Confidence Engine)
    score = 0.85 if len(sources) > 1 else 0.50
    classification = ConfidenceClassification.PROBABLE.value if score >= 0.70 else ConfidenceClassification.POSSIBLE.value

    return ConfidenceResult(
        finding_id=evidence.finding_id,
        confidence_score=score,
        classification=classification,
        supporting_evidence=sources,
        explanation=f"Corroborated by {len(sources)} independent evidence sources: {', '.join(sources)}.",
    )
```

