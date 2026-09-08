# Confidence Model Specification: Replaceable Evidence Fusion & Dempster-Shafer MVP
**ECDAT — Enterprise Cryptographic Discovery & Analysis Tool (SIH 2026 PS 164)**

---

## 1. Purpose

The Confidence Engine is the core intelligence module in ECDAT responsible for evaluating:
> *"How strongly do the collected empirical observations support a discovered cryptographic finding?"*

It decouples evidential observation (owned by the Evidence Layer) from evidential reasoning, providing a deterministic, auditable, and mathematically grounded confidence determination.

---

## 2. What Confidence Means

In ECDAT, confidence represents **evidential commitment**:
- It quantifies the degree of belief allocated to the hypothesis that a cryptographic finding is genuinely applicable to the asset, derived strictly from observed evidence.
- It is computed deterministically through mathematical fusion rules.

---

## 3. What Confidence Does NOT Mean

Confidence must **NEVER** be confused with:
- **Risk**: A finding can have maximum confidence (e.g. 100% certain that MD5 is used) and high risk (broken hash), or maximum confidence (AES-256 is used) and low risk. Confidence and risk are completely orthogonal dimensions.
- **Calibrated Probability**: A score of `0.88` does **not** mean an "88% probability that the finding is true". It represents belief mass $m(H) = 0.88$ under the configured evidential model.
- **Runtime Execution Proof**: Static source code evidence and configuration corroboration increase confidence that cryptographic usage is real, but static confidence does not prove runtime invocation.

---

## 4. Hypothesis Space

For each cryptographic finding, we define the binary proposition:
- **$H$**: The cryptographic finding is genuinely applicable to the asset.
- **$\neg H$**: The cryptographic finding is not applicable (e.g. false positive, dead/invalidated pattern).

---

## 5. Frame of Discernment

The frame of discernment is defined as:
$$\Theta = \{H, \neg H\}$$

The power set $2^\Theta$ contains the focal elements:
1. $\{H\}$: Evidence supporting applicability.
2. $\{\neg H\}$: Evidence contradicting applicability.
3. $\Theta = \{H, \neg H\}$: Unresolved evidential uncertainty (the unknown).
4. $\emptyset$: Empty set (represents evidential conflict during combination).

> [!IMPORTANT]
> **Uncertainty ($\Theta$) is NOT Falsehood ($\neg H$)**:
> In ECDAT, absence of evidence (e.g., missing configuration or unexecuted runtime) transfers evidential weight to unresolved uncertainty $\Theta$, **never** to contradiction $\neg H$.

---

## 6. Basic Belief Assignment (BBA)

A Basic Belief Assignment (mass function) is a mapping $m: 2^\Theta \to [0, 1]$ satisfying:
$$m(\emptyset) = 0$$
$$\sum_{A \subseteq \Theta} m(A) = m(H) + m(\neg H) + m(\Theta) = 1.0$$
$$0 \le m(A) \le 1 \quad \forall A \subseteq \Theta$$

---

## 7. Evidence Strength

Evidence items provide qualitative strength ratings mapped to prototype evidential support weights:

| Strength | Support Weight $w$ | Initial Mass $m(H)$ | Initial Uncertainty $m(\Theta)$ |
| :--- | :---: | :---: | :---: |
| `STRONG` | 0.85 | 0.85 | 0.15 |
| `MEDIUM` | 0.65 | 0.65 | 0.35 |
| `WEAK` | 0.25 | 0.25 | 0.75 |

*(Note: These weights are prototype calibration parameters, subject to empirical calibration post-MVP).*

---

## 8. Source Reliability

Different analysis sources exhibit different baseline reliability:

| Source Category | Reliability Factor $r$ | Prototype Rationale |
| :--- | :---: | :--- |
| `SOURCE_CODE` | 0.90 | High precision language-aware AST extraction. |
| `CONFIGURATION` | 0.70 | Declarative intent; high relevance but indirect. |
| `DEPENDENCY` | 0.30 | Capability provisioning; does not guarantee active code usage. |
| `CERTIFICATE` | 0.85 | Cryptographic artifact inspection. |
| `RUNTIME` | 0.95 | Direct empirical observation of active TLS handshakes. |

*(Note: These values are prototype parameters subject to empirical calibration).*

---

## 9. Shafer Reliability Discounting

When evidence originates from a source with reliability $r \in [0, 1]$, Shafer's classic discounting operation (Shafer 1976) is applied:

$$m_{\text{disc}}(A) = r \times m(A) \quad \text{for } A \in \{\{H\}, \{\neg H\}\}$$
$$m_{\text{disc}}(\Theta) = (1 - r) + r \times m(\Theta)$$

### Essential Property
Unreliable evidence transfers evidential mass strictly to **uncertainty $\Theta$**, never to contradiction $\neg H$.
$$\sum m_{\text{disc}} = r \cdot m(H) + r \cdot m(\neg H) + (1 - r) + r \cdot m(\Theta) = r(1) + 1 - r = 1.0$$

---

## 10. Intra-Source Aggregation (Maximum-Support Principle)

When multiple observations originate from the *same* source category (e.g. multiple configuration lines in `security.conf`), treating them as independent bodies of evidence causes the "rumor problem" (multiplicative inflation).

### The Max-Support Rule
For a set of observations $\mathcal{O}_s = \{o_1, \dots, o_k\}$ within source category $s$:
$$m_s(H) = \max_{o \in \mathcal{O}_s} w(o)$$
$$m_s(\neg H) = \max_{o \in \mathcal{O}_s} w_{\neg H}(o)$$
$$m_s(\Theta) = 1 - m_s(H) - m_s(\neg H)$$

Reliability discounting $r_s$ is then applied once to the consolidated source BBA before cross-source fusion.

---

## 11. Classical Dempster Combination Rule

For two independent mass functions $m_1$ and $m_2$:

### Conflict Coefficient ($K$)
$$K = \sum_{A \cap B = \emptyset} m_1(A) m_2(B)$$

### Combined Mass Function ($m_{12}$)
$$m_{12}(C) = \frac{\sum_{A \cap B = C} m_1(A) m_2(B)}{1 - K} \quad \forall C \neq \emptyset$$

If $K = 1.0$ (total conflict), the combination is undefined and yields the vacuous mass function.

---

## 12. Conflict Management & Safety Policy

- **Conflict Metric**: $K \in [0, 1]$ measures the degree of mutual contradiction between evidence bodies.
- **High Conflict Threshold**: $K \ge 0.50$ triggers `conflicted = True`.
- **Conservative Application Policy**:
  When $K \ge 0.50$, ECDAT demotes the qualitative classification:
  - `CONFIRMED` $\to$ `PROBABLE`
  - `PROBABLE` $\to$ `POSSIBLE`
  - `POSSIBLE` $\to$ `POSSIBLE`
  - `UNKNOWN` $\to$ `UNKNOWN`

*(This demotion is an explicit ECDAT application safety policy to prevent overstating certainty in the presence of severe contradiction, not a theorem of Dempster-Shafer mathematics).*

---

## 13. Belief, Plausibility, and Uncertainty

For the binary frame $\Theta = \{H, \neg H\}$:
- **Belief**: $\text{Belief}(H) = m(\{H\})$ (direct evidence committed to $H$).
- **Plausibility**: $\text{Plausibility}(H) = m(\{H\}) + m(\Theta)$ (maximum potential support not contradicted by $\neg H$).
- **Uncertainty**: $\text{Uncertainty}(H) = \text{Plausibility}(H) - \text{Belief}(H) = m(\Theta)$.

### Mathematical Invariants
$$0.0 \le \text{Belief}(H) \le \text{Plausibility}(H) \le 1.0$$
$$\text{Belief}(H) + \text{Belief}(\neg H) \le 1.0$$

---

## 14. Confidence Score Definition

For the MVP, the scalar confidence score exposed in `ConfidenceResult` is:
$$\text{confidence\_score} = \text{Belief}(H)$$

### Why Belief(H) instead of Plausibility(H)?
Belief represents actual empirical support directly committed to the hypothesis. Plausibility includes unresolved ignorance ($\Theta$); reporting plausibility would artificially inflate confidence when little or no evidence is present.

---

## 15. Classification Thresholds

| Classification | Score Range | Meaning |
| :--- | :---: | :--- |
| `CONFIRMED` | $\ge 0.80$ | Strong, multi-source corroborated evidence. |
| `PROBABLE` | $[0.60, 0.80)$ | Meaningful evidence; minor lack of corroboration. |
| `POSSIBLE` | $[0.30, 0.60)$ | Weak, indirect, or single-source evidence. |
| `UNKNOWN` | $< 0.30$ | Insufficient evidence to substantiate applicability. |

*(Prototype calibration parameters, subject to empirical tuning).*

---

## 16. Why Confidence is Not Probability

1. **Explicit Representation of Ignorance**: In Bayesian probability, $P(H) + P(\neg H) = 1$. If nothing is known, uniform prior forces $P(H) = 0.5$. In Dempster-Shafer theory, complete ignorance is represented as $m(\Theta) = 1, \text{Belief}(H) = 0, \text{Plausibility}(H) = 1$.
2. **Asymmetric Evidence**: Lack of evidence does not support $\neg H$.
3. **No Prior Distribution Required**: Avoids arbitrary subjective prior probability assumptions on codebase properties.

---

## 17. Replaceable Strategy Architecture (SOLID)

The Confidence Engine enforces strict separation between pipeline coordination and fusion mathematics:

```
ConfidencePipeline
        ↓
ConfidenceFusionStrategy (Abstract Base Class)
        ↓
DempsterShaferStrategy (Concrete Implementation)
```

Adding future strategies (e.g. `WeightedEvidenceStrategy`, `BayesianStrategy`, `MachineLearningStrategy`) requires zero modifications to `ConfidencePipeline`.

---

## 18. Future Machine Learning Integration

Future ML models can integrate cleanly into this architecture in two ways:
1. **ML as an Evidence Producer**: A trained model (e.g. code embedding classifier, API misuse detector) emits structured `EvidenceItem(source="ML_DETECTOR", ...)` ingested by the Evidence Layer.
2. **ML as a Confidence Strategy**: An ML-based fusion strategy implements `ConfidenceFusionStrategy` directly.

The Dempster-Shafer engine has **zero dependencies** on machine learning frameworks (no PyTorch, TensorFlow, or scikit-learn).

---

## 19. Example Calculation

### Finding: `RSA 2048` (Demo Repository Case A)
Observations:
- `SOURCE_CODE`: `STRONG` ($w = 0.85$), reliability $r = 0.90$.
- `CONFIGURATION`: 2 settings, strongest is `MEDIUM` ($w = 0.65$), reliability $r = 0.70$.
- `DEPENDENCY`: `WEAK` ($w = 0.25$), reliability $r = 0.30$.

#### Step 1: Discounted Source BBAs
1. **Source Code**:
   $$m_1(H) = 0.90 \times 0.85 = 0.7650, \quad m_1(\Theta) = 1 - 0.90 + 0.90(0.15) = 0.2350$$
2. **Configuration** (Max-Support applied first):
   $$m_2(H) = 0.70 \times 0.65 = 0.4550, \quad m_2(\Theta) = 1 - 0.70 + 0.70(0.35) = 0.5450$$
3. **Dependency**:
   $$m_3(H) = 0.30 \times 0.25 = 0.0750, \quad m_3(\Theta) = 1 - 0.30 + 0.30(0.75) = 0.9250$$

#### Step 2: Combine $m_1 \oplus m_2$
- $K_{12} = 0.0$
- $m_{12}(H) = 0.7650 \times 0.4550 + 0.7650 \times 0.5450 + 0.2350 \times 0.4550 = 0.871925$
- $m_{12}(\Theta) = 0.2350 \times 0.5450 = 0.128075$

#### Step 3: Combine $m_{12} \oplus m_3$
- $K_{123} = 0.0$
- $m_{123}(H) = 0.871925 \times 0.0750 + 0.871925 \times 0.9250 + 0.128075 \times 0.0750 = 0.881531$
- $m_{123}(\Theta) = 0.128075 \times 0.9250 = 0.118469$

#### Step 4: Final Metrics
- $\text{Belief}(H) = 0.8815$
- $\text{Plausibility}(H) = 1.0000$
- $\text{Uncertainty}(H) = 0.1185$
- $\text{Conflict} = 0.0000$
- **Score**: `0.8815`
- **Classification**: `CONFIRMED` ($\ge 0.80$).

---

## 20. Research References

1. **Glenn Shafer (1976)**, *A Mathematical Theory of Evidence*, Princeton University Press.
2. **Arthur P. Dempster (1967)**, *Upper and Lower Probabilities Induced by a Multivalued Mapping*, Annals of Mathematical Statistics, 38(2): 325-339.
3. **Philippe Smets (1990)**, *The Transferable Belief Model*, Artificial Intelligence, 66(2): 191-234.
4. **C.K. Murphy (2000)**, *Combining belief functions when evidence conflicts*, Decision Support Systems, 29(1): 1-9.

---

## 21. Explicit Model Assumptions, Policies, and Post-MVP Roadmap

To ensure total clarity regarding the mathematical foundation and operational boundaries of the Confidence Engine, the following distinctions are explicitly recorded:

1. **Evidence-Based Score, NOT Calibrated Probability**:
   - The reported `confidence_score` equals evidential $\text{Belief}(H)$ under the configured model.
   - It is **NOT** a calibrated frequentist or Bayesian probability. A score of `0.88` must **not** be described as meaning "an 88% probability that the cryptographic finding is true."

2. **Prototype Parameter Values**:
   - All source reliability factors (`SOURCE_CODE: 0.90`, `CONFIGURATION: 0.70`, `DEPENDENCY: 0.30`, `CERTIFICATE: 0.85`, `RUNTIME: 0.95`) are **initial MVP prototype parameters**.
   - All strength weights (`STRONG: 0.85`, `MEDIUM: 0.65`, `WEAK: 0.25`) are **initial MVP prototype parameters**.
   - All classification thresholds (`CONFIRMED: >= 0.80`, `PROBABLE: >= 0.60`, `POSSIBLE: >= 0.30`) are **initial MVP prototype parameters**.
   - These are deterministic engineering baselines, subject to empirical evaluation and adjustment.

3. **Application Policy vs. Mathematical Theorems**:
   - **Conflict Threshold**: The threshold `HIGH_CONFLICT_THRESHOLD = 0.50` is an **application policy parameter**, not a mathematical derivation.
   - **Conflict Demotion Policy**: The rule demoting `CONFIRMED -> PROBABLE` and `PROBABLE -> POSSIBLE` when $K \ge 0.50$ is an **ECDAT application safety policy** designed to prevent overstating certainty in production when evidence sources violently disagree. It is **not** a theorem of Dempster-Shafer theory.
   - **Maximum Support Principle**: Aggregating multiple observations from the same source category via $\max(w)$ is an **MVP aggregation policy** chosen to avoid treating repeated observations from a single source as independent evidence.

4. **Evidence Independence and Correlation Roadmap**:
   - **Cross-Source Statistical Dependence**: Cross-source statistical dependence is **not fully modeled** in this MVP. The sources are combined assuming classical operational independence across distinct categories (`SOURCE_CODE`, `CONFIGURATION`, `DEPENDENCY`, `CERTIFICATE`, `RUNTIME`).
   - **Correlation Between Evidence Sources**: Rigorous modeling of statistical correlation and evidential redundancy is a **post-MVP research topic**.
   - **Empirical Calibration**: Calibration of all prototype parameters against large-scale, ground-truth-labeled enterprise software repositories is **planned for post-MVP iterations**.

> [!NOTE]
> *Dempster-Shafer was selected as the initial MVP evidence fusion strategy because ECDAT requires heterogeneous evidence fusion with explicit uncertainty and incomplete information. Comparative evaluation against Bayesian, weighted, ML, and hybrid approaches is planned post-MVP.*
