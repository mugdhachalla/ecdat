# ECDAT Scenario and Evaluation Infrastructure

This directory contains controlled scenario repositories used to evaluate
the ECDAT intelligence pipeline (Discovery -> Evidence -> Confidence, and
future Risk / PQC / Runtime / Shadow / Drift stages).

It is completely separate from `demo_repository/`, which remains the
existing baseline repository used by Discovery, Evidence, and Confidence
today. Nothing in `demo_repository/` is modified by this work.

## Why this exists

The main ECDAT pipeline answers: *"What cryptography is present, and how
confident are we?"*

This directory answers a different question: *"How do we know ECDAT's
answers are correct?"*

Each scenario here is a small, realistic repository where we know exactly
what is true -- what cryptography exists, where it exists, what
configuration and dependencies exist, and what ECDAT should (and should
not) conclude. A `ground_truth.json` in each scenario records that known
reality independently of ECDAT's internal data structures, so that the
evaluator (`../validate_scenarios.py`) can actually detect when ECDAT is
wrong, not just confirm that it runs.

## Scenarios

| Scenario | Tests |
| --- | --- |
| [`shadow_crypto/`](shadow_crypto/README.md) | Cryptography that exists in source but is never invoked -- a controlled input for future runtime/shadow-detection work. |
| [`configuration_mismatch/`](configuration_mismatch/README.md) | Source code and configuration deliberately disagreeing about which algorithm is authoritative -- a controlled input for future evidence-conflict work. |
| [`dependency_only/`](dependency_only/README.md) | A declared dependency that provides capability for an algorithm never actually used in source -- verifies DEPENDENCY evidence is never mistaken for proof of usage. |

## Ground truth design

Ground truth files use a common schema across all three scenarios:

- `expected_findings`: cryptographic findings that Discovery must produce,
  each annotated with which evidence sources should (and should not)
  attach to it, based on tracing the actual current collector logic --
  not aspirational behavior.
- `expected_absent`: algorithms that must **never** produce a
  `CryptoFinding` in that scenario, with the reasoning for why.
- `scenario_assertions`: free-form, scenario-specific facts (the
  mismatch, the dormant function, the capability/usage gap) intended for
  human review and future automation. These are not scored automatically.

The ground truth is intentionally independent of ECDAT's internal
`CryptoFinding` / `EvidenceResult` / `ConfidenceResult` schemas. It
describes reality in the controlled experiment, not what ECDAT is
expected to output internally.

## What this is not

This directory does not implement Risk scoring, PQC recommendations,
migration planning, runtime instrumentation, shadow detection, drift
detection, a knowledge graph, or CBOM generation. It creates the
controlled test data those future components will eventually be
evaluated against.

## Running the evaluator

From the repository root:

```
python3 validate_scenarios.py
```

See `../validate_scenarios.py` for details on what is and is not checked.
