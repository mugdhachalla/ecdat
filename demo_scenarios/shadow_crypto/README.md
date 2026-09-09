# Scenario: shadow_crypto

## Purpose

Create a controlled repository where cryptographic code exists in source
but is not exercised by the repository's own active code path.

## What this scenario is testing

The conceptual situation:

- **Static source evidence**: cryptography exists (DES encryption).
- **Runtime evidence**: cryptography is not exercised by this
  repository's active flow.

This scenario is designed for **future** runtime and shadow-cryptography
detection testing. It gives a future runtime/shadow observer component a
concrete case to prove: "crypto exists statically, and is not observed
during execution."

**ECDAT does not currently detect shadow cryptography.** No runtime
observation, shadow detection, or "unused code" analysis is implemented
by this scenario or by `validate_scenarios.py`. This scenario only
establishes the controlled precondition that a future component would
need.

## Files included

```
shadow_crypto/
    reporting/
        report_archive.py   # active function + dormant DES function
    requirements.txt        # declares 'cryptography'
    ground_truth.json
    README.md
```

## Cryptographic ground truth

`reporting/report_archive.py` defines two functions:

- `generate_report_summary()` -- the active function. Contains no
  cryptographic operations.
- `archive_report_legacy()` -- a legacy DES-CBC encryption routine. It is
  syntactically valid, real code, and is never called anywhere in this
  repository.

| Algorithm | Variant | Operation | File | Invoked in this repo? |
| --- | --- | --- | --- | --- |
| DES | 56 | ENCRYPT | `reporting/report_archive.py` | No |

## Expected static observations

Discovery (Python AST scanner) is expected to find exactly one
`CryptoFinding`: DES, variant 56, operation ENCRYPT, in
`reporting/report_archive.py`. This must be found via static analysis
alone -- the scanner never executes source code, so discovery of
`archive_report_legacy()` does not depend on it ever being called.

## Expected configuration observations

None. This scenario has no configuration files, so `CONFIGURATION`
evidence must be absent (0 items), not "unused" or "not applicable" --
simply absent because there is nothing to observe.

## Expected dependency observations

`requirements.txt` declares `cryptography>=41.0.0`, which provides DES
capability. `DEPENDENCY` evidence is therefore expected to attach to the
DES finding, representing that the project has a library capable of DES
operations -- not proof that DES is actively used.

## Expected runtime behavior

Not invoked by this repository's own active flow. `archive_report_legacy`
is dormant with respect to `generate_report_summary`, the only function
called elsewhere in this scenario. This scenario does not claim the
function can never be invoked by any external caller, reflection, or test
harness outside this repository -- only that it is not called within it.

## Future ECDAT component

A future runtime/shadow-detection engine, once implemented, would use
this scenario to demonstrate that a static `CryptoFinding` can exist with
no corresponding `RUNTIME` evidence, and to validate that ECDAT correctly
flags this as dormant ("shadow") cryptography rather than active usage.
