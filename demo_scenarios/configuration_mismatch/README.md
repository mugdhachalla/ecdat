# Scenario: configuration_mismatch

## Purpose

Create a controlled application where source code and configuration
intentionally disagree about which cryptographic algorithm is
authoritative.

## What this scenario is testing

- **Source code** (`auth_service/AuthTokenService.java`): signs
  authentication tokens using **ECDSA**
  (`Signature.getInstance("SHA256withECDSA")`).
- **Configuration** (`config/service.conf`): declares
  `SIGNATURE_ALGORITHM = RSA2048`, i.e. **RSA**, as the standard signature
  algorithm.

These two evidence sources describe different algorithms for the same
conceptual responsibility (signing authentication tokens). This scenario
is a controlled input for future Evidence Fusion, Confidence uncertainty,
and configuration-drift work.

**Important, verified current behavior:** the current
`ConfigurationEvidenceCollector` only emits a `CONFIGURATION` evidence
item when a configuration setting textually matches the algorithm of an
**already-discovered** `CryptoFinding`. Because no RSA `CryptoFinding`
exists in this scenario (RSA never appears in source) and the token
`"ECDSA"` does not appear anywhere in `service.conf`, this mismatch
currently surfaces as **zero `CONFIGURATION` evidence items** attached to
the ECDSA finding -- not as an explicit contradicting evidence item. The
Confidence Engine's Dempster-Shafer conflict math (`K`, the `conflicted`
flag) is already fully implemented and tested, but it has nothing to
combine here, because only one evidence source (`SOURCE_CODE`) is ever
produced for this finding today.

This is documented explicitly in `ground_truth.json` so the gap is
visible and testable, not silently assumed away.

## Files included

```
configuration_mismatch/
    auth_service/
        AuthTokenService.java   # signs tokens with ECDSA
    config/
        service.conf            # declares RSA2048 as SIGNATURE_ALGORITHM
    ground_truth.json
    README.md
```

## Cryptographic ground truth

| Source | Algorithm | Where |
| --- | --- | --- |
| Source code | ECDSA | `auth_service/AuthTokenService.java` (`Signature.getInstance("SHA256withECDSA")`) |
| Configuration | RSA (2048) | `config/service.conf` (`[cryptography] SIGNATURE_ALGORITHM = RSA2048`) |

`Mismatch = true`: no RSA operation exists anywhere in source, and the
ECDSA operation in source is not reflected anywhere in configuration.

## Expected static observations

Discovery (Java scanner) is expected to find exactly one `CryptoFinding`:
ECDSA, operation SIGN, in `auth_service/AuthTokenService.java`. No RSA
`CryptoFinding` should ever be produced -- Discovery only scans source
files, never configuration files.

## Expected configuration observations

Zero `CONFIGURATION` evidence items for the ECDSA finding (see verified
current behavior above). The RSA2048 setting in `service.conf` remains an
orphan signal, not attached to any finding.

## Expected dependency observations

None. This scenario has no Python-style requirements manifest, and the
current `DependencyEvidenceCollector` only parses Python requirements
files (`requirements.txt`, etc.), not Java build manifests such as
`pom.xml`.

## Expected runtime behavior

Not evaluated by this scenario. No runtime claim is made either way.

## Future ECDAT component

Future evidence-conflict and configuration-drift detection work, once the
Evidence Layer or a downstream component gains the ability to represent
cross-source disagreement explicitly (e.g. an `EvidencePolarity.CONTRADICTS`
observation), would use this scenario as a controlled case with a known,
unambiguous mismatch.
