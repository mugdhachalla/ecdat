# Scenario: drift_algorithm_change

## Purpose

Demonstrate the exact case the Runtime + Drift track was asked to prove:
"Day 1: RSA 2048. Day 60: ECDSA P256. Cryptographic configuration
changed." Two committed `RuntimeSnapshot`s of the same endpoint show its
certificate's authentication algorithm changing while the TLS protocol
version stays the same.

## What this scenario is testing

- **Day 1**: `api.internal-demo.local:8443` negotiates
  `ECDHE-RSA-AES256-GCM-SHA384` over TLS 1.2 -- an RSA certificate.
- **Day 60**: the same endpoint negotiates
  `ECDHE-ECDSA-AES256-GCM-SHA384`, still over TLS 1.2 -- an EC/ECDSA
  certificate.

This isolates an *algorithm* change from a *protocol* change (see
`drift_tls_config_change/` for the reverse isolation).

## Files included

```
drift_algorithm_change/
    snapshots/
        day1.json    # RuntimeSnapshot: RSA auth, TLSv1.2
        day60.json   # RuntimeSnapshot: ECDSA auth, TLSv1.2
    ground_truth.json
    README.md
```

Both snapshots were built with `RuntimeObservation.create()` /
`RuntimeSnapshot.create()` directly (the same factories the real observer
uses), not hand-typed JSON, so their deterministic ids are genuine.

## Expected drift observations

Running the Drift Engine against this pair:

```
python3 -m analysis.intelligence.runtime.pipeline drift \
    demo_scenarios/drift_algorithm_change/snapshots/day1.json \
    demo_scenarios/drift_algorithm_change/snapshots/day60.json
```

produces exactly four events: `CIPHER_SUITE_CHANGED`, `ALGORITHM_CHANGED`,
`KEY_TYPE_CHANGED`, and `CERTIFICATE_CHANGED`. `TLS_VERSION_CHANGED` is
deliberately absent -- both days negotiated TLS 1.2 -- so this scenario
verifies the Drift Engine attributes the change correctly to the
algorithm/certificate, not the protocol version.
