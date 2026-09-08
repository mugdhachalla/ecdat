# Scenario: drift_tls_config_change

## Purpose

Demonstrate a TLS protocol/configuration upgrade, isolated from any
certificate-identity change -- the server starts speaking a newer TLS
version and cipher, but keeps the same certificate.

## What this scenario is testing

- **Day 1**: `legacy.internal-demo.local:8443` negotiates TLS 1.0 with
  the legacy cipher `AES256-SHA` (implicit RSA key exchange, SHA-1 MAC).
- **Day 60**: the same endpoint, same certificate fingerprint, now
  negotiates TLS 1.3 with `TLS_AES_256_GCM_SHA384`.

This isolates a *protocol* change from an *algorithm/certificate* change
(see `drift_algorithm_change/` and `drift_certificate_change/`).

## Files included

```
drift_tls_config_change/
    snapshots/
        day1.json    # RuntimeSnapshot: TLSv1.0, AES256-SHA
        day60.json   # RuntimeSnapshot: TLSv1.3, TLS_AES_256_GCM_SHA384, same cert
    ground_truth.json
    README.md
```

## Expected drift observations

```
python3 -m analysis.intelligence.runtime.pipeline drift \
    demo_scenarios/drift_tls_config_change/snapshots/day1.json \
    demo_scenarios/drift_tls_config_change/snapshots/day60.json
```

produces exactly three events: `TLS_VERSION_CHANGED`,
`CIPHER_SUITE_CHANGED`, and `ALGORITHM_CHANGED` (the legacy suite's
implicit SHA-1 MAC becomes SHA-384 under the new cipher).
`CERTIFICATE_CHANGED` and `KEY_TYPE_CHANGED` are deliberately absent --
both snapshots carry the identical certificate fingerprint -- verifying
the Drift Engine attributes the change to the protocol configuration, not
a certificate swap.
