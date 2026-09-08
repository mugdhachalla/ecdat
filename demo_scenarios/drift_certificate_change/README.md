# Scenario: drift_certificate_change

## Purpose

Demonstrate a routine certificate rotation, isolated from any
cryptographic algorithm change -- the same key type and cipher suite,
just a different certificate.

## What this scenario is testing

- **Day 1**: `payments.internal-demo.local:8443` presents a certificate
  fingerprinted `fp_cert_v1_2026`.
- **Day 60** (a year later, in this scenario's story): the same endpoint,
  same cipher suite (`ECDHE-RSA-AES256-GCM-SHA384`), same key type (RSA),
  presents a renewed certificate fingerprinted `fp_cert_v2_2027`.

This isolates a *certificate-identity* change from an *algorithm* change
(see `drift_algorithm_change/`) and from a *protocol* change (see
`drift_tls_config_change/`).

## Files included

```
drift_certificate_change/
    snapshots/
        day1.json    # RuntimeSnapshot: cert fp_cert_v1_2026
        day60.json   # RuntimeSnapshot: cert fp_cert_v2_2027, same algorithm/cipher
    ground_truth.json
    README.md
```

## Expected drift observations

```
python3 -m analysis.intelligence.runtime.pipeline drift \
    demo_scenarios/drift_certificate_change/snapshots/day1.json \
    demo_scenarios/drift_certificate_change/snapshots/day60.json
```

produces exactly one event: `CERTIFICATE_CHANGED`. No `ALGORITHM_CHANGED`,
`KEY_TYPE_CHANGED`, or `TLS_VERSION_CHANGED` should appear -- this
scenario verifies the Drift Engine doesn't over-report a routine cert
renewal as a cryptographic configuration change.
