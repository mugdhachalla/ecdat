# Scenario: runtime_corroborated

## Purpose

Create a controlled repository where cryptographic code exists in source
**and** a committed runtime observation confirms it is actually
negotiated live, over a real TLS handshake.

## What this scenario is testing

The conceptual situation:

- **Static source evidence**: cryptography exists (RSA 2048 signing for
  authentication, AES-256 for session encryption).
- **Runtime evidence**: a real TLS 1.2 handshake was observed negotiating
  `ECDHE-RSA-AES256-GCM-SHA384` -- a cipher suite that carries both RSA
  (certificate authentication) and AES (record-layer cipher) at once.

This is the positive case for the Runtime Observation + Comparison track:
"crypto exists statically, and runtime evidence corroborates it,"
contrasted with `shadow_crypto/`'s negative case.

## Files included

```
runtime_corroborated/
    service/
        app.py                          # RSA-signed auth + AES-encrypted session
    runtime_fixture/
        snapshot.json                   # a real, committed RuntimeSnapshot
    requirements.txt                    # declares 'cryptography'
    ground_truth.json
    README.md
```

## Cryptographic ground truth

`service/app.py` defines a login flow using two operations:

| Algorithm | Variant | Operation | File | Line |
| --- | --- | --- | --- | --- |
| RSA | 2048 | SIGN | `service/app.py` | 28 |
| AES | 256 | ENCRYPT | `service/app.py` | 47 |

## Expected static observations

Discovery (Python AST scanner) finds exactly these two `CryptoFinding`s.
Both are actively exercised by `handle_login()`, the only public entry
point in this module.

## Expected dependency observations

`requirements.txt` declares `cryptography>=41.0.0`. `DEPENDENCY` evidence
attaches to both findings.

## Expected runtime observation

`runtime_fixture/snapshot.json` is not synthetic -- it wraps one
`RuntimeObservation` captured from a real, local TLS 1.2 handshake (via
`StdlibSSLTLSObserver`) against an in-process server presenting a genuine
self-signed RSA certificate, with the negotiated cipher suite fixed to
`ECDHE-RSA-AES256-GCM-SHA384`. Its `derived_algorithms` are
`("AES", "ECDH", "RSA", "SHA384")`.

`endpoint` and `observed_at` were relabeled after capture (to
`runtime-corroborated-demo.local:8443` and a fixed timestamp) purely so
the committed fixture reads as a stable, documented example rather than
an ephemeral local port -- the handshake data itself (TLS version, cipher
suite, certificate fingerprint) is exactly what was actually negotiated.

## Runtime Observation component (this track)

Running the real CLI against this scenario's two static findings and the
fixture snapshot produces `CORROBORATED` for both: RSA because it appears
in the cipher suite's authentication token, AES because it appears as the
record-layer cipher -- a single real TLS observation corroborating two
independent static findings at once, which is exactly how a real TLS
handshake's cipher suite works (it names both the certificate algorithm
and the session cipher together).

```
python3 -m analysis.intelligence.runtime.pipeline compare \
    demo_scenarios/runtime_corroborated \
    demo_scenarios/runtime_corroborated/runtime_fixture/snapshot.json
```
