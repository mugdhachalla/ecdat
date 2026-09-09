# Runtime Observation, Shadow Crypto, and Drift Detection

This document explains the Runtime Observation track in plain terms: what
it does, how it works, and where its limits are. It covers
`analysis/intelligence/contracts/runtime_contract.py` and everything under
`analysis/intelligence/runtime/`.

## Why this exists

Discovery reads source code and says "this repo *contains* RSA
encryption." That's a claim about code, not about behavior — the code
could be dead, or the live service could actually be configured
differently. This track adds an independent check: connect to the real,
running service and see what cryptography it *actually* negotiates, then
compare the two. It never modifies Discovery, Evidence, Confidence, or
Risk — it only adds a new kind of evidence alongside them.

## 1. How runtime observation works

`StdlibSSLTLSObserver` (`analysis/intelligence/runtime/observers/tls_observer.py`)
opens a real TCP connection to an endpoint (`host:port`) and performs a
genuine TLS handshake using Python's built-in `ssl`/`socket` modules —
no external libraries required. It reads back whatever the handshake
itself reveals: the negotiated TLS version, the cipher suite, and the
server's certificate.

It never sends or reads any application data. The connection closes
right after the handshake completes. There is no traffic to decrypt in
the first place.

One endpoint failing to connect doesn't stop the rest — a timeout or
refused connection is recorded as an observation with everything marked
"unavailable," not an exception that aborts the whole batch.

For a controlled, offline environment instead of a public site (useful
for demos, and for exercising a real certificate rotation), see
`runtime_lab/` — a small Docker Compose lab with two TLS services
(`runtime_lab/README.md`).

Try it yourself against any real site:

```bash
python3 -m analysis.intelligence.runtime.pipeline observe example.com:443
```

## 2. What information we collect

Only handshake metadata, ever:

| Field | Example |
| --- | --- |
| TLS version | `TLSv1.2`, `TLSv1.3` |
| Cipher suite | `ECDHE-RSA-AES256-GCM-SHA384` |
| Certificate fingerprint | sha256 hash of the certificate bytes |
| Certificate subject / issuer / validity dates | when determinable (see limitations) |
| Public key type / size | `RSA` / `2048`, when determinable |
| Signature algorithm | when determinable |

We also derive a list of canonical algorithm names from the cipher suite
(e.g. `ECDHE-RSA-AES256-GCM-SHA384` → `AES`, `ECDH`, `RSA`, `SHA384`),
reusing the exact same algorithm names Discovery already uses, so the two
sides of a comparison speak the same language.

**Never collected:** decrypted application data, plaintext of any kind,
or private key material. There is nothing in this design that could see
those things even if it tried — a TLS handshake doesn't expose them.

## 3. How static and runtime observations are compared

`ComparisonEngine` (`analysis/intelligence/runtime/comparison/engine.py`)
takes the `CryptoFinding`s Discovery already found and the
`RuntimeObservation`s the observer collected, and produces one of five
honest verdicts for each — never a guess:

| Outcome | Meaning |
| --- | --- |
| `CORROBORATED` | The finding's algorithm was actually seen running. |
| `STATIC_ONLY_UNVERIFIED` | The finding *could* have been seen, observations exist, but none matched — the real shadow-crypto signal. |
| `RUNTIME_ONLY_UNMAPPED` | Something was observed running with no matching static finding — worth a second look, not discarded. |
| `NO_RUNTIME_COVERAGE` | No observations exist at all — we simply never checked. |
| `OUT_OF_RUNTIME_SCOPE` | This kind of crypto could never be seen by a TLS observer, regardless (see below). |

The key rule: **"not observed" is never treated as "not used."** Those
are different claims, and the five-way split exists specifically so the
tool never collapses them into one.

## 4. How shadow crypto is identified

Not every static finding is something a TLS handshake could ever reveal.
A TLS observer can only see certificate authentication, key exchange, and
the negotiated cipher — it can never see, say, a file being encrypted
with DES for archival purposes, no matter how good the observer is.

`RuntimeObservabilityPolicy` (`analysis/intelligence/runtime/policies/observability_policy.py`)
is a simple allowlist of which `(algorithm, operation, purpose)`
combinations a TLS observer could ever corroborate. Anything not on that
list comes back `OUT_OF_RUNTIME_SCOPE`, not a shadow-crypto claim.

Only findings that pass this check *and* go unobserved come back as
`STATIC_ONLY_UNVERIFIED` — the actual "possible shadow crypto" signal.
This is what lets the existing `demo_scenarios/shadow_crypto/` fixture
(a dormant DES function) get classified correctly: it's `OUT_OF_RUNTIME_SCOPE`,
not a false shadow-crypto alarm, because no TLS observer could ever have
seen it either way.

## 5. How drift is detected

Each time you run `observe`, the result is a `RuntimeSnapshot` — a dated
bundle of observations. Snapshots are saved as plain JSON files under
`.ecdat/snapshots/` (`analysis/intelligence/runtime/snapshots/store.py`)
— no database, just files, matching how the rest of this project stores
things locally.

`DriftEngine` (`analysis/intelligence/runtime/drift/engine.py`) takes two
snapshots — an earlier one and a later one — and compares the same
endpoint field by field: TLS version, cipher suite, derived algorithms,
key type, certificate fingerprint. Each thing that changed becomes one
`DriftEvent`. An endpoint present in one snapshot but not the other is
reported as "appeared" or "disappeared" — worded that way deliberately,
since a missing endpoint might just have been unreachable that day, not
actually gone.

```bash
python3 -m analysis.intelligence.runtime.pipeline drift day1.json day60.json
```

## 6. Known limitations

- **Python's built-in `ssl` module can't read a certificate's key type,
  key size, or signature algorithm.** These are always marked
  "unavailable" unless the optional `cryptography` package is installed,
  in which case `CryptographyBackedCertificateParser` fills them in. The
  tool never guesses these values.
- **The observer doesn't verify certificates against a CA** (it uses
  `ssl.CERT_NONE`). This is intentional for observing self-signed
  demo/lab services and metadata-only handshakes — it should not be
  copied into code that handles real application traffic.
- **A handful of legacy cipher-suite names can't be fully decoded.**
  Some very old OpenSSL short names (e.g. `AES256-SHA`) omit "RSA"
  entirely because RSA was historically the only option — there's no way
  to recover that from the text of the name alone.
- **TLS 1.3 cipher names don't include the key-exchange or
  authentication algorithm** at all (that's negotiated separately) — so
  a TLS 1.3 observation naturally yields fewer algorithm tokens than a
  TLS 1.2 one. This is expected, not a bug.
- **The snapshot store is just files on one machine** — nothing stops
  two processes from writing at the same time. Fine for a single
  analyst's local use; not built for concurrent/shared use.
- **The `runtime_lab/` Docker services aren't always-on.** They're a
  local Compose lab you start/stop for a demo (`runtime_lab/README.md`),
  not a persistent, always-available service. Between demos, everything
  above stays verified against an in-process test server instead, so the
  fast test suite never depends on Docker being up.
- **This track runs on its own, not wired into an automatic pipeline.**
  You call `observe`, `compare`, and `drift` yourself; there's no single
  command that runs Discovery through Risk and this track together
  (nothing in this repo does that yet, even for the layers that already
  exist).
