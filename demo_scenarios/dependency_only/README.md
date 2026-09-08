# Scenario: dependency_only

## Purpose

Create a repository where a cryptographic library is declared as a
dependency but a particular algorithm it provides is not actually used in
source code.

## What this scenario is testing

`requirements.txt` declares `cryptography>=41.0.0`. Per ECDAT's current
`LIBRARY_CAPABILITIES` mapping, this library provides capability for RSA,
AES, TripleDES, DES, MD5, SHA1, SHA256, ECDSA, and ECDH. This scenario's
source code (`checksum/file_integrity.py`) uses exactly one of those --
SHA256 -- and none of the others.

This tests the core evidence semantic documented in
`docs/contracts/evidence_confidence_contract.md`:

> `DEPENDENCY` evidence represents library **capability**, not algorithm
> **usage**. The presence of a dependency such as `cryptography` does not
> mean RSA (or any other algorithm it supports) is actually being used.

## Files included

```
dependency_only/
    checksum/
        file_integrity.py   # uses SHA256 only
    requirements.txt        # declares 'cryptography'
    ground_truth.json
    README.md
```

## Cryptographic ground truth

| Algorithm | Actually used in source? | Dependency provides capability? |
| --- | --- | --- |
| SHA256 | Yes (`hashlib.sha256`) | Yes |
| RSA | No | Yes |
| AES | No | Yes |
| TripleDES | No | Yes |
| DES | No | Yes |
| MD5 | No | Yes |
| SHA1 | No | Yes |
| ECDSA | No | Yes |
| ECDH | No | Yes |

## Expected static observations

Discovery (Python AST scanner) is expected to find exactly one
`CryptoFinding`: SHA256, operation HASH, in
`checksum/file_integrity.py`. No `CryptoFinding` for RSA, AES,
TripleDES, DES, MD5, SHA1, ECDSA, or ECDH should ever be produced in this
scenario, because none of those APIs are called anywhere in source.

## Expected configuration observations

None. This scenario has no configuration files.

## Expected dependency observations

`DEPENDENCY` evidence is expected to attach to the SHA256 finding (real
usage, real capability). No `DEPENDENCY` evidence -- and no
`CryptoFinding` at all -- should exist for RSA or any of the other unused
algorithms, because the Evidence Layer only ever collects evidence for
findings that Discovery has already produced. A library declaring
capability for an algorithm that has no corresponding finding produces no
evidence for that algorithm at all in this pipeline; it is not itself
sufficient to manufacture a finding.

## Expected runtime behavior

`compute_file_checksum` (SHA256) is the only function defined and is the
active code path in this scenario. No runtime claim is made about any
other algorithm, since none exist to observe.

## Future ECDAT component

This scenario is a permanent regression guard for the Evidence Layer's
capability-vs-usage distinction, and a reference case for any future
component (Risk, PQC recommendation, dashboards) that might otherwise be
tempted to treat "vulnerable library declared" as equivalent to
"vulnerable algorithm in use."
