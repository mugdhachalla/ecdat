"""
File Integrity Utility for the ECDAT Dependency-Only Scenario.

This module computes checksums for uploaded files. It depends on the
'cryptography' library (declared in requirements.txt), which provides
capability for several algorithms including RSA, AES, and others -- but
this module only ever performs a SHA-256 hash. No RSA, AES, or any other
algorithm supplied by 'cryptography' is used anywhere in this scenario.
"""

import hashlib


def compute_file_checksum(file_bytes: bytes) -> str:
    """
    Computes a SHA-256 checksum of the given file contents.

    This is the only cryptographic operation performed in this scenario.
    """
    return hashlib.sha256(file_bytes).hexdigest()
