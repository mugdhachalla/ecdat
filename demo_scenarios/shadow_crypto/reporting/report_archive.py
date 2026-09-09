"""
Report Archival Module for the ECDAT Shadow Crypto Scenario.

This module simulates a small enterprise reporting service. It contains a
legacy DES-based archival routine that is never invoked by the module's
active code path. The function is real, syntactically valid, and
statically discoverable, but it is intentionally dead code with respect
to this repository's own control flow.
"""

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def generate_report_summary(report_id: str, total_records: int) -> dict:
    """
    Active reporting function used by the application.

    Produces a plain summary object. Contains no cryptographic operations
    and represents the code path that actually executes in this scenario.
    """
    return {
        "report_id": report_id,
        "total_records": total_records,
        "status": "GENERATED",
    }


def archive_report_legacy(data: bytes, key: bytes) -> bytes:
    """
    Legacy DES-based report archival routine.

    This function is intentionally never called anywhere in this
    repository. It remains in the codebase as an example of dormant
    ("shadow") cryptography: statically discoverable via source analysis,
    but not exercised by this scenario's own execution path.
    """
    # Intentional shadow cryptography case: DES encryption defined but unused.
    iv = b"12345678"  # 8-byte IV for DES
    cipher = Cipher(algorithms.DES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()

    pad_len = 8 - (len(data) % 8)
    padded_data = data + bytes([pad_len] * pad_len)

    return encryptor.update(padded_data) + encryptor.finalize()
