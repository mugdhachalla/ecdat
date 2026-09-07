"""
Legacy Cryptography Module for ECDAT Demo Repository.

This module contains intentional legacy cryptographic algorithms (SHA1, MD5)
and an unused legacy encryption function (TripleDES) for security analysis testing.
"""

import hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def legacy_hash(data: bytes) -> str:
    """
    Computes a SHA1 hash of the input data.
    This SHA1 usage intentionally represents legacy cryptography.
    """
    # Intentional legacy cryptographic hash using SHA1
    digest = hashlib.sha1(data).hexdigest()
    return digest


def generate_legacy_digest(data: bytes) -> str:
    """
    Computes an MD5 checksum of the input data.
    This MD5 usage intentionally represents legacy cryptography.
    """
    # Intentional legacy cryptographic hash using MD5
    digest = hashlib.md5(data).hexdigest()
    return digest


def unused_crypto_function(data: bytes, key: bytes) -> bytes:
    """
    Encrypts data using TripleDES (3DES).
    This function intentionally represents unused cryptographic code.
    It exists in the codebase but is never invoked during main application execution.
    """
    # Intentional unused legacy encryption case (3DES / TripleDES)
    iv = b"12345678"  # 8-byte IV for 3DES
    cipher = Cipher(algorithms.TripleDES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()

    pad_len = 8 - (len(data) % 8)
    padded_data = data + bytes([pad_len] * pad_len)

    return encryptor.update(padded_data) + encryptor.finalize()
