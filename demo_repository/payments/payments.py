"""
Payment Processing Module for ECDAT Demo Repository.

This module simulates a payment processing service using AES-256 encryption for data protection.
"""

import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def generate_payment_key() -> bytes:
    """
    Generates a 256-bit (32-byte) key for AES encryption.
    """
    # AES-256 key generation (32 bytes = 256 bits)
    return os.urandom(32)


def encrypt_payment_data(payment_info: bytes, key: bytes) -> dict:
    """
    Encrypts sensitive payment data using AES-256-CBC.
    """
    # This AES 256 usage intentionally represents payment data encryption for data protection.
    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()

    # PKCS7 padding to 16-byte block boundary
    pad_len = 16 - (len(payment_info) % 16)
    padded_data = payment_info + bytes([pad_len] * pad_len)

    ciphertext = encryptor.update(padded_data) + encryptor.finalize()
    return {
        "ciphertext": ciphertext,
        "iv": iv
    }


def process_payment(account_id: str, amount: float) -> dict:
    """
    Simulates processing a payment by encrypting payment payload with AES-256.
    """
    key = generate_payment_key()
    payload = f"ACCOUNT:{account_id};AMOUNT:{amount}".encode("utf-8")
    encrypted_result = encrypt_payment_data(payload, key)
    return {
        "status": "PROCESSED",
        "encrypted_payload_len": len(encrypted_result["ciphertext"])
    }
