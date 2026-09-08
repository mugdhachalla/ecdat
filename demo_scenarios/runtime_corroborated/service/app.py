"""
Runtime-Corroborated Demo Service.

Simulates a small service using RSA 2048 signing for authentication and
AES-256 for data encryption -- the same pair of algorithms a real TLS
server negotiating "ECDHE-RSA-AES256-GCM-SHA384" would use in its
handshake, which is what makes the committed runtime_fixture/observation.json
able to corroborate both findings from a single real observation.
"""

import os
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def generate_service_keypair():
    """Generates an RSA 2048 keypair used to sign authentication tokens."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    return private_key


def sign_auth_token(private_key, token_payload: bytes) -> bytes:
    """Signs an authentication token using RSA 2048 with PSS padding and SHA256."""
    signature = private_key.sign(
        token_payload,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    return signature


def generate_session_key() -> bytes:
    """Generates a 256-bit (32-byte) key for AES session encryption."""
    return os.urandom(32)


def encrypt_session_data(session_data: bytes, key: bytes) -> dict:
    """Encrypts session data using AES-256-CBC."""
    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()

    pad_len = 16 - (len(session_data) % 16)
    padded_data = session_data + bytes([pad_len] * pad_len)

    ciphertext = encryptor.update(padded_data) + encryptor.finalize()
    return {"ciphertext": ciphertext, "iv": iv}


def handle_login(user_id: str, session_payload: bytes) -> dict:
    """Simulates a login flow: sign an auth token, then encrypt the session."""
    keypair = generate_service_keypair()
    signature = sign_auth_token(keypair, session_payload)

    session_key = generate_session_key()
    encrypted = encrypt_session_data(session_payload, session_key)

    return {
        "user_id": user_id,
        "status": "LOGGED_IN",
        "signature_len": len(signature),
        "encrypted_session_len": len(encrypted["ciphertext"]),
    }
