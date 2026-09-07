"""
Authentication Module for ECDAT Demo Repository.

This module simulates an enterprise authentication service using RSA 2048 signing.
"""

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes


def generate_auth_keypair():
    """
    Generates an RSA keypair with a 2048-bit key size.
    Used for signing authentication payloads.
    """
    # This RSA 2048 usage intentionally represents authentication signing.
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    return private_key


def sign_authentication_data(private_key, data: bytes) -> bytes:
    """
    Signs authentication payload using RSA 2048 with PSS padding and SHA256.
    """
    # Active RSA 2048 signing operation for authentication.
    signature = private_key.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    return signature


def authenticate_user(user_id: str, auth_payload: bytes) -> dict:
    """
    Simulates a user authentication flow.
    Generates a signature over user_id and auth_payload.
    """
    key = generate_auth_keypair()
    signature = sign_authentication_data(key, auth_payload)
    return {
        "user_id": user_id,
        "status": "AUTHENTICATED",
        "signature_len": len(signature)
    }
