"""
Validation Script for ECDAT Demo Repository.

Verifies that:
1. Python cryptographic files import cleanly.
2. Active functions in auth, payments, and legacy run successfully.
3. ground_truth.json is valid JSON and contains all required cases.
4. security.conf is present and readable.
"""

import json
import os
import sys
import configparser

# Add demo_repository root to path for imports
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

from auth.auth import authenticate_user
from payments.payments import process_payment
from legacy.legacy import legacy_hash, generate_legacy_digest


def validate_ground_truth():
    ground_truth_path = os.path.join(BASE_DIR, "ground_truth.json")
    assert os.path.exists(ground_truth_path), "ground_truth.json missing!"
    with open(ground_truth_path, "r", encoding="utf-8") as f:
        cases = json.load(f)
    assert len(cases) == 5, f"Expected 5 ground truth cases, got {len(cases)}"
    print(f"[✓] ground_truth.json loaded successfully with {len(cases)} cases.")


def validate_security_conf():
    conf_path = os.path.join(BASE_DIR, "config", "security.conf")
    assert os.path.exists(conf_path), "security.conf missing!"
    config = configparser.ConfigParser()
    config.read(conf_path)
    assert "tls" in config and "cryptography" in config
    print("[✓] config/security.conf parsed successfully.")


def validate_crypto_executions():
    # 1. Auth RSA 2048
    auth_result = authenticate_user("user_123", b"test_payload_for_rsa_signature")
    assert auth_result["status"] == "AUTHENTICATED"
    print(f"[✓] Auth RSA 2048 active signing verified. Signature len: {auth_result['signature_len']}")

    # 2. Payment AES 256
    pay_result = process_payment("acc_9876", 499.99)
    assert pay_result["status"] == "PROCESSED"
    print(f"[✓] Payment AES-256 active encryption verified. Ciphertext len: {pay_result['encrypted_payload_len']}")

    # 3. Legacy SHA1
    sha1_out = legacy_hash(b"sample_data")
    assert len(sha1_out) == 40
    print(f"[✓] Legacy SHA1 verified: {sha1_out}")

    # 4. Legacy MD5
    md5_out = generate_legacy_digest(b"sample_data")
    assert len(md5_out) == 32
    print(f"[✓] Legacy MD5 verified: {md5_out}")


def validate_case_e_static():
    # 1 & 2. Validate ground_truth.json contains Case E with required attributes
    ground_truth_path = os.path.join(BASE_DIR, "ground_truth.json")
    with open(ground_truth_path, "r", encoding="utf-8") as f:
        cases = json.load(f)

    case_e = next((c for c in cases if c.get("id") == "ground_truth_005"), None)
    assert case_e is not None, "Case E (ground_truth_005) missing from ground_truth.json!"
    assert case_e["algorithm"] == "TripleDES", f"Expected TripleDES, got {case_e.get('algorithm')}"
    assert case_e["variant"] == "168", f"Expected 168, got {case_e.get('variant')}"
    assert case_e["operation"] == "ENCRYPT", f"Expected ENCRYPT, got {case_e.get('operation')}"
    assert case_e["expected_status"] == "UNUSED", f"Expected UNUSED, got {case_e.get('expected_status')}"
    assert case_e["expected_risk"] == "HIGH", f"Expected HIGH, got {case_e.get('expected_risk')}"
    assert case_e["expected_recommendation"] == "AES-256", f"Expected AES-256, got {case_e.get('expected_recommendation')}"

    # 3 & 4. Validate legacy/legacy.py contains unused_crypto_function and TripleDES usage without executing it
    legacy_path = os.path.join(BASE_DIR, "legacy", "legacy.py")
    assert os.path.exists(legacy_path), "legacy/legacy.py missing!"
    with open(legacy_path, "r", encoding="utf-8") as f:
        legacy_content = f.read()

    assert "def unused_crypto_function" in legacy_content, "unused_crypto_function not found in legacy/legacy.py!"
    assert "TripleDES" in legacy_content, "TripleDES cryptographic usage not found in legacy/legacy.py!"
    print("[✓] Case E static ground truth and source file presence verified (unexecuted).")


if __name__ == "__main__":
    print("=== Running ECDAT Demo Repository Validation ===")
    validate_ground_truth()
    validate_security_conf()
    validate_crypto_executions()
    validate_case_e_static()
    print("=== All Validations Passed Successfully! ===")

