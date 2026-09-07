"""
Comprehensive Test Suite for ECDAT Step 1: Crypto Discovery Engine.

Covers:
1. RSA detection (Case A: RSA 2048, SIGN, AUTHENTICATION)
2. AES detection (Case B: AES 256, ENCRYPT, ENCRYPTION)
3. SHA1 detection (Case C: SHA1, HASH, HASHING)
4. MD5 detection (Case D: MD5, HASH, HASHING)
5. TripleDES detection (Case E: TripleDES 168, ENCRYPT, ENCRYPTION)
6. Comment containing RSA is NOT detected as an API usage
7. TripleDES inside an unused function is statically detected without execution
8. Relative file paths are correct
9. Line numbers are accurate
10. Conformance to canonical CryptoFinding schema
11. Deterministic finding IDs (isolated from line numbers)
12. Ground truth coverage evaluation
13. JavaScript scanner basic support & comment stripping
14. Java scanner basic support & comment stripping
15. CLI execution and valid JSON output
"""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

# Ensure project root is on sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from analysis.discovery.repository_scanner import RepositoryScanner
from analysis.discovery.scanners.python_scanner import PythonScanner
from analysis.discovery.scanners.javascript_scanner import JavaScriptScanner
from analysis.discovery.scanners.java_scanner import JavaScanner
from analysis.normalization.findings import CryptoFinding
from analysis.normalization.id_generator import generate_finding_id


class TestCryptoDiscoveryEngine(unittest.TestCase):
    """Test suite for the ECDAT Crypto Discovery Engine."""

    @classmethod
    def setUpClass(cls):
        cls.demo_repo_path = PROJECT_ROOT / "demo_repository"
        assert cls.demo_repo_path.exists(), f"Demo repository not found at {cls.demo_repo_path}"
        cls.scanner = RepositoryScanner()
        cls.findings = cls.scanner.scan_repository(cls.demo_repo_path)
        cls.findings_by_algo = {f.algorithm: f for f in cls.findings}

    def test_01_rsa_detection(self):
        """Case A: RSA 2048 signing in auth/auth.py."""
        rsa_findings = [f for f in self.findings if f.algorithm == "RSA"]
        self.assertGreaterEqual(len(rsa_findings), 1, "RSA finding must be detected")
        case_a = rsa_findings[0]
        self.assertEqual(case_a.algorithm, "RSA")
        self.assertEqual(case_a.variant, "2048")
        self.assertEqual(case_a.operation, "SIGN")
        self.assertEqual(case_a.purpose, "AUTHENTICATION")
        self.assertEqual(case_a.asset, "auth")
        self.assertEqual(case_a.file, "auth/auth.py")
        self.assertEqual(case_a.line, 29)
        self.assertEqual(case_a.evidence_sources, ["SOURCE_CODE"])

    def test_02_aes_detection(self):
        """Case B: AES 256 encryption in payments/payments.py."""
        aes_findings = [f for f in self.findings if f.algorithm == "AES"]
        self.assertGreaterEqual(len(aes_findings), 1, "AES finding must be detected")
        case_b = aes_findings[0]
        self.assertEqual(case_b.algorithm, "AES")
        self.assertEqual(case_b.variant, "256")
        self.assertEqual(case_b.operation, "ENCRYPT")
        self.assertEqual(case_b.purpose, "ENCRYPTION")
        self.assertEqual(case_b.asset, "payments")
        self.assertEqual(case_b.file, "payments/payments.py")
        self.assertEqual(case_b.line, 25)
        self.assertEqual(case_b.evidence_sources, ["SOURCE_CODE"])

    def test_03_sha1_detection(self):
        """Case C: SHA1 hashing in legacy/legacy.py."""
        sha1_findings = [f for f in self.findings if f.algorithm == "SHA1"]
        self.assertGreaterEqual(len(sha1_findings), 1, "SHA1 finding must be detected")
        case_c = sha1_findings[0]
        self.assertEqual(case_c.algorithm, "SHA1")
        self.assertIsNone(case_c.variant)
        self.assertEqual(case_c.operation, "HASH")
        self.assertEqual(case_c.purpose, "HASHING")
        self.assertEqual(case_c.asset, "legacy")
        self.assertEqual(case_c.file, "legacy/legacy.py")
        self.assertEqual(case_c.line, 18)
        self.assertEqual(case_c.evidence_sources, ["SOURCE_CODE"])

    def test_04_md5_detection(self):
        """Case D: MD5 hashing in legacy/legacy.py."""
        md5_findings = [f for f in self.findings if f.algorithm == "MD5"]
        self.assertGreaterEqual(len(md5_findings), 1, "MD5 finding must be detected")
        case_d = md5_findings[0]
        self.assertEqual(case_d.algorithm, "MD5")
        self.assertIsNone(case_d.variant)
        self.assertEqual(case_d.operation, "HASH")
        self.assertEqual(case_d.purpose, "HASHING")
        self.assertEqual(case_d.asset, "legacy")
        self.assertEqual(case_d.file, "legacy/legacy.py")
        self.assertEqual(case_d.line, 28)
        self.assertEqual(case_d.evidence_sources, ["SOURCE_CODE"])

    def test_05_tripledes_detection(self):
        """Case E: TripleDES 168 encryption in legacy/legacy.py."""
        tdes_findings = [f for f in self.findings if f.algorithm == "TripleDES"]
        self.assertGreaterEqual(len(tdes_findings), 1, "TripleDES finding must be detected")
        case_e = tdes_findings[0]
        self.assertEqual(case_e.algorithm, "TripleDES")
        self.assertEqual(case_e.variant, "168")
        self.assertEqual(case_e.operation, "ENCRYPT")
        self.assertEqual(case_e.purpose, "ENCRYPTION")
        self.assertEqual(case_e.asset, "legacy")
        self.assertEqual(case_e.file, "legacy/legacy.py")
        self.assertEqual(case_e.line, 40)
        self.assertEqual(case_e.evidence_sources, ["SOURCE_CODE"])

    def test_06_comments_containing_crypto_ignored(self):
        """Verify comments containing '# uses RSA for legacy compatibility' do NOT produce findings."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            code_file = tmp_path / "dummy_service.py"
            code_file.write_text(
                '# uses RSA for legacy compatibility\n'
                '# AES-256 is recommended for all new data\n'
                '# hashlib.md5 is deprecated\n'
                'def regular_function():\n'
                '    """This function does not use cryptography."""\n'
                '    return 42\n'
            )
            scanner = PythonScanner()
            findings = scanner.scan(code_file, "dummy_service.py", "dummy")
            self.assertEqual(
                len(findings), 0,
                f"Comments and docstrings must not create findings! Got: {findings}"
            )

    def test_07_unused_function_statically_detected(self):
        """
        Verify TripleDES inside unused_crypto_function in legacy/legacy.py
        is statically detected without executing application code.
        """
        legacy_file = self.demo_repo_path / "legacy" / "legacy.py"
        scanner = PythonScanner()
        findings = scanner.scan(legacy_file, "legacy/legacy.py", "legacy")
        tdes_finding = next((f for f in findings if f.algorithm == "TripleDES"), None)
        self.assertIsNotNone(tdes_finding, "TripleDES must be statically discovered")
        self.assertEqual(tdes_finding.evidence_sources, ["SOURCE_CODE"])
        self.assertEqual(tdes_finding.operation, "ENCRYPT")
        self.assertEqual(tdes_finding.variant, "168")

    def test_08_relative_file_paths_correct(self):
        """Verify all file paths in findings are clean repository-relative paths."""
        expected_files = {"auth/auth.py", "payments/payments.py", "legacy/legacy.py"}
        discovered_files = {f.file for f in self.findings}
        self.assertTrue(expected_files.issubset(discovered_files))
        for f in self.findings:
            self.assertFalse(f.file.startswith("/"), f"Path must be relative, got: {f.file}")
            self.assertFalse(f.file.startswith("demo_repository"), f"Path must be relative to repo root, got: {f.file}")

    def test_09_line_numbers_accurate(self):
        """Verify line numbers match AST node lines in actual source files."""
        # Check that lines point to valid code lines in the respective files
        for f in self.findings:
            full_path = self.demo_repo_path / f.file
            lines = full_path.read_text().splitlines()
            self.assertGreater(f.line, 0)
            self.assertLessEqual(f.line, len(lines))
            target_line = lines[f.line - 1]
            # Verify the line contains relevant code, not a comment
            self.assertFalse(target_line.strip().startswith("#"), f"Line {f.line} is a comment: {target_line}")

    def test_10_normalized_cryptofinding_schema(self):
        """Verify all findings conform strictly to the canonical 9-field CryptoFinding schema."""
        required_keys = {
            "id", "asset", "algorithm", "variant", "operation",
            "purpose", "file", "line", "evidence_sources"
        }
        forbidden_keys = {
            "confidence", "risk", "pqc_recommendation", "status",
            "runtime_observed", "recommendation"
        }
        for f in self.findings:
            d = f.to_dict()
            self.assertEqual(set(d.keys()), required_keys, f"Finding schema mismatch: {d.keys()}")
            self.assertFalse(any(k in d for k in forbidden_keys), f"Forbidden future fields found: {d}")
            self.assertIsInstance(d["id"], str)
            self.assertIsInstance(d["asset"], str)
            self.assertIsInstance(d["algorithm"], str)
            self.assertIsInstance(d["operation"], str)
            self.assertIsInstance(d["purpose"], str)
            self.assertIsInstance(d["file"], str)
            self.assertIsInstance(d["line"], int)
            self.assertIsInstance(d["evidence_sources"], list)

    def test_11_deterministic_ids_not_line_dependent(self):
        """Verify finding IDs are deterministic and do not change when line numbers shift."""
        id1 = generate_finding_id(
            asset="auth",
            file_path="auth/auth.py",
            algorithm="RSA",
            operation="SIGN",
            qualifier="2048",
        )
        id2 = generate_finding_id(
            asset="auth",
            file_path="auth/auth.py",
            algorithm="RSA",
            operation="SIGN",
            qualifier="2048",
        )
        self.assertEqual(id1, id2, "Finding IDs must be deterministic")

        # Changing line number in factory does not change the ID
        f_line10 = CryptoFinding.create("auth", "RSA", "SIGN", "auth/auth.py", line=10, variant="2048")
        f_line50 = CryptoFinding.create("auth", "RSA", "SIGN", "auth/auth.py", line=50, variant="2048")
        self.assertEqual(f_line10.id, f_line50.id, "ID must be resilient to code line movement")

    def test_12_ground_truth_coverage(self):
        """
        Evaluation test: Verify every intended ground truth case has a corresponding discovery finding.
        (Does not require exact JSON equality, verifies coverage of algorithms/variants/operations).
        """
        gt_path = self.demo_repo_path / "ground_truth.json"
        with open(gt_path, "r", encoding="utf-8") as f:
            ground_truth = json.load(f)

        self.assertEqual(len(ground_truth), 5, "Expected 5 ground truth cases")

        for gt_case in ground_truth:
            gt_algo = gt_case["algorithm"]
            gt_file = gt_case["file"]
            gt_op = gt_case["operation"]

            # Match finding
            matching = [
                f for f in self.findings
                if f.algorithm == gt_algo and f.file == gt_file and f.operation == gt_op
            ]
            self.assertTrue(
                len(matching) >= 1,
                f"Missing finding for ground truth case {gt_case['id']} ({gt_algo} in {gt_file})"
            )
            matched = matching[0]
            if gt_case.get("variant") is not None:
                self.assertEqual(matched.variant, str(gt_case["variant"]))

    def test_13_javascript_scanner(self):
        """Verify JavaScript scanner handles Node.js crypto and strips comments."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            js_file = tmp_path / "server.js"
            js_file.write_text(
                '// This comment mentions RSA and AES\n'
                '/* Multi-line comment\n'
                '   crypto.createHash("md5")\n'
                '*/\n'
                'const crypto = require("crypto");\n'
                'const cipher = crypto.createCipheriv("aes-256-cbc", key, iv);\n'
                'const hash = crypto.createHash("sha256");\n'
            )
            scanner = JavaScriptScanner()
            findings = scanner.scan(js_file, "server.js", "frontend_api")
            self.assertEqual(len(findings), 2)
            algos = {f.algorithm for f in findings}
            self.assertEqual(algos, {"AES", "SHA256"})
            aes_finding = next(f for f in findings if f.algorithm == "AES")
            self.assertEqual(aes_finding.variant, "256")
            self.assertEqual(aes_finding.operation, "ENCRYPT")
            # Line 6 is the cipher creation
            self.assertEqual(aes_finding.line, 6)

    def test_14_java_scanner(self):
        """Verify Java scanner handles JCA APIs and strips comments."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            java_file = tmp_path / "CryptoService.java"
            java_file.write_text(
                '// Cipher.getInstance("DES") inside comment\n'
                'package com.example.service;\n'
                'import javax.crypto.Cipher;\n'
                'import java.security.MessageDigest;\n'
                'public class CryptoService {\n'
                '    public void init() throws Exception {\n'
                '        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");\n'
                '        MessageDigest md = MessageDigest.getInstance("SHA-256");\n'
                '    }\n'
                '}\n'
            )
            scanner = JavaScanner()
            findings = scanner.scan(java_file, "CryptoService.java", "backend_service")
            self.assertEqual(len(findings), 2)
            algos = {f.algorithm for f in findings}
            self.assertEqual(algos, {"AES", "SHA256"})
            aes_finding = next(f for f in findings if f.algorithm == "AES")
            self.assertEqual(aes_finding.variant, "256")
            self.assertEqual(aes_finding.line, 7)

    def test_15_cli_execution(self):
        """Verify running the repository scanner via CLI produces valid JSON output."""
        cmd = [
            sys.executable,
            str(PROJECT_ROOT / "analysis" / "discovery" / "repository_scanner.py"),
            str(self.demo_repo_path),
        ]
        result = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, f"CLI execution failed: {result.stderr}")
        parsed = json.loads(result.stdout)
        self.assertIsInstance(parsed, list)
        self.assertEqual(len(parsed), 5)


if __name__ == "__main__":
    unittest.main()

