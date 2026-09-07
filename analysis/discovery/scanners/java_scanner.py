"""
Java Cryptographic Source Scanner for ECDAT (P1).

Provides basic, lightweight cryptographic discovery for Java (.java).
Focuses on Java Cryptography Architecture (JCA) APIs:
Cipher.getInstance, MessageDigest.getInstance, KeyPairGenerator.getInstance, Signature.getInstance.
Strips comments before matching to prevent false positives.
"""

from pathlib import Path
import re
from typing import List, Optional, Set, Tuple

from analysis.discovery.scanners.base import BaseScanner
from analysis.normalization.findings import (
    CryptoFinding,
    canonicalize_algorithm,
    infer_purpose,
)


def _strip_java_comments(source: str) -> str:
    """
    Strip Java comments while preserving line count and line indices.
    Replaces comment text with spaces so that lineno indexing remains exact.
    """
    def replace_comment(match):
        s = match.group(0)
        return re.sub(r"[^\n]", " ", s)

    # Multi-line comment: /* ... */
    # Single-line comment: // ...
    pattern = r"(/\*[\s\S]*?\*/)|(//[^\n]*)"
    return re.sub(pattern, replace_comment, source)


class JavaScanner(BaseScanner):
    """
    Lightweight Java Source Code Scanner (P1).
    
    Supports .java files.
    Identifies JCA calls (Cipher, MessageDigest, Signature, KeyPairGenerator).
    """

    @property
    def language_name(self) -> str:
        return "Java"

    @property
    def supported_extensions(self) -> Set[str]:
        return {".java"}

    def scan(
        self,
        file_path: Path,
        relative_path: str,
        asset: str,
    ) -> List[CryptoFinding]:
        try:
            raw_code = file_path.read_text(encoding="utf-8", errors="replace")
        except Exception:
            return []

        cleaned_code = _strip_java_comments(raw_code)
        findings: List[CryptoFinding] = []
        lines = cleaned_code.splitlines()

        # Regex patterns for JCA invocations
        cipher_pattern = re.compile(
            r"Cipher\.getInstance\(\s*['\"]([a-zA-Z0-9_\-/]+)['\"]",
            re.IGNORECASE,
        )
        digest_pattern = re.compile(
            r"MessageDigest\.getInstance\(\s*['\"]([a-zA-Z0-9_\-]+)['\"]",
            re.IGNORECASE,
        )
        key_gen_pattern = re.compile(
            r"KeyPairGenerator\.getInstance\(\s*['\"]([a-zA-Z0-9_\-]+)['\"]",
            re.IGNORECASE,
        )
        sig_pattern = re.compile(
            r"Signature\.getInstance\(\s*['\"]([a-zA-Z0-9_\-]+)['\"]",
            re.IGNORECASE,
        )

        for line_idx, line in enumerate(lines, start=1):
            # 1. Cipher.getInstance
            for m in cipher_pattern.finditer(line):
                transform = m.group(1)
                algo, variant = self._parse_cipher_transformation(transform)
                if algo:
                    # Look for cipher.init(Cipher.ENCRYPT_MODE / DECRYPT_MODE) in nearby lines
                    op = "ENCRYPT"
                    surrounding = " ".join(lines[max(0, line_idx - 1):min(len(lines), line_idx + 6)])
                    if "DECRYPT_MODE" in surrounding:
                        op = "DECRYPT"
                    
                    context = f"{asset} {transform}"
                    findings.append(CryptoFinding.create(
                        asset=asset,
                        algorithm=algo,
                        operation=op,
                        file_path=relative_path,
                        line=line_idx,
                        variant=variant,
                        purpose=infer_purpose(op, algo, context),
                        context_hints=context,
                    ))

            # 2. MessageDigest.getInstance
            for m in digest_pattern.finditer(line):
                algo_str = m.group(1)
                algo = self._parse_digest_algorithm(algo_str)
                if algo:
                    context = f"{asset} {algo_str}"
                    findings.append(CryptoFinding.create(
                        asset=asset,
                        algorithm=algo,
                        operation="HASH",
                        file_path=relative_path,
                        line=line_idx,
                        variant=None,
                        purpose="HASHING",
                        context_hints=context,
                    ))

            # 3. KeyPairGenerator.getInstance
            for m in key_gen_pattern.finditer(line):
                algo_str = m.group(1).upper()
                canon = canonicalize_algorithm(algo_str)
                if canon in ("RSA", "ECDSA", "ECDH"):
                    # Check key size initialization in nearby lines
                    variant = "2048" if canon == "RSA" else None
                    surrounding = " ".join(lines[max(0, line_idx - 1):min(len(lines), line_idx + 6)])
                    key_size_match = re.search(r"initialize\(\s*(\d+)", surrounding)
                    if key_size_match:
                        variant = key_size_match.group(1)

                    context = f"{asset} keypairgen {canon}"
                    findings.append(CryptoFinding.create(
                        asset=asset,
                        algorithm=canon,
                        operation="KEY_GENERATION",
                        file_path=relative_path,
                        line=line_idx,
                        variant=variant,
                        purpose=infer_purpose("KEY_GENERATION", canon, context),
                        context_hints=context,
                    ))

            # 4. Signature.getInstance
            for m in sig_pattern.finditer(line):
                sig_algo = m.group(1)
                algo = "RSA" if "rsa" in sig_algo.lower() else ("ECDSA" if "ecdsa" in sig_algo.lower() else None)
                if algo:
                    context = f"{asset} signature {sig_algo}"
                    findings.append(CryptoFinding.create(
                        asset=asset,
                        algorithm=algo,
                        operation="SIGN",
                        file_path=relative_path,
                        line=line_idx,
                        variant="2048" if algo == "RSA" else None,
                        purpose="AUTHENTICATION",
                        context_hints=context,
                    ))

        return findings

    def _parse_cipher_transformation(self, transform: str) -> Tuple[Optional[str], Optional[str]]:
        """Extract algorithm and variant from cipher transformation like AES/CBC/PKCS5Padding."""
        primary = transform.split("/")[0].upper()
        if "AES" in primary:
            return "AES", "256"
        elif "DESEDE" in primary or "TRIPLEDES" in primary or "3DES" in primary:
            return "TripleDES", "168"
        elif primary == "DES":
            return "DES", "56"
        elif "RSA" in primary:
            return "RSA", "2048"
        return None, None

    def _parse_digest_algorithm(self, name: str) -> Optional[str]:
        """Extract canonical digest name."""
        cleaned = name.replace("-", "").upper()
        if "SHA256" in cleaned:
            return "SHA256"
        elif "SHA1" in cleaned:
            return "SHA1"
        elif "MD5" in cleaned:
            return "MD5"
        return None

