"""
JavaScript Cryptographic Source Scanner for ECDAT (P1).

Provides basic, lightweight cryptographic discovery for JavaScript (.js, .mjs).
Focuses on Node.js crypto module and Web Crypto API.
Strips comments before matching to prevent false positives from comments/docs.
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


def _strip_js_comments(source: str) -> str:
    """
    Strip JavaScript comments while preserving line count and line indices.
    Replaces comment text with spaces so that lineno indexing remains exact.
    """
    def replace_comment(match):
        s = match.group(0)
        # Preserve newlines in multi-line comments
        return re.sub(r"[^\n]", " ", s)

    # Multi-line comment: /* ... */
    # Single-line comment: // ...
    pattern = r"(/\*[\s\S]*?\*/)|(//[^\n]*)"
    return re.sub(pattern, replace_comment, source)


class JavaScriptScanner(BaseScanner):
    """
    Lightweight JavaScript Source Code Scanner (P1).
    
    Supports .js and .mjs files.
    Identifies Node.js `crypto` calls and Web Crypto APIs.
    """

    @property
    def language_name(self) -> str:
        return "JavaScript"

    @property
    def supported_extensions(self) -> Set[str]:
        return {".js", ".mjs"}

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

        cleaned_code = _strip_js_comments(raw_code)
        findings: List[CryptoFinding] = []
        lines = cleaned_code.splitlines()

        # Regex patterns for Node.js and Web Crypto APIs
        # 1. createCipheriv / createDecipheriv
        cipher_pattern = re.compile(
            r"crypto\.(createCipheriv|createDecipheriv)\(\s*['\"]([a-zA-Z0-9_-]+)['\"]",
            re.IGNORECASE,
        )
        # 2. createHash
        hash_pattern = re.compile(
            r"crypto\.createHash\(\s*['\"]([a-zA-Z0-9_-]+)['\"]",
            re.IGNORECASE,
        )
        # 3. generateKeyPairSync / generateKeyPair for RSA
        rsa_pattern = re.compile(
            r"crypto\.generateKeyPair(?:Sync)?\(\s*['\"]rsa['\"]",
            re.IGNORECASE,
        )
        # 4. Web Crypto subtle.digest
        subtle_digest_pattern = re.compile(
            r"crypto\.subtle\.digest\(\s*['\"]([a-zA-Z0-9_-]+)['\"]",
            re.IGNORECASE,
        )
        # 5. Web Crypto subtle.encrypt
        subtle_encrypt_pattern = re.compile(
            r"crypto\.subtle\.(encrypt|decrypt)\(\s*\{[^\}]*name:\s*['\"]([a-zA-Z0-9_-]+)['\"]",
            re.IGNORECASE,
        )

        for line_idx, line in enumerate(lines, start=1):
            # 1. Ciphers
            for m in cipher_pattern.finditer(line):
                method = m.group(1)
                cipher_str = m.group(2).lower()
                op = "ENCRYPT" if "cipher" in method.lower() and "decipher" not in method.lower() else "DECRYPT"
                
                algo, variant = self._parse_cipher_name(cipher_str)
                if algo:
                    context = f"{asset} {method} {cipher_str}"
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

            # 2. Hashes
            for m in hash_pattern.finditer(line):
                hash_name = m.group(1).lower()
                algo = self._parse_hash_name(hash_name)
                if algo:
                    context = f"{asset} {hash_name}"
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

            # 3. RSA KeyGen
            for m in rsa_pattern.finditer(line):
                # Search for modulusLength in surrounding lines
                variant = "2048"
                surrounding = " ".join(lines[max(0, line_idx - 1):min(len(lines), line_idx + 5)])
                len_match = re.search(r"modulusLength:\s*(\d+)", surrounding)
                if len_match:
                    variant = len_match.group(1)
                context = f"{asset} rsa keygen"
                findings.append(CryptoFinding.create(
                    asset=asset,
                    algorithm="RSA",
                    operation="KEY_GENERATION",
                    file_path=relative_path,
                    line=line_idx,
                    variant=variant,
                    purpose=infer_purpose("KEY_GENERATION", "RSA", context),
                    context_hints=context,
                ))

            # 4. Web Crypto digest
            for m in subtle_digest_pattern.finditer(line):
                hash_name = m.group(1).lower()
                algo = self._parse_hash_name(hash_name)
                if algo:
                    findings.append(CryptoFinding.create(
                        asset=asset,
                        algorithm=algo,
                        operation="HASH",
                        file_path=relative_path,
                        line=line_idx,
                        variant=None,
                        purpose="HASHING",
                        context_hints=f"{asset} webcrypto digest",
                    ))

            # 5. Web Crypto encrypt/decrypt
            for m in subtle_encrypt_pattern.finditer(line):
                method = m.group(1)
                algo_str = m.group(2).upper()
                op = "ENCRYPT" if method == "encrypt" else "DECRYPT"
                canon = canonicalize_algorithm(algo_str)
                if canon in ("AES", "RSA"):
                    findings.append(CryptoFinding.create(
                        asset=asset,
                        algorithm=canon,
                        operation=op,
                        file_path=relative_path,
                        line=line_idx,
                        variant="256" if canon == "AES" else None,
                        purpose=infer_purpose(op, canon, f"{asset} webcrypto"),
                        context_hints=f"{asset} webcrypto",
                    ))

        return findings

    def _parse_cipher_name(self, cipher_str: str) -> Tuple[Optional[str], Optional[str]]:
        """Extract canonical algorithm and variant from cipher string (e.g. aes-256-cbc)."""
        if "aes" in cipher_str:
            variant = "256" if "256" in cipher_str else ("128" if "128" in cipher_str else ("192" if "192" in cipher_str else "256"))
            return "AES", variant
        elif "des-ede3" in cipher_str or "tripledes" in cipher_str or "3des" in cipher_str:
            return "TripleDES", "168"
        elif "des" in cipher_str:
            return "DES", "56"
        return None, None

    def _parse_hash_name(self, hash_str: str) -> Optional[str]:
        """Extract canonical hash algorithm name."""
        cleaned = hash_str.replace("-", "").lower()
        if "sha256" in cleaned:
            return "SHA256"
        elif "sha1" in cleaned:
            return "SHA1"
        elif "md5" in cleaned:
            return "MD5"
        return None

