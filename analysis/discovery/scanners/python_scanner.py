"""
Python AST Cryptographic Source Scanner for ECDAT.

P0 Scanner: Implements robust, language-aware cryptographic discovery
using Python's built-in AST parser.

Features:
- Complete immunity to comments (comments do not produce AST call/import nodes).
- Detects cryptography hazmat primitives (ciphers, asymmetric signing, padding).
- Detects hashlib algorithms (MD5, SHA1, SHA256, hashlib.new).
- Detects PyCryptodome / Crypto libraries.
- Discovers unused functions statically (e.g. Case E: TripleDES) without executing code.
- Infers variants from AST arguments (key_size, urandom bytes, docstrings).
- Extracts exact 1-indexed source line numbers.
"""

import ast
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from analysis.discovery.scanners.base import BaseScanner
from analysis.normalization.findings import (
    CryptoFinding,
    canonicalize_algorithm,
    canonicalize_operation,
    infer_purpose,
)


class PythonASTVisitor(ast.NodeVisitor):
    """
    AST Visitor that inspects Python code for cryptographic usage.
    """

    def __init__(self, relative_path: str, asset: str, source_code: str):
        self.relative_path = relative_path
        self.asset = asset
        self.source_code = source_code
        self.findings: List[CryptoFinding] = []

        # Scope context
        self.current_function: Optional[str] = None
        self.function_docstrings: Dict[str, str] = {}
        self.module_docstring: str = ""

        # Tracking key generation within the module
        # Maps var_name or function_name -> (algorithm, variant, lineno)
        self.asymmetric_keys: Dict[str, Tuple[str, Optional[str], int]] = {}
        self.symmetric_keys: Dict[str, Tuple[str, Optional[str], int]] = {}
        
        # Parent mapping for AST nodes to detect nested calls (e.g. hashes inside PSS)
        self.parent_map: Dict[ast.AST, ast.AST] = {}

    def build_parent_map(self, tree: ast.AST):
        """Populate parent mapping for all AST nodes."""
        for parent in ast.walk(tree):
            for child in ast.iter_child_nodes(parent):
                self.parent_map[child] = parent

    def is_inside_signature_or_cipher(self, node: ast.AST) -> bool:
        """
        Check if an AST node (like hashes.SHA256) is an argument inside
        a signature, padding (PSS/OAEP), or cipher mode rather than a standalone hash.
        """
        curr = self.parent_map.get(node)
        while curr:
            if isinstance(curr, ast.Call):
                func_name = self._get_call_name(curr.func)
                # Signature APIs, padding schemes, MGF
                if func_name in (
                    "PSS", "OAEP", "MGF1", "sign", "verify",
                    "padding.PSS", "padding.OAEP", "padding.MGF1",
                    "Cipher", "HMAC", "hmac.new"
                ) or func_name.endswith((".PSS", ".OAEP", ".MGF1", ".sign", ".verify")):
                    return True
            curr = self.parent_map.get(curr)
        return False

    def _get_call_name(self, node: ast.AST) -> str:
        """Extract full dotted name from an AST expression."""
        if isinstance(node, ast.Name):
            return node.id
        elif isinstance(node, ast.Attribute):
            val_str = self._get_call_name(node.value)
            return f"{val_str}.{node.attr}" if val_str else node.attr
        return ""

    def _get_constant_value(self, node: ast.AST) -> Optional[Any]:
        """Extract literal constant value from an AST node."""
        if isinstance(node, ast.Constant):
            return node.value
        return None

    def visit_Module(self, node: ast.Module):
        self.module_docstring = ast.get_docstring(node) or ""
        self.build_parent_map(node)
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef):
        prev_func = self.current_function
        self.current_function = node.name
        doc = ast.get_docstring(node) or ""
        self.function_docstrings[node.name] = doc
        
        # Check if function returns os.urandom(32) -> 256 bits for AES
        for child in ast.walk(node):
            if isinstance(child, ast.Return) and child.value:
                if isinstance(child.value, ast.Call):
                    call_name = self._get_call_name(child.value.func)
                    if call_name in ("os.urandom", "urandom") and child.value.args:
                        val = self._get_constant_value(child.value.args[0])
                        if val == 32:
                            self.symmetric_keys[node.name] = ("AES", "256", child.value.lineno)
                        elif val == 24:
                            self.symmetric_keys[node.name] = ("TripleDES", "168", child.value.lineno)
                        elif val == 16:
                            self.symmetric_keys[node.name] = ("AES", "128", child.value.lineno)

        self.generic_visit(node)
        self.current_function = prev_func

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        prev_func = self.current_function
        self.current_function = node.name
        self.function_docstrings[node.name] = ast.get_docstring(node) or ""
        self.generic_visit(node)
        self.current_function = prev_func

    def visit_Assign(self, node: ast.Assign):
        """Track variable assignments to cryptographic keys and ciphers."""
        if isinstance(node.value, ast.Call):
            call_name = self._get_call_name(node.value.func)
            
            # 1. RSA Key Generation: rsa.generate_private_key(...)
            if call_name in ("rsa.generate_private_key", "generate_private_key"):
                variant = None
                for kw in node.value.keywords:
                    if kw.arg == "key_size":
                        cval = self._get_constant_value(kw.value)
                        if cval:
                            variant = str(cval)
                # Check positional args if not in keywords
                if not variant and len(node.value.args) >= 2:
                    cval = self._get_constant_value(node.value.args[1])
                    if cval:
                        variant = str(cval)
                if not variant:
                    variant = "2048"

                for target in node.targets:
                    if isinstance(target, ast.Name):
                        self.asymmetric_keys[target.id] = ("RSA", variant, node.value.lineno)
                self.asymmetric_keys["__latest_rsa__"] = ("RSA", variant, node.value.lineno)

            # 2. Key from os.urandom
            elif call_name in ("os.urandom", "urandom") and node.value.args:
                val = self._get_constant_value(node.value.args[0])
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        if val == 32:
                            self.symmetric_keys[target.id] = ("AES", "256", node.value.lineno)
                        elif val == 24:
                            self.symmetric_keys[target.id] = ("TripleDES", "168", node.value.lineno)
                        elif val == 16:
                            self.symmetric_keys[target.id] = ("AES", "128", node.value.lineno)

            # 3. Key from key generation helper function call
            elif call_name in self.symmetric_keys:
                key_info = self.symmetric_keys[call_name]
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        self.symmetric_keys[target.id] = key_info

            elif call_name in self.asymmetric_keys:
                key_info = self.asymmetric_keys[call_name]
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        self.asymmetric_keys[target.id] = key_info

        self.generic_visit(node)

    def visit_Call(self, node: ast.Call):
        """Analyze function / method calls for cryptographic APIs."""
        call_name = self._get_call_name(node.func)
        
        # -------------------------------------------------------------
        # A. Asymmetric Signing: private_key.sign(...)
        # -------------------------------------------------------------
        if isinstance(node.func, ast.Attribute) and node.func.attr == "sign":
            # Check if this is an asymmetric signing call
            # 1. Receiver is a tracked key or named private_key / key
            recv_name = self._get_call_name(node.func.value)
            key_info = self.asymmetric_keys.get(recv_name) or self.asymmetric_keys.get("__latest_rsa__")
            
            # Check padding argument for PSS (RSA) or ECDSA
            is_rsa_padding = False
            for arg in node.args:
                arg_name = self._get_call_name(arg)
                if "PSS" in arg_name or "OAEP" in arg_name or "padding" in arg_name:
                    is_rsa_padding = True
                    break

            if key_info or is_rsa_padding or "key" in recv_name.lower():
                algo = key_info[0] if key_info else ("RSA" if is_rsa_padding else "RSA")
                variant = key_info[1] if key_info else ("2048" if algo == "RSA" else None)
                
                context = f"{self.asset} {self.current_function or ''} {self.module_docstring}"
                finding = CryptoFinding.create(
                    asset=self.asset,
                    algorithm=algo,
                    operation="SIGN",
                    file_path=self.relative_path,
                    line=node.lineno,
                    variant=variant,
                    purpose=infer_purpose("SIGN", algo, context),
                    context_hints=context,
                )
                self.findings.append(finding)

        # -------------------------------------------------------------
        # B. Asymmetric Key Generation: rsa.generate_private_key(...)
        # -------------------------------------------------------------
        elif call_name in ("rsa.generate_private_key", "generate_private_key"):
            # Check if sign() is also called in this module.
            # If sign() is present, Case A represents the signing operation.
            # However, if sign is NOT in the module, report KEY_GENERATION.
            # To be thorough: we check if the entire AST has a .sign call.
            has_sign_call = self._has_method_call(self.parent_map.get(node), "sign")
            if not has_sign_call:
                variant = "2048"
                for kw in node.keywords:
                    if kw.arg == "key_size":
                        cval = self._get_constant_value(kw.value)
                        if cval:
                            variant = str(cval)
                context = f"{self.asset} {self.current_function or ''} {self.module_docstring}"
                finding = CryptoFinding.create(
                    asset=self.asset,
                    algorithm="RSA",
                    operation="KEY_GENERATION",
                    file_path=self.relative_path,
                    line=node.lineno,
                    variant=variant,
                    purpose="AUTHENTICATION" if "auth" in context.lower() else "UNKNOWN",
                    context_hints=context,
                )
                self.findings.append(finding)

        # -------------------------------------------------------------
        # C. Symmetric Ciphers: Cipher(algorithms.AES(key), modes.CBC(iv))
        # -------------------------------------------------------------
        elif call_name in ("Cipher", "ciphers.Cipher"):
            if node.args:
                algo_node = node.args[0]
                if isinstance(algo_node, ast.Call):
                    algo_name_raw = self._get_call_name(algo_node.func)
                    self._handle_cipher_algorithm(algo_name_raw, algo_node, node)

        elif call_name.startswith("algorithms."):
            # Standalone algorithms.AES(...) or algorithms.TripleDES(...)
            # Check if parent is Cipher; if not, handle it
            parent = self.parent_map.get(node)
            if not (isinstance(parent, ast.Call) and self._get_call_name(parent.func) in ("Cipher", "ciphers.Cipher")):
                self._handle_cipher_algorithm(call_name, node, node)

        # -------------------------------------------------------------
        # D. Python hashlib: hashlib.sha1, md5, sha256
        # -------------------------------------------------------------
        elif call_name in ("hashlib.sha1", "sha1"):
            self._record_hash_finding("SHA1", node)
        elif call_name in ("hashlib.md5", "md5"):
            self._record_hash_finding("MD5", node)
        elif call_name in ("hashlib.sha256", "sha256"):
            if not self.is_inside_signature_or_cipher(node):
                self._record_hash_finding("SHA256", node)

        elif call_name in ("hashlib.new", "new"):
            if node.args:
                algo_str = self._get_constant_value(node.args[0])
                if algo_str and isinstance(algo_str, str):
                    canon = canonicalize_algorithm(algo_str)
                    if canon in ("MD5", "SHA1", "SHA256"):
                        self._record_hash_finding(canon, node)

        # -------------------------------------------------------------
        # E. PyCryptodome / Crypto Ciphers & Hashes
        # -------------------------------------------------------------
        elif "Crypto.Cipher" in call_name or "Cipher.AES" in call_name:
            if "AES" in call_name:
                self._record_pycryptodome_cipher("AES", node)
            elif "DES3" in call_name or "TripleDES" in call_name:
                self._record_pycryptodome_cipher("TripleDES", node, variant="168")
            elif "DES" in call_name:
                self._record_pycryptodome_cipher("DES", node, variant="56")

        self.generic_visit(node)

    def _handle_cipher_algorithm(self, algo_name_raw: str, algo_call_node: ast.Call, cipher_call_node: ast.Call):
        """Process a symmetric cipher algorithm instantiation."""
        algo_base = algo_name_raw.split(".")[-1]
        canon_algo = canonicalize_algorithm(algo_base)

        if canon_algo not in ("AES", "TripleDES", "DES"):
            return

        variant = None
        if canon_algo == "TripleDES":
            variant = "168"
        elif canon_algo == "DES":
            variant = "56"
        elif canon_algo == "AES":
            # Infer variant from key parameter
            variant = self._infer_aes_variant(algo_call_node)

        # Determine operation (ENCRYPT vs DECRYPT)
        op = self._infer_cipher_operation(cipher_call_node)

        # Context and purpose
        func_doc = self.function_docstrings.get(self.current_function or "", "")
        context = f"{self.asset} {self.current_function or ''} {func_doc} {self.module_docstring}"
        purpose = infer_purpose(op, canon_algo, context)

        finding = CryptoFinding.create(
            asset=self.asset,
            algorithm=canon_algo,
            operation=op,
            file_path=self.relative_path,
            line=cipher_call_node.lineno,
            variant=variant,
            purpose=purpose,
            context_hints=context,
        )
        self.findings.append(finding)

    def _infer_aes_variant(self, algo_node: ast.Call) -> str:
        """Infer AES key variant (e.g. 128, 192, 256) from arguments, variables, or context."""
        # 1. Check if argument to AES(key) is a known variable
        if algo_node.args:
            arg0 = algo_node.args[0]
            if isinstance(arg0, ast.Name):
                key_name = arg0.id
                if key_name in self.symmetric_keys:
                    return self.symmetric_keys[key_name][1] or "256"
            elif isinstance(arg0, ast.Call):
                call_name = self._get_call_name(arg0.func)
                if call_name in ("os.urandom", "urandom") and arg0.args:
                    val = self._get_constant_value(arg0.args[0])
                    if val == 32:
                        return "256"
                    elif val == 16:
                        return "128"

        # 2. Check if any urandom(32) exists in the module/function
        for key_name, info in self.symmetric_keys.items():
            if info[0] == "AES" and info[1]:
                return info[1]

        # 3. Check docstring hints in function or module
        func_doc = self.function_docstrings.get(self.current_function or "", "")
        full_text = f"{func_doc} {self.module_docstring}"
        if "256" in full_text:
            return "256"
        elif "128" in full_text:
            return "128"
        elif "192" in full_text:
            return "192"

        # Default AES variant in enterprise context
        return "256"

    def _infer_cipher_operation(self, cipher_node: ast.Call) -> str:
        """Infer whether cipher is used for ENCRYPT or DECRYPT."""
        # Look in the enclosing function body for .encryptor() or .decryptor()
        parent = self.parent_map.get(cipher_node)
        while parent and not isinstance(parent, (ast.FunctionDef, ast.Module)):
            parent = self.parent_map.get(parent)

        if parent:
            for child in ast.walk(parent):
                if isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute):
                    if child.func.attr == "encryptor":
                        return "ENCRYPT"
                    elif child.func.attr == "decryptor":
                        return "DECRYPT"

        return "ENCRYPT"

    def _record_hash_finding(self, algorithm: str, node: ast.Call):
        """Record a standalone hashing finding."""
        func_doc = self.function_docstrings.get(self.current_function or "", "")
        context = f"{self.asset} {self.current_function or ''} {func_doc} {self.module_docstring}"
        finding = CryptoFinding.create(
            asset=self.asset,
            algorithm=algorithm,
            operation="HASH",
            file_path=self.relative_path,
            line=node.lineno,
            variant=None,
            purpose="HASHING",
            context_hints=context,
        )
        self.findings.append(finding)

    def _record_pycryptodome_cipher(self, algorithm: str, node: ast.Call, variant: Optional[str] = None):
        """Record a PyCryptodome cipher finding."""
        context = f"{self.asset} {self.current_function or ''}"
        finding = CryptoFinding.create(
            asset=self.asset,
            algorithm=algorithm,
            operation="ENCRYPT",
            file_path=self.relative_path,
            line=node.lineno,
            variant=variant or ("256" if algorithm == "AES" else None),
            purpose="ENCRYPTION",
            context_hints=context,
        )
        self.findings.append(finding)

    def _has_method_call(self, root: Optional[ast.AST], method_name: str) -> bool:
        """Check if any descendant or tree node calls the given method name."""
        if not root:
            return False
        # Walk up to module
        module_node = root
        while self.parent_map.get(module_node):
            module_node = self.parent_map[module_node]

        for child in ast.walk(module_node):
            if isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute):
                if child.func.attr == method_name:
                    return True
        return False


class PythonScanner(BaseScanner):
    """
    Python Source Code Scanner (P0).
    
    Uses Python's built-in AST to analyze source files without executing them.
    Guarantees comment immunity and unexecuted code detection.
    """

    @property
    def language_name(self) -> str:
        return "Python"

    @property
    def supported_extensions(self) -> Set[str]:
        return {".py"}

    def scan(
        self,
        file_path: Path,
        relative_path: str,
        asset: str,
    ) -> List[CryptoFinding]:
        try:
            source_bytes = file_path.read_bytes()
            # Decode using UTF-8 with fallback
            source_code = source_bytes.decode("utf-8", errors="replace")
        except Exception:
            return []

        try:
            tree = ast.parse(source_code, filename=str(file_path))
        except SyntaxError:
            # Source file has syntax errors, cannot parse with AST
            return []

        visitor = PythonASTVisitor(
            relative_path=relative_path,
            asset=asset,
            source_code=source_code,
        )
        visitor.visit(tree)

        # Deduplicate findings on (file, line, algorithm, operation) if any
        seen = set()
        unique_findings = []
        for f in visitor.findings:
            key = (f.file, f.line, f.algorithm, f.operation)
            if key not in seen:
                seen.add(key)
                unique_findings.append(f)

        return unique_findings

