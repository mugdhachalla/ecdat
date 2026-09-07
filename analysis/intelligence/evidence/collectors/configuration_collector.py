"""
Configuration Evidence Collector for ECDAT Evidence Layer.

Discovers configuration settings in repository configuration files (.conf, .ini, etc.)
that corroborate cryptographic findings.
Performs semantic token matching to avoid naive substring errors.
Absence of configuration corroboration is never treated as proof of non-usage.
"""

from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from analysis.intelligence.contracts.evidence_contract import EvidenceItem, EvidenceSource
from analysis.intelligence.evidence.collectors.base import BaseEvidenceCollector
from analysis.normalization.findings import CryptoFinding, canonicalize_algorithm


# Recognized configuration file extensions and names
CONFIG_EXTENSIONS = {".conf", ".ini", ".cfg"}
CONFIG_DIR_NAMES = {"config", "conf", "etc"}


class ConfigurationEvidenceCollector(BaseEvidenceCollector):
    """
    Scans repository configuration files to identify configuration evidence.
    """

    @property
    def name(self) -> str:
        return "ConfigurationEvidenceCollector"

    @property
    def supported_source(self) -> EvidenceSource:
        return EvidenceSource.CONFIGURATION

    def collect(
        self,
        finding: CryptoFinding,
        repo_path: Path,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[EvidenceItem]:
        """
        Collect CONFIGURATION evidence items that corroborate the finding.
        
        If no configuration corroboration exists, returns an empty list without
        making any assertions about code execution or non-usage.
        """
        config_entries = self._load_config_entries(repo_path, context)
        matching_items: List[EvidenceItem] = []

        finding_algo = canonicalize_algorithm(finding.algorithm)
        finding_variant = str(finding.variant).strip() if finding.variant else None

        for section, key, val, line_num, rel_path in config_entries:
            if self._matches_finding(finding_algo, finding_variant, section, key, val):
                desc = self._build_description(section, key, val, finding_algo)
                location = f"{rel_path}:{line_num}"
                item = EvidenceItem(
                    source=self.supported_source.value,
                    type="CONFIG_SETTING",
                    description=desc,
                    location=location,
                    strength="MEDIUM",
                )
                matching_items.append(item)

        return matching_items

    def _load_config_entries(
        self,
        repo_path: Path,
        context: Optional[Dict[str, Any]],
    ) -> List[Tuple[str, str, str, int, str]]:
        """
        Parse configuration files into tuples of (section, key, val, line_num, rel_path).
        Uses context cache if available.
        """
        if context and "config_entries" in context:
            return context["config_entries"]

        entries: List[Tuple[str, str, str, int, str]] = []
        if not repo_path.exists() or not repo_path.is_dir():
            return entries

        # Find relevant configuration files
        config_files: List[Path] = []
        for p in repo_path.rglob("*"):
            if not p.is_file():
                continue
            # Skip hidden, git, cache, and venv files
            parts = p.parts
            if any(part.startswith(".") or part in ("venv", "__pycache__", "node_modules") for part in parts):
                continue
            if p.suffix.lower() in CONFIG_EXTENSIONS or any(d in parts for d in CONFIG_DIR_NAMES):
                if p.suffix.lower() in CONFIG_EXTENSIONS or p.name.endswith(".conf"):
                    config_files.append(p)

        for cfg_file in config_files:
            try:
                rel_path = cfg_file.relative_to(repo_path).as_posix()
                lines = cfg_file.read_text(encoding="utf-8", errors="replace").splitlines()
                current_section = "default"
                for line_idx, raw_line in enumerate(lines, start=1):
                    line = raw_line.strip()
                    if not line or line.startswith(("#", ";")):
                        continue
                    # Section header: [section]
                    sec_match = re.match(r"^\[\s*([^\]]+)\s*\]", line)
                    if sec_match:
                        current_section = sec_match.group(1).strip()
                        continue
                    # Key-Value: key = val or key: val
                    kv_match = re.match(r"^([a-zA-Z0-9_\-\.]+)\s*[:=]\s*(.*)$", line)
                    if kv_match:
                        k = kv_match.group(1).strip()
                        v = kv_match.group(2).strip()
                        entries.append((current_section, k, v, line_idx, rel_path))
            except Exception:
                continue

        if context is not None:
            context["config_entries"] = entries

        return entries

    def _matches_finding(
        self,
        finding_algo: str,
        finding_variant: Optional[str],
        section: str,
        key: str,
        val: str,
    ) -> bool:
        """
        Determine whether a configuration setting semantically matches the finding.
        Uses exact token parsing to avoid naive substring errors.
        """
        combined = f"{section} {key} {val}"
        # Tokenize by non-alphanumeric characters
        tokens = set(re.findall(r"[a-zA-Z0-9]+", combined.upper()))

        # 1. RSA matching
        if finding_algo == "RSA":
            if "RSA" in tokens or "RSA2048" in tokens or "KEY_SIZE_RSA" in key.upper():
                return True
            if "SIGNATURE_ALGORITHM" in key.upper() and "RSA" in val.upper():
                return True

        # 2. AES matching
        elif finding_algo == "AES":
            # Match AES token, AES256, KEY_SIZE_AES, or cipher suite
            if "AES" in tokens or "AES256" in tokens or "AES128" in tokens or "KEY_SIZE_AES" in key.upper():
                return True
            if "DATA_ENCRYPTION" in key.upper() and "AES" in val.upper():
                return True
            if "CIPHER_SUITE" in key.upper() and "AES" in val.upper():
                return True

        # 3. TripleDES matching
        elif finding_algo == "TripleDES":
            tdes_tokens = {"TRIPLEDES", "3DES", "DES3", "DESEDE", "TDES"}
            if tokens.intersection(tdes_tokens):
                return True

        # 4. DES matching (strict: must NOT be TripleDES)
        elif finding_algo == "DES":
            tdes_tokens = {"TRIPLEDES", "3DES", "DES3", "DESEDE", "TDES"}
            if "DES" in tokens and not tokens.intersection(tdes_tokens):
                return True

        # 5. SHA1 matching
        elif finding_algo == "SHA1":
            if "SHA1" in tokens:
                return True

        # 6. MD5 matching
        elif finding_algo == "MD5":
            if "MD5" in tokens:
                return True

        # 7. SHA256 matching
        elif finding_algo == "SHA256":
            if "SHA256" in tokens:
                return True

        # 8. ECDSA / ECDH matching
        elif finding_algo in ("ECDSA", "ECDH"):
            if finding_algo in tokens:
                return True

        return False

    def _build_description(self, section: str, key: str, val: str, algorithm: str) -> str:
        """Construct a precise, factual description of the observed setting."""
        sec_str = f" in section [{section}]" if section != "default" else ""
        k_upper = key.upper()
        if "KEY_SIZE" in k_upper:
            return f"Configuration setting '{key} = {val}'{sec_str} specifies {algorithm} key size."
        elif "CIPHER_SUITE" in k_upper:
            return f"Configuration setting '{key} = {val}'{sec_str} specifies {algorithm} in cipher suite."
        elif "SIGNATURE" in k_upper:
            return f"Configuration setting '{key} = {val}'{sec_str} specifies {algorithm} signature algorithm."
        elif "DATA_ENCRYPTION" in k_upper or "ENCRYPTION" in k_upper:
            return f"Configuration setting '{key} = {val}'{sec_str} specifies {algorithm} encryption algorithm."
        elif "HASH" in k_upper:
            return f"Configuration setting '{key} = {val}'{sec_str} specifies {algorithm} hash algorithm."
        return f"Configuration setting '{key} = {val}'{sec_str} specifies {algorithm} setting."

