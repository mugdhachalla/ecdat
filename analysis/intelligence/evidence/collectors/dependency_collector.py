"""
Dependency Evidence Collector for ECDAT Evidence Layer.

Inspects project dependency manifests (e.g. requirements.txt) to identify
declared cryptographic libraries that provide algorithm capabilities.
Represents library capability, NOT algorithm usage.
"""

from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from analysis.intelligence.contracts.evidence_contract import EvidenceItem, EvidenceSource
from analysis.intelligence.evidence.collectors.base import BaseEvidenceCollector
from analysis.normalization.findings import CryptoFinding, canonicalize_algorithm


# Mapping of known Python cryptographic library packages to their supported algorithm capabilities
LIBRARY_CAPABILITIES: Dict[str, Set[str]] = {
    "cryptography": {"RSA", "AES", "TripleDES", "DES", "SHA1", "MD5", "SHA256", "ECDSA", "ECDH"},
    "pycryptodome": {"RSA", "AES", "TripleDES", "DES", "SHA1", "MD5", "SHA256", "ECDSA"},
    "pycrypto": {"RSA", "AES", "TripleDES", "DES", "SHA1", "MD5", "SHA256"},
    "rsa": {"RSA"},
    "pyopenssl": {"RSA", "AES", "TripleDES", "DES", "SHA1", "MD5", "SHA256", "ECDSA", "ECDH"},
    "ecdsa": {"ECDSA"},
    "pynacl": {"ECDSA", "ECDH"},
}


class DependencyEvidenceCollector(BaseEvidenceCollector):
    """
    Scans project dependency manifests to identify cryptographic library capabilities.
    """

    @property
    def name(self) -> str:
        return "DependencyEvidenceCollector"

    @property
    def supported_source(self) -> EvidenceSource:
        return EvidenceSource.DEPENDENCY

    def collect(
        self,
        finding: CryptoFinding,
        repo_path: Path,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[EvidenceItem]:
        """
        Collect DEPENDENCY capability evidence items for the given finding.
        
        Explicitly represents library capability provisioning, not active code usage.
        """
        manifest_entries = self._load_manifest_entries(repo_path, context)
        matching_items: List[EvidenceItem] = []

        finding_algo = canonicalize_algorithm(finding.algorithm)

        for pkg_name, full_spec, line_num, rel_path in manifest_entries:
            capabilities = LIBRARY_CAPABILITIES.get(pkg_name.lower(), set())
            if finding_algo in capabilities:
                description = (
                    f"Project declares dependency '{full_spec}', which provides "
                    f"capability for {finding_algo} operations."
                )
                location = f"{rel_path}:{line_num}"
                item = EvidenceItem(
                    source=self.supported_source.value,
                    type="DEPENDENCY_CAPABILITY",
                    description=description,
                    location=location,
                    strength="WEAK",
                )
                matching_items.append(item)

        return matching_items

    def _load_manifest_entries(
        self,
        repo_path: Path,
        context: Optional[Dict[str, Any]],
    ) -> List[Tuple[str, str, int, str]]:
        """
        Parse requirements.txt manifests into (pkg_name, full_spec, line_num, rel_path).
        Uses context cache if available.
        """
        if context and "manifest_entries" in context:
            return context["manifest_entries"]

        entries: List[Tuple[str, str, int, str]] = []
        if not repo_path.exists() or not repo_path.is_dir():
            return entries

        # Find requirements files
        req_files: List[Path] = []
        for p in repo_path.rglob("*"):
            if not p.is_file():
                continue
            parts = p.parts
            if any(part.startswith(".") or part in ("venv", "__pycache__", "node_modules") for part in parts):
                continue
            if p.name.lower() in ("requirements.txt", "requirements-dev.txt") or p.name.endswith(".requirements"):
                req_files.append(p)

        for req_file in req_files:
            try:
                rel_path = req_file.relative_to(repo_path).as_posix()
                lines = req_file.read_text(encoding="utf-8", errors="replace").splitlines()
                for line_idx, raw_line in enumerate(lines, start=1):
                    line = raw_line.strip()
                    if not line or line.startswith(("#", "-r", "--")):
                        continue
                    # Parse package name: e.g. cryptography>=41.0.0 -> cryptography
                    match = re.match(r"^([a-zA-Z0-9_\-\.]+)", line)
                    if match:
                        pkg_name = match.group(1).lower()
                        entries.append((pkg_name, line, line_idx, rel_path))
            except Exception:
                continue

        if context is not None:
            context["manifest_entries"] = entries

        return entries

