"""
Repository Scanner Coordinator and CLI for ECDAT Cryptographic Discovery.

Recursively discovers supported source files in a local repository,
dispatches them to appropriate language scanners, derives logical assets,
and produces a clean, normalized collection of CryptoFinding objects.
"""

import json
import os
from pathlib import Path
import sys
from typing import Dict, Iterable, List, Optional, Set

# Ensure repository root is on sys.path for direct CLI execution
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from analysis.discovery.scanners.base import BaseScanner
from analysis.discovery.scanners.python_scanner import PythonScanner
from analysis.discovery.scanners.javascript_scanner import JavaScriptScanner
from analysis.discovery.scanners.java_scanner import JavaScanner
from analysis.normalization.findings import CryptoFinding


DEFAULT_IGNORED_DIRS: Set[str] = {
    ".git",
    "__pycache__",
    "node_modules",
    "venv",
    ".venv",
    "env",
    ".env",
    ".tox",
    "dist",
    "build",
    ".idea",
    ".vscode",
    "scratch",
}


class RepositoryScanner:
    """
    Coordinates multi-language cryptographic discovery across a local repository.
    """

    def __init__(
        self,
        scanners: Optional[List[BaseScanner]] = None,
        ignored_dirs: Optional[Set[str]] = None,
    ):
        self.scanners: List[BaseScanner] = scanners or [
            PythonScanner(),
            JavaScriptScanner(),
            JavaScanner(),
        ]
        self.ignored_dirs: Set[str] = ignored_dirs or DEFAULT_IGNORED_DIRS

        # Build extension to scanner lookup
        self._extension_map: Dict[str, BaseScanner] = {}
        for scanner in self.scanners:
            for ext in scanner.supported_extensions:
                self._extension_map[ext.lower()] = scanner

    @property
    def supported_extensions(self) -> Set[str]:
        """Return all supported file extensions across registered scanners."""
        return set(self._extension_map.keys())

    def scan_repository(self, repository_path: Path | str) -> List[CryptoFinding]:
        """
        Recursively scan a repository directory for cryptographic findings.
        
        Args:
            repository_path: Path to local repository root.
            
        Returns:
            Deterministic, sorted list of normalized CryptoFinding objects.
        """
        root = Path(repository_path).resolve()
        if not root.exists() or not root.is_dir():
            raise ValueError(f"Repository path does not exist or is not a directory: {repository_path}")

        all_findings: List[CryptoFinding] = []

        for current_dir, dirs, files in os.walk(root):
            # Prune ignored directories in-place
            dirs[:] = [d for d in dirs if d not in self.ignored_dirs and not d.startswith(".")]

            current_path = Path(current_dir)

            for filename in files:
                file_path = current_path / filename
                ext = file_path.suffix.lower()

                scanner = self._extension_map.get(ext)
                if scanner:
                    rel_path = file_path.relative_to(root).as_posix()
                    asset = self._derive_asset_name(rel_path, root.name)
                    findings = scanner.scan(
                        file_path=file_path,
                        relative_path=rel_path,
                        asset=asset,
                    )
                    all_findings.extend(findings)

        # Sort findings deterministically
        all_findings.sort(key=lambda f: (f.file, f.line, f.algorithm, f.operation, f.id))
        return all_findings

    def _derive_asset_name(self, relative_path: str, root_name: str) -> str:
        """
        Derive the logical asset/component name from the file path.
        
        E.g. 'auth/auth.py' -> 'auth'
             'payments/payments.py' -> 'payments'
             'legacy/legacy.py' -> 'legacy'
             'main.py' -> root directory name
        """
        parts = relative_path.replace("\\", "/").split("/")
        if len(parts) > 1:
            return parts[0]
        return root_name or "root"


def main():
    """CLI entrypoint for repository scanner."""
    if len(sys.argv) < 2:
        print(f"Usage: python3 {sys.argv[0]} <repository_path>", file=sys.stderr)
        sys.exit(1)

    repo_path = sys.argv[1]
    scanner = RepositoryScanner()

    try:
        findings = scanner.scan_repository(repo_path)
        output_dicts = [f.to_dict() for f in findings]
        print(json.dumps(output_dicts, indent=2))
        sys.exit(0)
    except Exception as e:
        print(f"Error scanning repository: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
