"""
Base Scanner Interface for ECDAT Cryptographic Discovery.

Applies SOLID principles (SRP, OCP, LSP, ISP, DIP):
Each language scanner implements this contract independently.
New language scanners can be introduced without altering existing scanners or downstream consumers.
"""

from abc import ABC, abstractmethod
from pathlib import Path
from typing import List, Set

from analysis.normalization.findings import CryptoFinding


class BaseScanner(ABC):
    """Abstract base class for all language-specific source code scanners."""

    @property
    @abstractmethod
    def language_name(self) -> str:
        """Return the name of the language handled by this scanner."""
        pass

    @property
    @abstractmethod
    def supported_extensions(self) -> Set[str]:
        """Return the set of file extensions (e.g. {'.py'}) supported by this scanner."""
        pass

    def can_handle(self, file_path: Path) -> bool:
        """Determine if this scanner can process the given file."""
        return file_path.suffix.lower() in self.supported_extensions

    @abstractmethod
    def scan(
        self,
        file_path: Path,
        relative_path: str,
        asset: str,
    ) -> List[CryptoFinding]:
        """
        Scan a source file and return discovered cryptographic findings.
        
        Args:
            file_path: Absolute Path to the target file.
            relative_path: Repository-relative path (e.g. 'auth/auth.py').
            asset: Inferred asset/component name (e.g. 'auth').
            
        Returns:
            List of normalized CryptoFinding objects.
        """
        pass

