"""
Deterministic finding identifier generation for ECDAT.

Isolated ID generation strategy ensuring findings have stable, deterministic
identities that do not needlessly depend on source line numbers.
"""

from abc import ABC, abstractmethod
import hashlib
from typing import Optional


class IdGeneratorStrategy(ABC):
    """Abstract strategy for generating deterministic finding IDs."""

    @abstractmethod
    def generate_id(
        self,
        asset: str,
        file_path: str,
        algorithm: str,
        operation: str,
        qualifier: Optional[str] = None,
    ) -> str:
        """Generate a deterministic identifier for a cryptographic finding."""
        pass


class DeterministicFindingIdGenerator(IdGeneratorStrategy):
    """
    Default deterministic ID generator.
    
    Uses a SHA-256 hash of (asset, file, algorithm, operation, qualifier).
    Deliberately excludes line number so line shifts do not mutate finding identity.
    """

    def generate_id(
        self,
        asset: str,
        file_path: str,
        algorithm: str,
        operation: str,
        qualifier: Optional[str] = None,
    ) -> str:
        qualifier_str = qualifier.strip() if qualifier else ""
        raw_key = f"{asset.strip()}:{file_path.strip()}:{algorithm.strip()}:{operation.strip()}:{qualifier_str}"
        digest = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:12]
        return f"crypto_{digest}"


# Module-level default generator instance
_default_generator: IdGeneratorStrategy = DeterministicFindingIdGenerator()


def get_id_generator() -> IdGeneratorStrategy:
    """Return the currently configured ID generator strategy."""
    return _default_generator


def set_id_generator(generator: IdGeneratorStrategy) -> None:
    """Set a custom ID generator strategy."""
    global _default_generator
    _default_generator = generator


def generate_finding_id(
    asset: str,
    file_path: str,
    algorithm: str,
    operation: str,
    qualifier: Optional[str] = None,
) -> str:
    """Convenience helper to generate an ID using the active strategy."""
    return _default_generator.generate_id(
        asset=asset,
        file_path=file_path,
        algorithm=algorithm,
        operation=operation,
        qualifier=qualifier,
    )

