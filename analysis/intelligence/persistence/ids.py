"""
Deterministic identifier generation for persistence-owned entities
(repositories, assets).

Mirrors the exact discipline already established by
analysis/normalization/id_generator.py: a SHA-256 prefix of a stable natural
key, so re-persisting the same real-world entity (the same repository path,
the same file within a repository) always yields the same id -- never a
random UUID that would make re-scans create duplicate rows.

This module does not generate finding ids: CryptoFinding.id is already a
stable, deterministic identifier produced by Discovery/Normalization, and
the persistence layer preserves it verbatim (see findings.py).
"""

import hashlib


def _short_digest(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:12]


def compute_repository_id(path: str) -> str:
    """Deterministic id for a repository, derived from its filesystem path."""
    return f"repo_{_short_digest(str(path).strip())}"


def compute_asset_id(repository_id: str, path: str) -> str:
    """Deterministic id for an asset, derived from (repository_id, path)."""
    raw_key = f"{repository_id.strip()}:{str(path).strip()}"
    return f"asset_{_short_digest(raw_key)}"
