"""
Configurable Parameters for ECDAT Confidence Engine.

Centralizes all numerical parameters and thresholds:
- Source reliability discounts (SOURCE_CODE, CONFIGURATION, DEPENDENCY, CERTIFICATE, RUNTIME)
- Evidence strength weights (STRONG, MEDIUM, WEAK)
- Classification thresholds (CONFIRMED, PROBABLE, POSSIBLE)
- Conflict detection threshold

NOTE: These values are prototype calibration parameters, subject to empirical
calibration against labeled enterprise datasets in post-MVP research.
"""

from dataclasses import dataclass, field
from typing import Dict


DEFAULT_SOURCE_RELIABILITY: Dict[str, float] = {
    "SOURCE_CODE": 0.90,
    "CONFIGURATION": 0.70,
    "DEPENDENCY": 0.30,
    "CERTIFICATE": 0.85,
    "RUNTIME": 0.95,
}

DEFAULT_STRENGTH_WEIGHTS: Dict[str, float] = {
    "STRONG": 0.85,
    "MEDIUM": 0.65,
    "WEAK": 0.25,
}

DEFAULT_CLASSIFICATION_THRESHOLDS: Dict[str, float] = {
    "CONFIRMED": 0.80,
    "PROBABLE": 0.60,
    "POSSIBLE": 0.30,
}

DEFAULT_HIGH_CONFLICT_THRESHOLD: float = 0.50


@dataclass(frozen=True)
class ConfidenceConfig:
    """
    Immutable configuration object for the Confidence Engine.
    
    Prevents hard-coded constants in mathematical fusion functions.
    """
    source_reliability: Dict[str, float] = field(default_factory=lambda: dict(DEFAULT_SOURCE_RELIABILITY))
    strength_weights: Dict[str, float] = field(default_factory=lambda: dict(DEFAULT_STRENGTH_WEIGHTS))
    classification_thresholds: Dict[str, float] = field(default_factory=lambda: dict(DEFAULT_CLASSIFICATION_THRESHOLDS))
    high_conflict_threshold: float = DEFAULT_HIGH_CONFLICT_THRESHOLD

    def get_source_reliability(self, source: str, default: float = 0.50) -> float:
        """Return the reliability discount factor for an evidence source."""
        return self.source_reliability.get(source.upper(), default)

    def get_strength_weight(self, strength: str, default: float = 0.25) -> float:
        """Return the evidential support weight for a strength label."""
        return self.strength_weights.get(strength.upper(), default)

    @classmethod
    def default(cls) -> "ConfidenceConfig":
        """Return default prototype configuration."""
        return cls()

