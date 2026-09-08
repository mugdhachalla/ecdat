"""
ECDAT Confidence Fusion Strategies Package.

Exports available fusion strategies including the default DempsterShaferStrategy.
"""

from analysis.intelligence.confidence.strategies.dempster_shafer import (
    DempsterShaferStrategy,
    MassFunction,
    FOCAL_H,
    FOCAL_NOT_H,
    FOCAL_THETA,
)

__all__ = [
    "DempsterShaferStrategy",
    "MassFunction",
    "FOCAL_H",
    "FOCAL_NOT_H",
    "FOCAL_THETA",
]

