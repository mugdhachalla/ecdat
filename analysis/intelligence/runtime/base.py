"""
Strategy Interfaces for ECDAT Runtime Observation, Comparison, and Drift.

Mirrors analysis/intelligence/risk/base.py's role: the coordinator
(RuntimePipeline) depends only on these abstractions, so the TLS observer,
the comparison logic, and the drift logic can each be replaced or tested
independently.
"""

from abc import ABC, abstractmethod
from typing import Sequence

from analysis.normalization.findings import CryptoFinding
from analysis.intelligence.contracts.runtime_contract import (
    ComparisonReport,
    DriftReport,
    RuntimeObservation,
    RuntimeSnapshot,
)


class RuntimeObserverStrategy(ABC):
    """Abstract strategy for observing one endpoint's TLS handshake metadata."""

    @property
    @abstractmethod
    def observer_name(self) -> str:
        """Return the unique identifier for this observer implementation."""
        pass

    @abstractmethod
    def observe(self, endpoint: str, timeout: float = 5.0) -> RuntimeObservation:
        """Perform one TLS handshake against endpoint ('host:port') and return metadata only."""
        pass


class ComparisonStrategy(ABC):
    """Abstract strategy for comparing static findings against runtime observations."""

    @abstractmethod
    def compare(
        self,
        findings: Sequence[CryptoFinding],
        observations: Sequence[RuntimeObservation],
    ) -> ComparisonReport:
        """Return a ComparisonReport covering every finding and every unmatched observation."""
        pass


class DriftStrategy(ABC):
    """Abstract strategy for detecting change between two RuntimeSnapshots."""

    @abstractmethod
    def diff(self, before: RuntimeSnapshot, after: RuntimeSnapshot) -> DriftReport:
        """Return a DriftReport describing every change between before and after."""
        pass
