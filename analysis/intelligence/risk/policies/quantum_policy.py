"""
Quantum Urgency and Exposure Policy for ECDAT Risk Engine.

Authoritative source of truth: docs/risk_model_specification.md (Section 10)
Model Version: ECDAT_RISK_V1

Implements continuous Quantum Exposure Ratio (QER = (X + Y) / Z) under Mosca's theorem,
discrete urgency classification, non-quantum primitive rules, and explicit unknown handling.
"""

from dataclasses import dataclass
from typing import List, Optional, Tuple

from analysis.intelligence.contracts.risk_contract import QuantumUrgency


@dataclass(frozen=True)
class QuantumEvaluationResult:
    """
    Result of evaluating quantum urgency and exposure ratio for a cryptographic primitive.

    Attributes:
        quantum_urgency: Discrete urgency classification (LOW, MODERATE, HIGH, CRITICAL, UNKNOWN).
        quantum_exposure_ratio: Continuous ratio (X + Y) / Z, 0.00 for non-quantum, or None if unknown.
        is_quantum_vulnerable: Whether the primitive is subject to Shor's algorithm on a CRQC.
        missing_parameters: List of missing quantum parameters (e.g. 'protection_lifetime').
        rationale: Deterministic explanation of the quantum evaluation result.
    """
    quantum_urgency: QuantumUrgency
    quantum_exposure_ratio: Optional[float]
    is_quantum_vulnerable: bool
    missing_parameters: Tuple[str, ...]
    rationale: str

    @property
    def urgency_value(self) -> str:
        """Return the string enum value of quantum urgency."""
        return self.quantum_urgency.value


class QuantumPolicy:
    """
    Evaluator for Quantum Urgency under ECDAT_RISK_V1.

    Threshold intervals:
    [0.00, 0.50) -> LOW
    [0.50, 0.75) -> MODERATE
    [0.75, 1.00) -> HIGH
    >= 1.00      -> CRITICAL
    """

    LOW_THRESHOLD: float = 0.50
    MODERATE_THRESHOLD: float = 0.75
    HIGH_THRESHOLD: float = 1.00

    def evaluate(
        self,
        is_quantum_vulnerable: bool,
        protection_lifetime: Optional[float] = None,
        migration_time: Optional[float] = None,
        quantum_planning_horizon: Optional[float] = None,
    ) -> QuantumEvaluationResult:
        """
        Evaluate quantum urgency and exposure ratio.

        Args:
            is_quantum_vulnerable: Whether the primitive is susceptible to Shor's algorithm.
            protection_lifetime: Years protected data must remain secure (X).
            migration_time: Years required to migrate to post-quantum (Y).
            quantum_planning_horizon: Organization's quantum planning horizon in years (Z).

        Returns:
            QuantumEvaluationResult with urgency, QER, missing params, and rationale.
        """
        # Rule 1: Non-quantum-vulnerable primitives
        if not is_quantum_vulnerable:
            return QuantumEvaluationResult(
                quantum_urgency=QuantumUrgency.LOW,
                quantum_exposure_ratio=0.00,
                is_quantum_vulnerable=False,
                missing_parameters=(),
                rationale=(
                    "Primitive is not quantum-vulnerable (or maintains sufficient Grover/preimage margin); "
                    "Quantum Urgency = LOW, QER = 0.00."
                ),
            )

        # Rule 2: Quantum-vulnerable primitive with missing parameters
        missing: List[str] = []
        if protection_lifetime is None:
            missing.append("protection_lifetime")
        if migration_time is None:
            missing.append("migration_time")
        if quantum_planning_horizon is None:
            missing.append("quantum_planning_horizon")

        if missing:
            return QuantumEvaluationResult(
                quantum_urgency=QuantumUrgency.UNKNOWN,
                quantum_exposure_ratio=None,
                is_quantum_vulnerable=True,
                missing_parameters=tuple(missing),
                rationale=(
                    f"Quantum-vulnerable primitive has missing parameters ({', '.join(missing)}); "
                    "Quantum Urgency = UNKNOWN, QER = None."
                ),
            )

        # Rule 3: Valid numeric inputs -> Continuous Mosca calculation
        # Defensive validation against non-positive horizon (Z <= 0.0)
        z = float(quantum_planning_horizon)
        if z <= 0.0:
            raise ValueError(
                f"Quantum planning horizon (Z) must be positive (> 0.0), got {z}"
            )

        x = float(protection_lifetime)
        y = float(migration_time)
        qer = round((x + y) / z, 6)

        # Classification based on frozen thresholds
        if qer < self.LOW_THRESHOLD:
            urgency = QuantumUrgency.LOW
            meaning = "Substantial buffer (X + Y consumes less than half the planning horizon)."
        elif qer < self.MODERATE_THRESHOLD:
            urgency = QuantumUrgency.MODERATE
            meaning = "Moderate buffer; migration planning should commence."
        elif qer < self.HIGH_THRESHOLD:
            urgency = QuantumUrgency.HIGH
            meaning = "Tight margin; migration must be scheduled immediately."
        else:
            urgency = QuantumUrgency.CRITICAL
            meaning = "Negative security margin (X + Y >= Z). Compromise expected before migration completes."

        rationale = (
            f"Mosca theorem evaluation: X={x}y, Y={y}y, Z={z}y -> "
            f"QER = ({x} + {y}) / {z} = {qer:.4f} ({urgency.value}: {meaning})"
        )

        return QuantumEvaluationResult(
            quantum_urgency=urgency,
            quantum_exposure_ratio=round(qer, 4),
            is_quantum_vulnerable=True,
            missing_parameters=(),
            rationale=rationale,
        )

