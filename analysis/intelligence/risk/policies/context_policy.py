"""
Contextual Priority Policy and Weighting for ECDAT Risk Engine.

Authoritative source of truth: docs/risk_model_specification.md (Sections 11, 12)
Model Version: ECDAT_RISK_V1

Encapsulates contextual priority weighting, factor normalization mappings,
renormalization over partial contexts, and threshold classifications.
"""

from dataclasses import dataclass
from enum import Enum
from typing import Dict, List, Optional, Tuple, Union

from analysis.intelligence.contracts.risk_contract import (
    BusinessCriticality,
    ContextualPriority,
    DataSensitivity,
    ExternalExposure,
    QuantumUrgency,
    RiskFactors,
)


# Normalization mapping for standard qualitative factors (QU, BC, DS)
STANDARD_FACTOR_NORMALIZATION: Dict[str, float] = {
    "LOW": 0.00,
    "MODERATE": 0.33,
    "HIGH": 0.67,
    "CRITICAL": 1.00,
}

# Normalization mapping for external exposure
EXTERNAL_EXPOSURE_NORMALIZATION: Dict[str, float] = {
    "INTERNAL": 0.00,
    "LIMITED": 0.33,
    "EXTERNAL": 0.67,
    "INTERNET_FACING": 1.00,
}


@dataclass(frozen=True)
class ContextEvaluationResult:
    """
    Result of evaluating contextual priority for a cryptographic finding.

    Attributes:
        score: Continuous weighted score in [0.0, 1.0].
        classification: Qualitative priority (LOW, MODERATE, HIGH, CRITICAL).
        risk_factors: Populated RiskFactors contract object with raw and normalized values.
        missing_factors: Sequence of unquantified or unknown factor names.
        rationale: Deterministic breakdown of the weighted calculation.
    """
    score: float
    classification: ContextualPriority
    risk_factors: RiskFactors
    missing_factors: Tuple[str, ...]
    rationale: str

    @property
    def classification_value(self) -> str:
        """Return the string enum value of contextual priority."""
        return self.classification.value


class ContextPolicy:
    """
    Evaluator for Contextual Priority under ECDAT_RISK_V1.

    Default Weights:
    - Quantum Urgency (QU):      0.40
    - Business Criticality (BC): 0.25
    - Data Sensitivity (DS):     0.20
    - External Exposure (EE):    0.15

    Classification Intervals:
    - [0.00, 0.25) -> LOW
    - [0.25, 0.50) -> MODERATE
    - [0.50, 0.75) -> HIGH
    - [0.75, 1.00] -> CRITICAL
    """

    DEFAULT_WEIGHT_QU: float = 0.40
    DEFAULT_WEIGHT_BC: float = 0.25
    DEFAULT_WEIGHT_DS: float = 0.20
    DEFAULT_WEIGHT_EE: float = 0.15

    THRESHOLD_LOW: float = 0.25
    THRESHOLD_MODERATE: float = 0.50
    THRESHOLD_HIGH: float = 0.75

    def __init__(
        self,
        weight_qu: float = DEFAULT_WEIGHT_QU,
        weight_bc: float = DEFAULT_WEIGHT_BC,
        weight_ds: float = DEFAULT_WEIGHT_DS,
        weight_ee: float = DEFAULT_WEIGHT_EE,
    ):
        total = weight_qu + weight_bc + weight_ds + weight_ee
        if abs(total - 1.0) > 1e-6:
            raise ValueError(f"Context weights must sum to 1.0, got {total}")
        self.weight_qu = weight_qu
        self.weight_bc = weight_bc
        self.weight_ds = weight_ds
        self.weight_ee = weight_ee

    def normalize_standard_factor(self, value: Optional[Union[str, Enum]]) -> Optional[float]:
        """Normalize a qualitative standard factor (LOW, MODERATE, HIGH, CRITICAL) to [0.0, 1.0]."""
        if value is None:
            return None
        raw = (value.value if hasattr(value, "value") else str(value)).strip().upper()
        if raw in STANDARD_FACTOR_NORMALIZATION:
            return STANDARD_FACTOR_NORMALIZATION[raw]
        return None  # UNKNOWN or unrecognized yields None

    def normalize_exposure(self, value: Optional[Union[str, Enum]]) -> Optional[float]:
        """Normalize an external exposure value to [0.0, 1.0]."""
        if value is None:
            return None
        raw = (value.value if hasattr(value, "value") else str(value)).strip().upper()
        if raw in EXTERNAL_EXPOSURE_NORMALIZATION:
            return EXTERNAL_EXPOSURE_NORMALIZATION[raw]
        return None  # UNKNOWN or unrecognized yields None

    def classify_score(self, score: float) -> ContextualPriority:
        """Classify a continuous contextual score into qualitative ContextualPriority."""
        # Clamp score defensively to [0.0, 1.0]
        clamped = max(0.0, min(1.0, score))
        if clamped < self.THRESHOLD_LOW:
            return ContextualPriority.LOW
        elif clamped < self.THRESHOLD_MODERATE:
            return ContextualPriority.MODERATE
        elif clamped < self.THRESHOLD_HIGH:
            return ContextualPriority.HIGH
        else:
            return ContextualPriority.CRITICAL

    def evaluate(
        self,
        quantum_urgency: Optional[Union[QuantumUrgency, str]] = None,
        business_criticality: Optional[Union[BusinessCriticality, str]] = None,
        data_sensitivity: Optional[Union[DataSensitivity, str]] = None,
        external_exposure: Optional[Union[ExternalExposure, str]] = None,
    ) -> ContextEvaluationResult:
        """
        Evaluate contextual priority combining normalized factors with renormalization for partial context.

        Args:
            quantum_urgency: Quantum urgency qualitative classification.
            business_criticality: Application business criticality.
            data_sensitivity: Data classification level.
            external_exposure: Network accessibility level.

        Returns:
            ContextEvaluationResult containing score, classification, RiskFactors, missing list, rationale.
        """
        # Raw string extraction
        qu_str = (
            (quantum_urgency.value if hasattr(quantum_urgency, "value") else str(quantum_urgency))
            if quantum_urgency is not None
            else None
        )
        bc_str = (
            (business_criticality.value if hasattr(business_criticality, "value") else str(business_criticality))
            if business_criticality is not None
            else None
        )
        ds_str = (
            (data_sensitivity.value if hasattr(data_sensitivity, "value") else str(data_sensitivity))
            if data_sensitivity is not None
            else None
        )
        ee_str = (
            (external_exposure.value if hasattr(external_exposure, "value") else str(external_exposure))
            if external_exposure is not None
            else None
        )

        # Normalization
        norm_qu = self.normalize_standard_factor(qu_str)
        norm_bc = self.normalize_standard_factor(bc_str)
        norm_ds = self.normalize_standard_factor(ds_str)
        norm_ee = self.normalize_exposure(ee_str)

        # Track missing/unknown factors
        missing: List[str] = []
        if norm_qu is None:
            missing.append("quantum_urgency")
        if norm_bc is None:
            missing.append("business_criticality")
        if norm_ds is None:
            missing.append("data_sensitivity")
        if norm_ee is None:
            missing.append("external_exposure")

        # Factor contributions
        known_contributions: List[Tuple[str, float, float]] = []  # (name, weight, norm_val)
        if norm_qu is not None:
            known_contributions.append(("QU", self.weight_qu, norm_qu))
        if norm_bc is not None:
            known_contributions.append(("BC", self.weight_bc, norm_bc))
        if norm_ds is not None:
            known_contributions.append(("DS", self.weight_ds, norm_ds))
        if norm_ee is not None:
            known_contributions.append(("EE", self.weight_ee, norm_ee))

        total_known_weight = sum(w for _, w, _ in known_contributions)

        if total_known_weight == 0.0:
            # Completely missing context
            score = 0.00
            classification = ContextualPriority.LOW
            rationale = (
                "All contextual factors missing/unknown; provisional score = 0.00 (LOW). "
                "Epistemic uncertainty recorded in unknown_factors."
            )
        elif abs(total_known_weight - 1.0) < 1e-6:
            # Full context known
            raw_score = sum(w * val for _, w, val in known_contributions)
            score = round(max(0.0, min(1.0, raw_score)), 4)
            classification = self.classify_score(score)
            terms = " + ".join(f"{w:.2f}*{val:.2f}" for _, w, val in known_contributions)
            rationale = f"Full contextual calculation: {terms} = {score:.4f} ({classification.value})."
        else:
            # Partial context: Renormalize over known weights
            raw_sum = sum(w * val for _, w, val in known_contributions)
            raw_score = raw_sum / total_known_weight
            score = round(max(0.0, min(1.0, raw_score)), 4)
            classification = self.classify_score(score)
            terms = " + ".join(f"{w:.2f}*{val:.2f}" for _, w, val in known_contributions)
            rationale = (
                f"Provisional contextual calculation renormalized over known weight {total_known_weight:.2f}: "
                f"({terms}) / {total_known_weight:.2f} = {score:.4f} ({classification.value})."
            )

        risk_factors = RiskFactors(
            quantum_urgency=qu_str,
            business_criticality=bc_str,
            data_sensitivity=ds_str,
            external_exposure=ee_str,
            normalized_quantum_urgency=norm_qu,
            normalized_business_criticality=norm_bc,
            normalized_data_sensitivity=norm_ds,
            normalized_external_exposure=norm_ee,
        )

        return ContextEvaluationResult(
            score=score,
            classification=classification,
            risk_factors=risk_factors,
            missing_factors=tuple(missing),
            rationale=rationale,
        )
