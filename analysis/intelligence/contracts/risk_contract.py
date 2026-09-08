"""
Shared Contract for the Risk Engine in ECDAT.

Defines canonical, immutable data structures exchanged between:
1. Confidence Engine -> ConfidenceResult (upstream input consumed)
2. Risk Context     -> RiskContext (organizational context input)
3. Risk Engine      -> RiskAssessment (downstream output emitted)

Authoritative model version: ECDAT_RISK_V1
Frozen specification: docs/risk_model_specification.md

Responsibilities:
- Defines the data boundary for cryptographic risk evaluation.
- Preserves complete separation between evidential confidence and impact risk.
- Must NOT contain business logic or perform risk/urgency calculations.
- Must NOT modify upstream ConfidenceResult structures.
"""

from dataclasses import dataclass, field
from enum import Enum
import json
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

# Direct reuse of existing Confidence Engine contract types
from analysis.intelligence.contracts.evidence_contract import (
    ConfidenceClassification,
    ALLOWED_CONFIDENCE_CLASSIFICATIONS,
    ConfidenceResult,
)


# ==============================================================================
# Model Version Constant
# ==============================================================================

RISK_MODEL_VERSION: str = "ECDAT_RISK_V1"


# ==============================================================================
# Enums: Intrinsic Severity & Urgency
# ==============================================================================

class CryptographicSeverity(str, Enum):
    """
    Intrinsic mathematical and cryptanalytic severity of a cryptographic primitive.

    Evaluated independently of deployment context via the versioned policy registry.
    """
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"
    UNKNOWN = "UNKNOWN"


ALLOWED_CRYPTOGRAPHIC_SEVERITIES: Set[str] = frozenset(s.value for s in CryptographicSeverity)


class QuantumUrgency(str, Enum):
    """
    Temporal urgency of quantum vulnerability under Mosca's theorem (X + Y > Z).

    Derived from the continuous Quantum Exposure Ratio (QER = (X + Y) / Z).
    """
    LOW = "LOW"
    MODERATE = "MODERATE"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"
    UNKNOWN = "UNKNOWN"


ALLOWED_QUANTUM_URGENCIES: Set[str] = frozenset(u.value for u in QuantumUrgency)


# ==============================================================================
# Enums: Contextual Factors & Priority
# ==============================================================================

class BusinessCriticality(str, Enum):
    """Operational importance of the enclosing application or service."""
    LOW = "LOW"
    MODERATE = "MODERATE"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"
    UNKNOWN = "UNKNOWN"


ALLOWED_BUSINESS_CRITICALITIES: Set[str] = frozenset(b.value for b in BusinessCriticality)


class DataSensitivity(str, Enum):
    """Regulatory or classification level of the protected data."""
    LOW = "LOW"
    MODERATE = "MODERATE"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"
    UNKNOWN = "UNKNOWN"


ALLOWED_DATA_SENSITIVITIES: Set[str] = frozenset(d.value for d in DataSensitivity)


class ExternalExposure(str, Enum):
    """
    Accessibility of the cryptographic endpoint to external adversaries.

    Categorical mapping in ECDAT_RISK_V1:
    INTERNAL        (0.00)
    LIMITED         (0.33)
    EXTERNAL        (0.67)
    INTERNET_FACING (1.00)
    """
    INTERNAL = "INTERNAL"
    LIMITED = "LIMITED"
    EXTERNAL = "EXTERNAL"
    INTERNET_FACING = "INTERNET_FACING"


ALLOWED_EXTERNAL_EXPOSURES: Set[str] = frozenset(e.value for e in ExternalExposure)


class ContextualPriority(str, Enum):
    """
    Qualitative classification of organizational deployment priority.

    Derived from weighted contextual priority score:
    [0.00, 0.25) -> LOW
    [0.25, 0.50) -> MODERATE
    [0.50, 0.75) -> HIGH
    [0.75, 1.00] -> CRITICAL
    """
    LOW = "LOW"
    MODERATE = "MODERATE"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


ALLOWED_CONTEXTUAL_PRIORITIES: Set[str] = frozenset(p.value for p in ContextualPriority)


# ==============================================================================
# Enums: Final Risk & Assessment State
# ==============================================================================

class OverallRisk(str, Enum):
    """
    Synthesized final risk classification combining Intrinsic Severity and Context.

    Determined via the frozen 4x4 matrix enforcing the Severity Floor Principle.
    Under ECDAT_RISK_V1, MINIMAL is strictly prohibited.
    """
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


ALLOWED_OVERALL_RISKS: Set[str] = frozenset(r.value for r in OverallRisk)


class RiskAssessmentState(str, Enum):
    """
    Qualitative assurance state of a RiskAssessment.

    ASSESSED:  All parameters known; confident evaluation completed.
    UNCERTAIN: One or more inputs missing/unknown, or low confidence.
    """
    ASSESSED = "ASSESSED"
    UNCERTAIN = "UNCERTAIN"


ALLOWED_RISK_ASSESSMENT_STATES: Set[str] = frozenset(s.value for s in RiskAssessmentState)


# ==============================================================================
# Input Domain Model: RiskContext
# ==============================================================================

@dataclass(frozen=True)
class RiskContext:
    """
    Organizational, temporal, and environmental context consumed by the Risk Engine.

    Represents the deployment posture and quantum parameters required for
    evaluating Quantum Urgency and Contextual Priority under ECDAT_RISK_V1.

    All fields are optional to explicitly support partial or unknown knowledge.
    Missing values must remain None (or UNKNOWN); they are never defaulted to 0 or LOW.

    Attributes:
        protection_lifetime: Years the protected data/system requires security (X).
        migration_time: Estimated years required to migrate the mechanism (Y).
        quantum_planning_horizon: Organization's quantum risk planning horizon in years (Z).
        business_criticality: Operational importance (LOW, MODERATE, HIGH, CRITICAL, UNKNOWN).
        data_sensitivity: Sensitivity classification (LOW, MODERATE, HIGH, CRITICAL, UNKNOWN).
        external_exposure: Accessibility level (INTERNAL, LIMITED, EXTERNAL, INTERNET_FACING), or None if unknown.
    """
    protection_lifetime: Optional[float] = None
    migration_time: Optional[float] = None
    quantum_planning_horizon: Optional[float] = None
    business_criticality: Optional[Union[BusinessCriticality, str]] = None
    data_sensitivity: Optional[Union[DataSensitivity, str]] = None
    external_exposure: Optional[Union[ExternalExposure, str]] = None

    def __post_init__(self):
        # Validate protection_lifetime
        if self.protection_lifetime is not None:
            try:
                pl = float(self.protection_lifetime)
            except (ValueError, TypeError):
                raise TypeError("RiskContext.protection_lifetime must be numeric or None.")
            if pl < 0.0:
                raise ValueError(f"RiskContext.protection_lifetime must be >= 0.0, got {pl}")
            object.__setattr__(self, "protection_lifetime", pl)

        # Validate migration_time
        if self.migration_time is not None:
            try:
                mt = float(self.migration_time)
            except (ValueError, TypeError):
                raise TypeError("RiskContext.migration_time must be numeric or None.")
            if mt < 0.0:
                raise ValueError(f"RiskContext.migration_time must be >= 0.0, got {mt}")
            object.__setattr__(self, "migration_time", mt)

        # Validate quantum_planning_horizon
        if self.quantum_planning_horizon is not None:
            try:
                qph = float(self.quantum_planning_horizon)
            except (ValueError, TypeError):
                raise TypeError("RiskContext.quantum_planning_horizon must be numeric or None.")
            if qph <= 0.0:
                raise ValueError(f"RiskContext.quantum_planning_horizon must be positive (> 0.0), got {qph}")
            object.__setattr__(self, "quantum_planning_horizon", qph)

        # Validate business_criticality
        if self.business_criticality is not None:
            bc_val = str(
                self.business_criticality.value
                if isinstance(self.business_criticality, Enum)
                else self.business_criticality
            ).strip().upper()
            if bc_val not in ALLOWED_BUSINESS_CRITICALITIES:
                raise ValueError(
                    f"Invalid business_criticality '{self.business_criticality}'. "
                    f"Must be one of: {sorted(ALLOWED_BUSINESS_CRITICALITIES)}"
                )
            object.__setattr__(self, "business_criticality", bc_val)

        # Validate data_sensitivity
        if self.data_sensitivity is not None:
            ds_val = str(
                self.data_sensitivity.value
                if isinstance(self.data_sensitivity, Enum)
                else self.data_sensitivity
            ).strip().upper()
            if ds_val not in ALLOWED_DATA_SENSITIVITIES:
                raise ValueError(
                    f"Invalid data_sensitivity '{self.data_sensitivity}'. "
                    f"Must be one of: {sorted(ALLOWED_DATA_SENSITIVITIES)}"
                )
            object.__setattr__(self, "data_sensitivity", ds_val)

        # Validate external_exposure
        if self.external_exposure is not None:
            ee_val = str(
                self.external_exposure.value
                if isinstance(self.external_exposure, Enum)
                else self.external_exposure
            ).strip().upper()
            if ee_val not in ALLOWED_EXTERNAL_EXPOSURES:
                raise ValueError(
                    f"Invalid external_exposure '{self.external_exposure}'. "
                    f"Must be one of: {sorted(ALLOWED_EXTERNAL_EXPOSURES)}"
                )
            object.__setattr__(self, "external_exposure", ee_val)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize RiskContext to a JSON-friendly dictionary."""
        return {
            "protection_lifetime": self.protection_lifetime,
            "migration_time": self.migration_time,
            "quantum_planning_horizon": self.quantum_planning_horizon,
            "business_criticality": self.business_criticality,
            "data_sensitivity": self.data_sensitivity,
            "external_exposure": self.external_exposure,
        }

    def to_json(self, indent: Optional[int] = None) -> str:
        """Serialize RiskContext to a JSON string."""
        return json.dumps(self.to_dict(), indent=indent)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RiskContext":
        """Construct a RiskContext from a dictionary."""
        return cls(
            protection_lifetime=data.get("protection_lifetime"),
            migration_time=data.get("migration_time"),
            quantum_planning_horizon=data.get("quantum_planning_horizon"),
            business_criticality=data.get("business_criticality"),
            data_sensitivity=data.get("data_sensitivity"),
            external_exposure=data.get("external_exposure"),
        )

    @classmethod
    def from_json(cls, json_str: str) -> "RiskContext":
        """Construct a RiskContext from a JSON string."""
        return cls.from_dict(json.loads(json_str))


# ==============================================================================
# Output Domain Models: RiskFactors & RiskAssessment
# ==============================================================================

@dataclass(frozen=True)
class RiskFactors:
    """
    Structured collection of raw and normalized factors used during risk assessment.

    Immutable contract object providing full auditability into how contextual priority
    was calculated.
    """
    quantum_urgency: Optional[str] = None
    business_criticality: Optional[str] = None
    data_sensitivity: Optional[str] = None
    external_exposure: Optional[str] = None
    normalized_quantum_urgency: Optional[float] = None
    normalized_business_criticality: Optional[float] = None
    normalized_data_sensitivity: Optional[float] = None
    normalized_external_exposure: Optional[float] = None

    def __getitem__(self, key: str) -> Any:
        return getattr(self, key)

    def get(self, key: str, default: Any = None) -> Any:
        return getattr(self, key, default)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize RiskFactors to a JSON-friendly dictionary."""
        return {
            "quantum_urgency": self.quantum_urgency,
            "business_criticality": self.business_criticality,
            "data_sensitivity": self.data_sensitivity,
            "external_exposure": self.external_exposure,
            "normalized_quantum_urgency": self.normalized_quantum_urgency,
            "normalized_business_criticality": self.normalized_business_criticality,
            "normalized_data_sensitivity": self.normalized_data_sensitivity,
            "normalized_external_exposure": self.normalized_external_exposure,
        }

    def to_json(self, indent: Optional[int] = None) -> str:
        """Serialize RiskFactors to a JSON string."""
        return json.dumps(self.to_dict(), indent=indent)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RiskFactors":
        """Construct RiskFactors from a dictionary."""
        return cls(
            quantum_urgency=data.get("quantum_urgency"),
            business_criticality=data.get("business_criticality"),
            data_sensitivity=data.get("data_sensitivity"),
            external_exposure=data.get("external_exposure"),
            normalized_quantum_urgency=data.get("normalized_quantum_urgency"),
            normalized_business_criticality=data.get("normalized_business_criticality"),
            normalized_data_sensitivity=data.get("normalized_data_sensitivity"),
            normalized_external_exposure=data.get("normalized_external_exposure"),
        )

    @classmethod
    def from_json(cls, json_str: str) -> "RiskFactors":
        """Construct RiskFactors from a JSON string."""
        return cls.from_dict(json.loads(json_str))


@dataclass(frozen=True)
class RiskAssessment:
    """
    Official risk assessment produced by the Risk Engine for a cryptographic finding.

    Immutable contract object combining intrinsic severity, continuous quantum urgency,
    contextual priority, severity floor matrix classification, and evidential confidence.

    Attributes:
        finding_id: Identifier matching CryptoFinding.id and ConfidenceResult.finding_id.
        cryptographic_severity: Intrinsic severity (LOW, MEDIUM, HIGH, CRITICAL, UNKNOWN).
        quantum_urgency: Urgency under Mosca's formula (LOW, MODERATE, HIGH, CRITICAL, UNKNOWN).
        quantum_exposure_ratio: Continuous (X + Y) / Z ratio (0.00 for non-quantum-vulnerable primitives), or None if quantum inputs are unknown.
        contextual_priority_score: Normalized contextual priority score in [0.0, 1.0].
        contextual_priority_classification: Qualitative priority (LOW, MODERATE, HIGH, CRITICAL).
        overall_risk_classification: Final synthesized risk (LOW, MEDIUM, HIGH, CRITICAL).
        confidence_score: Evidential confidence score in [0.0, 1.0] from ConfidenceResult.
        confidence_classification: Qualitative confidence category from ConfidenceResult.
        assessment_state: Evaluation assurance state (ASSESSED, UNCERTAIN).
        explanation: Deterministic human-readable explanation of the assessment.
        risk_factors: Detailed breakdown of factor values and normalizations.
        unknown_factors: Explicit sequence of missing/unquantified factor names.
        model_version: Authoritative model version (must equal "ECDAT_RISK_V1").
    """
    finding_id: str
    cryptographic_severity: str
    quantum_urgency: str
    quantum_exposure_ratio: Optional[float]
    contextual_priority_score: float
    contextual_priority_classification: str
    overall_risk_classification: str
    confidence_score: float
    confidence_classification: str
    assessment_state: str
    explanation: str
    risk_factors: Union[RiskFactors, Dict[str, Any]] = field(default_factory=RiskFactors)
    unknown_factors: Sequence[str] = ()
    model_version: str = RISK_MODEL_VERSION

    def __post_init__(self):
        # 1. finding_id validation
        if not self.finding_id or not str(self.finding_id).strip():
            raise ValueError("RiskAssessment.finding_id must be a non-empty string.")
        object.__setattr__(self, "finding_id", str(self.finding_id).strip())

        # 2. model_version validation
        if not self.model_version or str(self.model_version).strip() != RISK_MODEL_VERSION:
            raise ValueError(
                f"RiskAssessment.model_version must be '{RISK_MODEL_VERSION}', "
                f"got '{self.model_version}'"
            )
        object.__setattr__(self, "model_version", RISK_MODEL_VERSION)

        # 3. cryptographic_severity validation
        sev_val = str(
            self.cryptographic_severity.value
            if isinstance(self.cryptographic_severity, Enum)
            else self.cryptographic_severity
        ).strip().upper()
        if sev_val not in ALLOWED_CRYPTOGRAPHIC_SEVERITIES:
            raise ValueError(
                f"Invalid cryptographic_severity '{self.cryptographic_severity}'. "
                f"Must be one of: {sorted(ALLOWED_CRYPTOGRAPHIC_SEVERITIES)}"
            )
        object.__setattr__(self, "cryptographic_severity", sev_val)

        # 4. quantum_urgency validation
        qu_val = str(
            self.quantum_urgency.value
            if isinstance(self.quantum_urgency, Enum)
            else self.quantum_urgency
        ).strip().upper()
        if qu_val not in ALLOWED_QUANTUM_URGENCIES:
            raise ValueError(
                f"Invalid quantum_urgency '{self.quantum_urgency}'. "
                f"Must be one of: {sorted(ALLOWED_QUANTUM_URGENCIES)}"
            )
        object.__setattr__(self, "quantum_urgency", qu_val)

        # 5. quantum_exposure_ratio validation
        if self.quantum_exposure_ratio is not None:
            try:
                qer = float(self.quantum_exposure_ratio)
            except (ValueError, TypeError):
                raise TypeError("RiskAssessment.quantum_exposure_ratio must be a float, numeric value, or None.")
            if qer < 0.0:
                raise ValueError(
                    f"RiskAssessment.quantum_exposure_ratio must be >= 0.0 or None, got {qer}"
                )
            object.__setattr__(self, "quantum_exposure_ratio", qer)

        # 6. contextual_priority_score validation
        try:
            cps = float(self.contextual_priority_score)
        except (ValueError, TypeError):
            raise TypeError("RiskAssessment.contextual_priority_score must be a float or numeric value.")
        if cps < 0.0 or cps > 1.0:
            raise ValueError(
                f"RiskAssessment.contextual_priority_score must be between 0.0 and 1.0 (inclusive), got {cps}"
            )
        object.__setattr__(self, "contextual_priority_score", cps)

        # 7. contextual_priority_classification validation
        cpc_val = str(
            self.contextual_priority_classification.value
            if isinstance(self.contextual_priority_classification, Enum)
            else self.contextual_priority_classification
        ).strip().upper()
        if cpc_val not in ALLOWED_CONTEXTUAL_PRIORITIES:
            raise ValueError(
                f"Invalid contextual_priority_classification '{self.contextual_priority_classification}'. "
                f"Must be one of: {sorted(ALLOWED_CONTEXTUAL_PRIORITIES)}"
            )
        object.__setattr__(self, "contextual_priority_classification", cpc_val)

        # 8. overall_risk_classification validation
        risk_val = str(
            self.overall_risk_classification.value
            if isinstance(self.overall_risk_classification, Enum)
            else self.overall_risk_classification
        ).strip().upper()
        if risk_val not in ALLOWED_OVERALL_RISKS:
            raise ValueError(
                f"Invalid overall_risk_classification '{self.overall_risk_classification}'. "
                f"Must be one of: {sorted(ALLOWED_OVERALL_RISKS)}"
            )
        object.__setattr__(self, "overall_risk_classification", risk_val)

        # 9. confidence_score validation
        try:
            cs = float(self.confidence_score)
        except (ValueError, TypeError):
            raise TypeError("RiskAssessment.confidence_score must be a float or numeric value.")
        if cs < 0.0 or cs > 1.0:
            raise ValueError(
                f"RiskAssessment.confidence_score must be between 0.0 and 1.0 (inclusive), got {cs}"
            )
        object.__setattr__(self, "confidence_score", cs)

        # 10. confidence_classification validation
        conf_class_val = str(
            self.confidence_classification.value
            if isinstance(self.confidence_classification, Enum)
            else self.confidence_classification
        ).strip().upper()
        if conf_class_val not in ALLOWED_CONFIDENCE_CLASSIFICATIONS:
            raise ValueError(
                f"Invalid confidence_classification '{self.confidence_classification}'. "
                f"Must be one of: {sorted(ALLOWED_CONFIDENCE_CLASSIFICATIONS)}"
            )
        object.__setattr__(self, "confidence_classification", conf_class_val)

        # 11. assessment_state validation
        state_val = str(
            self.assessment_state.value
            if isinstance(self.assessment_state, Enum)
            else self.assessment_state
        ).strip().upper()
        if state_val not in ALLOWED_RISK_ASSESSMENT_STATES:
            raise ValueError(
                f"Invalid assessment_state '{self.assessment_state}'. "
                f"Must be one of: {sorted(ALLOWED_RISK_ASSESSMENT_STATES)}"
            )
        object.__setattr__(self, "assessment_state", state_val)

        # 12. explanation validation
        if not self.explanation or not str(self.explanation).strip():
            raise ValueError("RiskAssessment.explanation must be a non-empty string.")
        object.__setattr__(self, "explanation", str(self.explanation).strip())

        # 13. risk_factors validation
        if isinstance(self.risk_factors, dict):
            object.__setattr__(self, "risk_factors", RiskFactors.from_dict(self.risk_factors))
        elif not isinstance(self.risk_factors, RiskFactors):
            raise TypeError(
                f"RiskAssessment.risk_factors must be a RiskFactors instance or dict, "
                f"got {type(self.risk_factors).__name__}"
            )

        # 14. unknown_factors conversion to immutable tuple
        if not isinstance(self.unknown_factors, tuple):
            object.__setattr__(
                self, "unknown_factors", tuple(str(x).strip() for x in self.unknown_factors)
            )

    def to_dict(self) -> Dict[str, Any]:
        """Serialize RiskAssessment to a JSON-friendly dictionary."""
        return {
            "finding_id": self.finding_id,
            "model_version": self.model_version,
            "cryptographic_severity": self.cryptographic_severity,
            "quantum_urgency": self.quantum_urgency,
            "quantum_exposure_ratio": self.quantum_exposure_ratio,
            "contextual_priority_score": self.contextual_priority_score,
            "contextual_priority_classification": self.contextual_priority_classification,
            "overall_risk_classification": self.overall_risk_classification,
            "confidence_score": self.confidence_score,
            "confidence_classification": self.confidence_classification,
            "assessment_state": self.assessment_state,
            "risk_factors": self.risk_factors.to_dict(),
            "unknown_factors": list(self.unknown_factors),
            "explanation": self.explanation,
        }

    def to_json(self, indent: Optional[int] = None) -> str:
        """Serialize RiskAssessment to a JSON string."""
        return json.dumps(self.to_dict(), indent=indent)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RiskAssessment":
        """Construct a RiskAssessment from a dictionary."""
        raw_factors = data.get("risk_factors", {})
        factors = (
            RiskFactors.from_dict(raw_factors)
            if isinstance(raw_factors, dict)
            else raw_factors
        )
        return cls(
            finding_id=data["finding_id"],
            model_version=data.get("model_version", RISK_MODEL_VERSION),
            cryptographic_severity=data["cryptographic_severity"],
            quantum_urgency=data["quantum_urgency"],
            quantum_exposure_ratio=data.get("quantum_exposure_ratio"),
            contextual_priority_score=data["contextual_priority_score"],
            contextual_priority_classification=data["contextual_priority_classification"],
            overall_risk_classification=data["overall_risk_classification"],
            confidence_score=data["confidence_score"],
            confidence_classification=data["confidence_classification"],
            assessment_state=data["assessment_state"],
            risk_factors=factors,
            unknown_factors=tuple(data.get("unknown_factors", ())),
            explanation=data["explanation"],
        )

    @classmethod
    def from_json(cls, json_str: str) -> "RiskAssessment":
        """Construct a RiskAssessment from a JSON string."""
        return cls.from_dict(json.loads(json_str))
