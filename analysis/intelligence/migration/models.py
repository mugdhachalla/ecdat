"""
Migration Guidance Contract and Domain Models for ECDAT.

Defines the canonical, immutable MigrationGuidance contract object and its
associated enumerations.

Authoritative model version: ECDAT_MIGRATION_V1
Authoritative specification: docs/migration_guidance_specification.md
Authoritative contract documentation: docs/contracts/migration_guidance_contract.md

Responsibilities:
- Defines the data boundary for post-quantum and classical migration guidance.
- Immutable, deterministic, advisory only.
- Does NOT perform code modification, key generation, or automated migration.
"""

from dataclasses import dataclass, field
from enum import Enum
import json
from typing import Any, Dict, Optional, Sequence, Set, Tuple

# Re-use upstream classification sets for consistency and zero duplication
from analysis.intelligence.contracts.evidence_contract import (
    ALLOWED_CONFIDENCE_CLASSIFICATIONS,
)
from analysis.intelligence.contracts.risk_contract import (
    ALLOWED_RISK_ASSESSMENT_STATES,
)

# Canonical model version constant
MIGRATION_MODEL_VERSION: str = "ECDAT_MIGRATION_V1"


# ==============================================================================
# Enumerations
# ==============================================================================

class GuidanceType(str, Enum):
    """Category of guidance emitted by the Migration Guidance Engine."""
    DIRECT_PQC_MIGRATION = "DIRECT_PQC_MIGRATION"
    HYBRID_TRANSITION = "HYBRID_TRANSITION"
    SYMMETRIC_KEY_REVIEW = "SYMMETRIC_KEY_REVIEW"
    CLASSICAL_REMEDIATION = "CLASSICAL_REMEDIATION"
    MANUAL_REVIEW = "MANUAL_REVIEW"
    NO_ACTION = "NO_ACTION"
    UNSUPPORTED = "UNSUPPORTED"


ALLOWED_GUIDANCE_TYPES: Set[str] = frozenset(g.value for g in GuidanceType)


class RuntimeStatus(str, Enum):
    """Runtime observability status associated with the cryptographic finding."""
    NOT_AVAILABLE = "NOT_AVAILABLE"
    CORROBORATED = "CORROBORATED"
    SHADOW = "SHADOW"
    RUNTIME_ONLY = "RUNTIME_ONLY"
    MISMATCH = "MISMATCH"
    UNKNOWN = "UNKNOWN"


ALLOWED_RUNTIME_STATUSES: Set[str] = frozenset(s.value for s in RuntimeStatus)


class MigrationStrategy(str, Enum):
    """High-level deployment strategy for the recommended migration path."""
    DIRECT_REPLACEMENT = "DIRECT_REPLACEMENT"
    HYBRID = "HYBRID"
    NOT_APPLICABLE = "NOT_APPLICABLE"


ALLOWED_MIGRATION_STRATEGIES: Set[str] = frozenset(s.value for s in MigrationStrategy)


class MigrationPriority(str, Enum):
    """
    Priority pass-through from PQCRecommendation.migration_priority (which itself
    passes through RiskAssessment.overall_risk_classification).
    """
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    NOT_APPLICABLE = "NOT_APPLICABLE"


ALLOWED_MIGRATION_PRIORITIES: Set[str] = frozenset(p.value for p in MigrationPriority)


# ==============================================================================
# MigrationGuidance Contract
# ==============================================================================

@dataclass(frozen=True, slots=True)
class MigrationGuidance:
    """
    Official migration guidance produced by the Migration Guidance Engine
    for a single cryptographic finding.

    Immutable contract object. All collections are tuples.
    Advisory only -- never performs automated cryptographic changes.
    """
    finding_id: str
    model_version: str = MIGRATION_MODEL_VERSION
    current_algorithm: str = ""
    current_variant: Optional[str] = None
    current_operation: str = ""
    current_purpose: str = ""
    current_location: str = ""
    guidance_type: str = GuidanceType.MANUAL_REVIEW.value
    recommended_target: Optional[str] = None
    alternate_targets: Tuple[str, ...] = ()
    migration_strategy: str = MigrationStrategy.NOT_APPLICABLE.value
    migration_priority: str = MigrationPriority.NOT_APPLICABLE.value
    recommended_actions: Tuple[str, ...] = ()
    pre_migration_checks: Tuple[str, ...] = ()
    compatibility_considerations: Tuple[str, ...] = ()
    validation_steps: Tuple[str, ...] = ()
    runtime_status: str = RuntimeStatus.NOT_AVAILABLE.value
    manual_review_required: bool = False
    confidence_score: float = 0.0
    confidence_classification: str = "UNKNOWN"
    risk_assessment_state: str = "UNCERTAIN"
    unknown_factors: Tuple[str, ...] = ()
    policy_references: Tuple[str, ...] = ()
    explanation: str = ""

    def __post_init__(self):
        # 1. finding_id
        if not self.finding_id or not str(self.finding_id).strip():
            raise ValueError("MigrationGuidance.finding_id must be a non-empty string.")
        object.__setattr__(self, "finding_id", str(self.finding_id).strip())

        # 2. model_version
        if not self.model_version or str(self.model_version).strip() != MIGRATION_MODEL_VERSION:
            raise ValueError(
                f"MigrationGuidance.model_version must be '{MIGRATION_MODEL_VERSION}', "
                f"got '{self.model_version}'"
            )
        object.__setattr__(self, "model_version", MIGRATION_MODEL_VERSION)

        # 3. current_algorithm
        if not self.current_algorithm or not str(self.current_algorithm).strip():
            raise ValueError("MigrationGuidance.current_algorithm must be a non-empty string.")
        object.__setattr__(self, "current_algorithm", str(self.current_algorithm).strip())

        # 4. current_variant
        if self.current_variant is not None:
            v_str = str(self.current_variant).strip()
            object.__setattr__(self, "current_variant", v_str if v_str else None)

        # 5. current_operation
        if not self.current_operation or not str(self.current_operation).strip():
            raise ValueError("MigrationGuidance.current_operation must be a non-empty string.")
        object.__setattr__(self, "current_operation", str(self.current_operation).strip().upper())

        # 6. current_purpose
        p_str = str(self.current_purpose).strip().upper() if self.current_purpose else "UNKNOWN"
        object.__setattr__(self, "current_purpose", p_str)

        # 7. current_location
        loc_str = str(self.current_location).strip() if self.current_location else ""
        object.__setattr__(self, "current_location", loc_str)

        # 8. guidance_type
        g_val = (
            self.guidance_type.value
            if isinstance(self.guidance_type, Enum)
            else str(self.guidance_type)
        ).strip().upper()
        if g_val not in ALLOWED_GUIDANCE_TYPES:
            raise ValueError(
                f"Invalid guidance_type '{self.guidance_type}'. "
                f"Must be one of: {sorted(ALLOWED_GUIDANCE_TYPES)}"
            )
        object.__setattr__(self, "guidance_type", g_val)

        # 9. recommended_target
        if self.recommended_target is not None:
            t_str = str(self.recommended_target).strip()
            object.__setattr__(self, "recommended_target", t_str if t_str else None)

        # 10. alternate_targets (coerce to tuple of strings)
        if not isinstance(self.alternate_targets, tuple):
            object.__setattr__(self, "alternate_targets", tuple(str(x).strip() for x in self.alternate_targets))
        for alt in self.alternate_targets:
            if not isinstance(alt, str) or not alt.strip():
                raise TypeError("MigrationGuidance.alternate_targets must contain only non-empty strings.")

        # 11. migration_strategy
        s_val = (
            self.migration_strategy.value
            if isinstance(self.migration_strategy, Enum)
            else str(self.migration_strategy)
        ).strip().upper()
        if s_val not in ALLOWED_MIGRATION_STRATEGIES:
            raise ValueError(
                f"Invalid migration_strategy '{self.migration_strategy}'. "
                f"Must be one of: {sorted(ALLOWED_MIGRATION_STRATEGIES)}"
            )
        object.__setattr__(self, "migration_strategy", s_val)

        # 12. migration_priority
        p_val = (
            self.migration_priority.value
            if isinstance(self.migration_priority, Enum)
            else str(self.migration_priority)
        ).strip().upper()
        if p_val not in ALLOWED_MIGRATION_PRIORITIES:
            raise ValueError(
                f"Invalid migration_priority '{self.migration_priority}'. "
                f"Must be one of: {sorted(ALLOWED_MIGRATION_PRIORITIES)}"
            )
        object.__setattr__(self, "migration_priority", p_val)

        # 13. recommended_actions
        if not isinstance(self.recommended_actions, tuple):
            object.__setattr__(self, "recommended_actions", tuple(str(x).strip() for x in self.recommended_actions))

        # 14. pre_migration_checks
        if not isinstance(self.pre_migration_checks, tuple):
            object.__setattr__(self, "pre_migration_checks", tuple(str(x).strip() for x in self.pre_migration_checks))

        # 15. compatibility_considerations
        if not isinstance(self.compatibility_considerations, tuple):
            object.__setattr__(
                self, "compatibility_considerations", tuple(str(x).strip() for x in self.compatibility_considerations)
            )

        # 16. validation_steps
        if not isinstance(self.validation_steps, tuple):
            object.__setattr__(self, "validation_steps", tuple(str(x).strip() for x in self.validation_steps))

        # 17. runtime_status
        r_val = (
            self.runtime_status.value
            if isinstance(self.runtime_status, Enum)
            else str(self.runtime_status)
        ).strip().upper()
        if r_val not in ALLOWED_RUNTIME_STATUSES:
            raise ValueError(
                f"Invalid runtime_status '{self.runtime_status}'. "
                f"Must be one of: {sorted(ALLOWED_RUNTIME_STATUSES)}"
            )
        object.__setattr__(self, "runtime_status", r_val)

        # 18. manual_review_required
        if not isinstance(self.manual_review_required, bool):
            raise TypeError(
                f"MigrationGuidance.manual_review_required must be a bool, "
                f"got {type(self.manual_review_required).__name__}"
            )

        # 19. confidence_score
        try:
            cs = float(self.confidence_score)
        except (ValueError, TypeError):
            raise TypeError("MigrationGuidance.confidence_score must be a float or numeric value.")
        if cs < 0.0 or cs > 1.0:
            raise ValueError(
                f"MigrationGuidance.confidence_score must be between 0.0 and 1.0 (inclusive), got {cs}"
            )
        object.__setattr__(self, "confidence_score", cs)

        # 20. confidence_classification
        c_val = (
            self.confidence_classification.value
            if isinstance(self.confidence_classification, Enum)
            else str(self.confidence_classification)
        ).strip().upper()
        if c_val not in ALLOWED_CONFIDENCE_CLASSIFICATIONS:
            raise ValueError(
                f"Invalid confidence_classification '{self.confidence_classification}'. "
                f"Must be one of: {sorted(ALLOWED_CONFIDENCE_CLASSIFICATIONS)}"
            )
        object.__setattr__(self, "confidence_classification", c_val)

        # 21. risk_assessment_state
        st_val = (
            self.risk_assessment_state.value
            if isinstance(self.risk_assessment_state, Enum)
            else str(self.risk_assessment_state)
        ).strip().upper()
        if st_val not in ALLOWED_RISK_ASSESSMENT_STATES:
            raise ValueError(
                f"Invalid risk_assessment_state '{self.risk_assessment_state}'. "
                f"Must be one of: {sorted(ALLOWED_RISK_ASSESSMENT_STATES)}"
            )
        object.__setattr__(self, "risk_assessment_state", st_val)

        # 22. unknown_factors
        if not isinstance(self.unknown_factors, tuple):
            object.__setattr__(self, "unknown_factors", tuple(str(x).strip() for x in self.unknown_factors))

        # 23. policy_references
        if not isinstance(self.policy_references, tuple):
            object.__setattr__(self, "policy_references", tuple(str(x).strip() for x in self.policy_references))

        # 24. explanation
        if not self.explanation or not str(self.explanation).strip():
            raise ValueError("MigrationGuidance.explanation must be a non-empty string.")
        object.__setattr__(self, "explanation", str(self.explanation).strip())

    def to_dict(self) -> Dict[str, Any]:
        """Serialize MigrationGuidance to a JSON-friendly dictionary."""
        return {
            "finding_id": self.finding_id,
            "model_version": self.model_version,
            "current_algorithm": self.current_algorithm,
            "current_variant": self.current_variant,
            "current_operation": self.current_operation,
            "current_purpose": self.current_purpose,
            "current_location": self.current_location,
            "guidance_type": self.guidance_type,
            "recommended_target": self.recommended_target,
            "alternate_targets": list(self.alternate_targets),
            "migration_strategy": self.migration_strategy,
            "migration_priority": self.migration_priority,
            "recommended_actions": list(self.recommended_actions),
            "pre_migration_checks": list(self.pre_migration_checks),
            "compatibility_considerations": list(self.compatibility_considerations),
            "validation_steps": list(self.validation_steps),
            "runtime_status": self.runtime_status,
            "manual_review_required": self.manual_review_required,
            "confidence_score": self.confidence_score,
            "confidence_classification": self.confidence_classification,
            "risk_assessment_state": self.risk_assessment_state,
            "unknown_factors": list(self.unknown_factors),
            "policy_references": list(self.policy_references),
            "explanation": self.explanation,
        }

    def to_json(self, indent: Optional[int] = None) -> str:
        """Serialize MigrationGuidance to a JSON string."""
        return json.dumps(self.to_dict(), indent=indent)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "MigrationGuidance":
        """Construct MigrationGuidance from a dictionary."""
        return cls(
            finding_id=data["finding_id"],
            model_version=data.get("model_version", MIGRATION_MODEL_VERSION),
            current_algorithm=data["current_algorithm"],
            current_variant=data.get("current_variant"),
            current_operation=data["current_operation"],
            current_purpose=data.get("current_purpose", "UNKNOWN"),
            current_location=data.get("current_location", ""),
            guidance_type=data["guidance_type"],
            recommended_target=data.get("recommended_target"),
            alternate_targets=tuple(data.get("alternate_targets", ())),
            migration_strategy=data.get("migration_strategy", MigrationStrategy.NOT_APPLICABLE.value),
            migration_priority=data.get("migration_priority", MigrationPriority.NOT_APPLICABLE.value),
            recommended_actions=tuple(data.get("recommended_actions", ())),
            pre_migration_checks=tuple(data.get("pre_migration_checks", ())),
            compatibility_considerations=tuple(data.get("compatibility_considerations", ())),
            validation_steps=tuple(data.get("validation_steps", ())),
            runtime_status=data.get("runtime_status", RuntimeStatus.NOT_AVAILABLE.value),
            manual_review_required=bool(data.get("manual_review_required", False)),
            confidence_score=float(data.get("confidence_score", 0.0)),
            confidence_classification=data.get("confidence_classification", "UNKNOWN"),
            risk_assessment_state=data.get("risk_assessment_state", "UNCERTAIN"),
            unknown_factors=tuple(data.get("unknown_factors", ())),
            policy_references=tuple(data.get("policy_references", ())),
            explanation=data["explanation"],
        )

    @classmethod
    def from_json(cls, json_str: str) -> "MigrationGuidance":
        """Construct MigrationGuidance from a JSON string."""
        return cls.from_dict(json.loads(json_str))

