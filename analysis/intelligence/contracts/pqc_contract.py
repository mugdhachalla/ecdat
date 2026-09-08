"""
Shared Contract for the PQC Decision Engine in ECDAT.

Defines canonical, immutable data structures exchanged between:
1. Risk Engine      -> RiskAssessment (upstream input consumed, read-only)
2. PQC Engine       -> PQCRecommendation (downstream output emitted)

Authoritative model version: ECDAT_PQC_V1
Authoritative methodology: docs/pqc_decision_engine_specification.md
Frozen upstream model consumed (never recalculated): ECDAT_RISK_V1

Responsibilities:
- Defines the data boundary for post-quantum migration recommendations.
- Preserves complete separation between Risk's impact/urgency judgment and
  the PQC Engine's migration-target selection.
- Must NOT contain business logic or perform PQC decision-making (no
  algorithm-to-mechanism mapping, no quantum vulnerability classification,
  no SLH-DSA threshold evaluation, no risk recalculation).
- Must NOT modify or duplicate the upstream RiskAssessment or ConfidenceResult
  contracts. RiskAssessmentState and ConfidenceClassification are reused
  directly from their owning modules, not redefined here.
"""

from dataclasses import dataclass, field
from enum import Enum
import json
from typing import Any, Dict, Optional, Tuple

# Direct reuse of existing upstream contract types -- never duplicated.
from analysis.intelligence.contracts.evidence_contract import (
    ConfidenceClassification,
    ALLOWED_CONFIDENCE_CLASSIFICATIONS,
)
from analysis.intelligence.contracts.risk_contract import (
    RiskAssessmentState,
    ALLOWED_RISK_ASSESSMENT_STATES,
)


# ==============================================================================
# Model Version Constant
# ==============================================================================

# RISK_MODEL_VERSION is owned by analysis.intelligence.contracts.risk_contract
# and must never be redefined or altered here.
PQC_MODEL_VERSION: str = "ECDAT_PQC_V1"


# ==============================================================================
# Enum: Quantum Vulnerability Status
# ==============================================================================

class QuantumVulnerabilityStatus(str, Enum):
    """
    Classification of a cryptographic primitive's exposure to quantum cryptanalysis.

    This is a PQC Engine concept, distinct from Risk's `cryptographic_severity`.
    It answers "which hard math problem, if any, does this rely on, and is a
    NIST PQC replacement mechanism relevant here" -- never overall danger/urgency.

    QUANTUM_VULNERABLE:      Broken in polynomial time by Shor's algorithm on a CRQC
                             (e.g. RSA, ECDSA, ECDH). In scope for PQC migration.
    NOT_QUANTUM_VULNERABLE:  Retains an adequate security margin under Grover's
                             algorithm (e.g. AES-256, SHA-256). Not in scope for
                             PQC migration.
    CLASSICAL_WEAKNESS_ONLY: Already broken by classical cryptanalysis, unrelated
                             to quantum computing (e.g. MD5, SHA-1, DES, TripleDES).
                             Out of PQC migration scope entirely.
    UNKNOWN:                 Algorithm not recognized by the PQC policy registry.
    """
    QUANTUM_VULNERABLE = "QUANTUM_VULNERABLE"
    NOT_QUANTUM_VULNERABLE = "NOT_QUANTUM_VULNERABLE"
    CLASSICAL_WEAKNESS_ONLY = "CLASSICAL_WEAKNESS_ONLY"
    UNKNOWN = "UNKNOWN"


ALLOWED_QUANTUM_VULNERABILITY_STATUSES = frozenset(s.value for s in QuantumVulnerabilityStatus)


# ==============================================================================
# Enum: PQC Recommended Action
# ==============================================================================

class PQCRecommendedAction(str, Enum):
    """
    The migration action recommended by the PQC Engine for a cryptographic finding.

    MIGRATE_TO_KEY_ESTABLISHMENT_PQC:        Recommend a PQC KEM (e.g. ML-KEM).
    MIGRATE_TO_SIGNATURE_PQC:                Recommend a PQC signature scheme
                                              (e.g. ML-DSA, optionally SLH-DSA).
    ROLE_AMBIGUOUS_MULTIPLE_CANDIDATES:      Algorithm is quantum-vulnerable but
                                              its cryptographic role cannot be
                                              determined from the finding alone.
    NO_PQC_MIGRATION_REQUIRED:               Primitive already has an adequate
                                              security margin; no action needed.
    SYMMETRIC_KEY_LENGTH_REVIEW:             Symmetric primitive with a reduced
                                              security margin; a key-length
                                              review, not a PQC migration.
    NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY:  Primitive is broken classically;
                                              out of PQC scope entirely.
    UNKNOWN_ALGORITHM:                       Algorithm not recognized.
    UNKNOWN_OPERATION:                       Operation could not be determined
                                              upstream; role cannot be inferred.
    UNSUPPORTED_COMBINATION:                 Structurally impossible
                                              algorithm/operation pairing.
    """
    MIGRATE_TO_KEY_ESTABLISHMENT_PQC = "MIGRATE_TO_KEY_ESTABLISHMENT_PQC"
    MIGRATE_TO_SIGNATURE_PQC = "MIGRATE_TO_SIGNATURE_PQC"
    ROLE_AMBIGUOUS_MULTIPLE_CANDIDATES = "ROLE_AMBIGUOUS_MULTIPLE_CANDIDATES"
    NO_PQC_MIGRATION_REQUIRED = "NO_PQC_MIGRATION_REQUIRED"
    SYMMETRIC_KEY_LENGTH_REVIEW = "SYMMETRIC_KEY_LENGTH_REVIEW"
    NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY = "NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY"
    UNKNOWN_ALGORITHM = "UNKNOWN_ALGORITHM"
    UNKNOWN_OPERATION = "UNKNOWN_OPERATION"
    UNSUPPORTED_COMBINATION = "UNSUPPORTED_COMBINATION"


ALLOWED_PQC_RECOMMENDED_ACTIONS = frozenset(a.value for a in PQCRecommendedAction)


# ==============================================================================
# Enum: PQC Migration Strategy
# ==============================================================================

class PQCMigrationStrategy(str, Enum):
    """
    The transition approach recommended for a PQC migration action.

    PURE_PQC:            Migrate directly to the PQC mechanism.
    HYBRID_TRANSITIONAL: Combine the classical mechanism with a PQC mechanism
                          during the transition period (ECDAT V1 default for
                          key establishment).
    NOT_APPLICABLE:       No PQC migration applies to this finding.
    """
    PURE_PQC = "PURE_PQC"
    HYBRID_TRANSITIONAL = "HYBRID_TRANSITIONAL"
    NOT_APPLICABLE = "NOT_APPLICABLE"


ALLOWED_PQC_MIGRATION_STRATEGIES = frozenset(s.value for s in PQCMigrationStrategy)


# ==============================================================================
# Enum: PQC Migration Priority
# ==============================================================================

class PQCMigrationPriority(str, Enum):
    """
    PQC-owned migration priority classification.

    LOW, MEDIUM, HIGH, CRITICAL are a direct, unmodified pass-through of the
    upstream RiskAssessment.overall_risk_classification for findings where a
    PQC migration action applies. The PQC Engine never recomputes this value.

    NOT_APPLICABLE is used when no PQC migration action applies to the finding
    (e.g. classical-only weaknesses, symmetric key-length review, unknown or
    unsupported findings). It exists only on this contract -- it is
    deliberately NOT added to Risk's `ALLOWED_OVERALL_RISKS`, since Risk's own
    output domain must remain untouched by this downstream consumer.
    """
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"
    NOT_APPLICABLE = "NOT_APPLICABLE"


ALLOWED_PQC_MIGRATION_PRIORITIES = frozenset(p.value for p in PQCMigrationPriority)


# ==============================================================================
# Output Domain Model: PQCRecommendation
# ==============================================================================

@dataclass(frozen=True)
class PQCRecommendation:
    """
    Official post-quantum migration recommendation produced by the PQC Engine
    for a single cryptographic finding.

    Immutable contract object. Represents ONLY the final recommendation result;
    it holds no decision logic. It does not know why RSA is quantum-vulnerable,
    why ML-KEM or ML-DSA was selected, when SLH-DSA is added as an alternate,
    why a hybrid strategy was chosen, or how Risk computed its classification --
    those are Decision Engine responsibilities, implemented elsewhere.

    Attributes:
        finding_id: Identifier matching CryptoFinding.id and RiskAssessment.finding_id.
        input_algorithm: Echo of CryptoFinding.algorithm actually consumed.
        input_variant: Echo of CryptoFinding.variant actually consumed, or None.
        input_operation: Echo of CryptoFinding.operation actually consumed.
        quantum_vulnerability_status: QuantumVulnerabilityStatus classification.
        recommended_action: PQCRecommendedAction taken for this finding.
        primary_candidate: Primary PQC mechanism name (e.g. "ML-KEM"), or None
            when no single candidate applies. Not validated against a fixed
            name list, so future PQC mechanisms can be introduced without
            changing this contract.
        alternate_candidates: Additional PQC mechanism names presented
            alongside (or instead of) the primary candidate, e.g. when the
            cryptographic role is ambiguous or a diversification alternate is
            surfaced. Empty when not applicable.
        migration_strategy: PQCMigrationStrategy for this recommendation.
        migration_priority: PQCMigrationPriority -- a direct pass-through of
            RiskAssessment.overall_risk_classification, or NOT_APPLICABLE.
        risk_assessment_state: Echoed unmodified from RiskAssessment.assessment_state.
        confidence_score: Echoed unmodified from the upstream ConfidenceResult
            (via RiskAssessment.confidence_score).
        confidence_classification: Echoed unmodified from the upstream
            ConfidenceResult (via RiskAssessment.confidence_classification).
        requires_manual_review: True when the algorithm, operation, or role
            could not be resolved deterministically.
        policy_references: Citations supporting this recommendation
            (e.g. "FIPS 204", "NIST IR 8547").
        unknown_factors: Explicit sequence of unresolved/missing input names,
            mirroring the same pattern used by RiskAssessment.unknown_factors.
        explanation: Deterministic, human-readable justification of the
            recommendation.
        model_version: Authoritative model version (must equal "ECDAT_PQC_V1").
    """
    finding_id: str
    input_algorithm: str
    input_variant: Optional[str]
    input_operation: str
    quantum_vulnerability_status: str
    recommended_action: str
    primary_candidate: Optional[str]
    migration_strategy: str
    migration_priority: str
    risk_assessment_state: str
    confidence_score: float
    confidence_classification: str
    requires_manual_review: bool
    explanation: str
    alternate_candidates: Tuple[str, ...] = ()
    policy_references: Tuple[str, ...] = ()
    unknown_factors: Tuple[str, ...] = ()
    model_version: str = PQC_MODEL_VERSION

    def __post_init__(self):
        # 1. finding_id validation
        if not self.finding_id or not str(self.finding_id).strip():
            raise ValueError("PQCRecommendation.finding_id must be a non-empty string.")
        object.__setattr__(self, "finding_id", str(self.finding_id).strip())

        # 2. model_version validation
        if not self.model_version or str(self.model_version).strip() != PQC_MODEL_VERSION:
            raise ValueError(
                f"PQCRecommendation.model_version must be '{PQC_MODEL_VERSION}', "
                f"got '{self.model_version}'"
            )
        object.__setattr__(self, "model_version", PQC_MODEL_VERSION)

        # 3. input_algorithm validation
        if not self.input_algorithm or not str(self.input_algorithm).strip():
            raise ValueError("PQCRecommendation.input_algorithm must be a non-empty string.")
        object.__setattr__(self, "input_algorithm", str(self.input_algorithm).strip())

        # 4. input_variant validation (optional)
        if self.input_variant is not None:
            variant_str = str(self.input_variant).strip()
            object.__setattr__(self, "input_variant", variant_str if variant_str else None)

        # 5. input_operation validation
        if not self.input_operation or not str(self.input_operation).strip():
            raise ValueError("PQCRecommendation.input_operation must be a non-empty string.")
        object.__setattr__(self, "input_operation", str(self.input_operation).strip())

        # 6. quantum_vulnerability_status validation
        qvs_val = str(
            self.quantum_vulnerability_status.value
            if isinstance(self.quantum_vulnerability_status, Enum)
            else self.quantum_vulnerability_status
        ).strip().upper()
        if qvs_val not in ALLOWED_QUANTUM_VULNERABILITY_STATUSES:
            raise ValueError(
                f"Invalid quantum_vulnerability_status '{self.quantum_vulnerability_status}'. "
                f"Must be one of: {sorted(ALLOWED_QUANTUM_VULNERABILITY_STATUSES)}"
            )
        object.__setattr__(self, "quantum_vulnerability_status", qvs_val)

        # 7. recommended_action validation
        action_val = str(
            self.recommended_action.value
            if isinstance(self.recommended_action, Enum)
            else self.recommended_action
        ).strip().upper()
        if action_val not in ALLOWED_PQC_RECOMMENDED_ACTIONS:
            raise ValueError(
                f"Invalid recommended_action '{self.recommended_action}'. "
                f"Must be one of: {sorted(ALLOWED_PQC_RECOMMENDED_ACTIONS)}"
            )
        object.__setattr__(self, "recommended_action", action_val)

        # 8. primary_candidate validation (optional, no fixed name list --
        #    the contract stays extensible to future PQC mechanisms).
        if self.primary_candidate is not None:
            candidate_str = str(self.primary_candidate).strip()
            if not candidate_str:
                raise ValueError(
                    "PQCRecommendation.primary_candidate must be a non-empty string or None."
                )
            object.__setattr__(self, "primary_candidate", candidate_str)

        # 9. alternate_candidates: coerce to an immutable tuple of non-empty strings
        if not isinstance(self.alternate_candidates, tuple):
            object.__setattr__(
                self, "alternate_candidates", tuple(self.alternate_candidates)
            )
        for item in self.alternate_candidates:
            if not isinstance(item, str) or not item.strip():
                raise TypeError(
                    f"PQCRecommendation.alternate_candidates must contain only non-empty "
                    f"strings, got {item!r}"
                )

        # 10. migration_strategy validation
        strategy_val = str(
            self.migration_strategy.value
            if isinstance(self.migration_strategy, Enum)
            else self.migration_strategy
        ).strip().upper()
        if strategy_val not in ALLOWED_PQC_MIGRATION_STRATEGIES:
            raise ValueError(
                f"Invalid migration_strategy '{self.migration_strategy}'. "
                f"Must be one of: {sorted(ALLOWED_PQC_MIGRATION_STRATEGIES)}"
            )
        object.__setattr__(self, "migration_strategy", strategy_val)

        # 11. migration_priority validation
        priority_val = str(
            self.migration_priority.value
            if isinstance(self.migration_priority, Enum)
            else self.migration_priority
        ).strip().upper()
        if priority_val not in ALLOWED_PQC_MIGRATION_PRIORITIES:
            raise ValueError(
                f"Invalid migration_priority '{self.migration_priority}'. "
                f"Must be one of: {sorted(ALLOWED_PQC_MIGRATION_PRIORITIES)}"
            )
        object.__setattr__(self, "migration_priority", priority_val)

        # 12. risk_assessment_state validation (reuses RiskAssessmentState, not redefined)
        state_val = str(
            self.risk_assessment_state.value
            if isinstance(self.risk_assessment_state, Enum)
            else self.risk_assessment_state
        ).strip().upper()
        if state_val not in ALLOWED_RISK_ASSESSMENT_STATES:
            raise ValueError(
                f"Invalid risk_assessment_state '{self.risk_assessment_state}'. "
                f"Must be one of: {sorted(ALLOWED_RISK_ASSESSMENT_STATES)}"
            )
        object.__setattr__(self, "risk_assessment_state", state_val)

        # 13. confidence_score validation
        try:
            cs = float(self.confidence_score)
        except (ValueError, TypeError):
            raise TypeError("PQCRecommendation.confidence_score must be a float or numeric value.")
        if cs < 0.0 or cs > 1.0:
            raise ValueError(
                f"PQCRecommendation.confidence_score must be between 0.0 and 1.0 (inclusive), got {cs}"
            )
        object.__setattr__(self, "confidence_score", cs)

        # 14. confidence_classification validation (reuses ConfidenceClassification, not redefined)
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

        # 15. requires_manual_review validation (strict boolean, not truthy coercion)
        if not isinstance(self.requires_manual_review, bool):
            raise TypeError(
                f"PQCRecommendation.requires_manual_review must be a bool, "
                f"got {type(self.requires_manual_review).__name__}"
            )

        # 16. policy_references: coerce to an immutable tuple of non-empty strings
        if not isinstance(self.policy_references, tuple):
            object.__setattr__(self, "policy_references", tuple(self.policy_references))
        for item in self.policy_references:
            if not isinstance(item, str) or not item.strip():
                raise TypeError(
                    f"PQCRecommendation.policy_references must contain only non-empty "
                    f"strings, got {item!r}"
                )

        # 17. unknown_factors: coerce to an immutable tuple of strings
        if not isinstance(self.unknown_factors, tuple):
            object.__setattr__(
                self, "unknown_factors", tuple(str(x).strip() for x in self.unknown_factors)
            )
        for item in self.unknown_factors:
            if not isinstance(item, str):
                raise TypeError(
                    f"PQCRecommendation.unknown_factors must contain only strings, got {item!r}"
                )

        # 18. explanation validation
        if not self.explanation or not str(self.explanation).strip():
            raise ValueError("PQCRecommendation.explanation must be a non-empty string.")
        object.__setattr__(self, "explanation", str(self.explanation).strip())

    def to_dict(self) -> Dict[str, Any]:
        """Serialize PQCRecommendation to a JSON-friendly dictionary."""
        return {
            "finding_id": self.finding_id,
            "model_version": self.model_version,
            "input_algorithm": self.input_algorithm,
            "input_variant": self.input_variant,
            "input_operation": self.input_operation,
            "quantum_vulnerability_status": self.quantum_vulnerability_status,
            "recommended_action": self.recommended_action,
            "primary_candidate": self.primary_candidate,
            "alternate_candidates": list(self.alternate_candidates),
            "migration_strategy": self.migration_strategy,
            "migration_priority": self.migration_priority,
            "risk_assessment_state": self.risk_assessment_state,
            "confidence_score": self.confidence_score,
            "confidence_classification": self.confidence_classification,
            "requires_manual_review": self.requires_manual_review,
            "policy_references": list(self.policy_references),
            "unknown_factors": list(self.unknown_factors),
            "explanation": self.explanation,
        }

    def to_json(self, indent: Optional[int] = None) -> str:
        """Serialize PQCRecommendation to a JSON string."""
        return json.dumps(self.to_dict(), indent=indent)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PQCRecommendation":
        """
        Construct a PQCRecommendation from a dictionary.

        Required fields are read via direct key access so a missing key raises
        a clear KeyError rather than silently defaulting. Enum-like fields are
        validated by __post_init__ upon construction.
        """
        return cls(
            finding_id=data["finding_id"],
            input_algorithm=data["input_algorithm"],
            input_variant=data.get("input_variant"),
            input_operation=data["input_operation"],
            quantum_vulnerability_status=data["quantum_vulnerability_status"],
            recommended_action=data["recommended_action"],
            primary_candidate=data.get("primary_candidate"),
            migration_strategy=data["migration_strategy"],
            migration_priority=data["migration_priority"],
            risk_assessment_state=data["risk_assessment_state"],
            confidence_score=data["confidence_score"],
            confidence_classification=data["confidence_classification"],
            requires_manual_review=data["requires_manual_review"],
            explanation=data["explanation"],
            alternate_candidates=tuple(data.get("alternate_candidates", ())),
            policy_references=tuple(data.get("policy_references", ())),
            unknown_factors=tuple(data.get("unknown_factors", ())),
            model_version=data.get("model_version", PQC_MODEL_VERSION),
        )

    @classmethod
    def from_json(cls, json_str: str) -> "PQCRecommendation":
        """Construct a PQCRecommendation from a JSON string."""
        return cls.from_dict(json.loads(json_str))
