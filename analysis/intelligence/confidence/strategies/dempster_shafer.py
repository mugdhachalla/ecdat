"""
Dempster-Shafer Evidence Theory Fusion Strategy for ECDAT.

Implements the classical Dempster-Shafer mathematical model:
- Frame of discernment: Θ = {H, ¬H}
- Basic Belief Assignment (BBA) with focal elements: {H}, {¬H}, Θ
- Maximum-Support intra-source aggregation rule
- Shafer reliability discounting (Shafer 1976)
- Classical Dempster combination rule with explicit conflict measurement
- Belief(H), Plausibility(H), and Uncertainty(H) calculations

Reference:
Glenn Shafer (1976), "A Mathematical Theory of Evidence", Princeton University Press.
"""

from collections import defaultdict
from dataclasses import dataclass
import math
from numbers import Real
from typing import Any, Dict, FrozenSet, List, Optional, Set, Tuple

from analysis.intelligence.contracts.evidence_contract import EvidenceItem, EvidenceResult
from analysis.intelligence.confidence.base import ConfidenceFusionStrategy
from analysis.intelligence.confidence.classification import classify_score
from analysis.intelligence.confidence.configuration import ConfidenceConfig
from analysis.intelligence.confidence.explanation import generate_explanation
from analysis.intelligence.confidence.models import EvidencePolarity, InternalConfidenceAssessment


# Canonical Focal Elements for the binary frame Θ = {H, ¬H}
FOCAL_H: FrozenSet[str] = frozenset({"H"})
FOCAL_NOT_H: FrozenSet[str] = frozenset({"NOT_H"})
FOCAL_THETA: FrozenSet[str] = frozenset({"H", "NOT_H"})
EMPTY_SET: FrozenSet[str] = frozenset()
FRAME_OF_DISCERNMENT: FrozenSet[str] = FOCAL_THETA


@dataclass(frozen=True)
class MassFunction:
    """
    Basic Belief Assignment (BBA) mapping focal sets to evidential mass in [0, 1].
    
    Masses must sum to 1.0.

    Validation (raises ValueError):
    - every focal element must be a frozenset that is a subset of the frame
      of discernment Θ = {H, NOT_H};
    - every mass must be a finite real number (bool, NaN and ±inf rejected)
      in [0, 1], within a 1e-9 tolerance;
    - the empty set may not carry positive mass (closed-world Dempster rule);
      a zero mass on it is dropped like any other zero mass.
    """
    masses: Dict[FrozenSet[str], float]

    def __post_init__(self):
        # Filter near-zero masses and validate range
        cleaned = {}
        total = 0.0
        for focal, mass in self.masses.items():
            if not isinstance(focal, frozenset) or not focal <= FRAME_OF_DISCERNMENT:
                raise ValueError(
                    f"Focal element {focal!r} must be a frozenset subset of "
                    f"{sorted(FRAME_OF_DISCERNMENT)}"
                )
            if isinstance(mass, bool) or not isinstance(mass, Real):
                raise ValueError(
                    f"Mass for focal element {set(focal)} must be a real number, got {mass!r}"
                )
            if not math.isfinite(mass):
                raise ValueError(f"Mass for focal element {set(focal)} must be finite, got {mass}")
            if not focal and mass > 1e-9:
                raise ValueError(f"The empty set cannot carry positive mass, got {mass}")
            if mass < -1e-9 or mass > 1.0 + 1e-9:
                raise ValueError(f"Mass for focal element {focal} must be in [0, 1], got {mass}")
            val = max(0.0, min(1.0, float(mass)))
            if val > 1e-9:
                cleaned[focal] = val
                total += val

        if abs(total - 1.0) > 1e-4:
            raise ValueError(f"Masses must sum to 1.0, got sum = {total}")

        # Normalization cleanup for floating precision
        norm_factor = sum(cleaned.values())
        if norm_factor > 0:
            cleaned = {k: v / norm_factor for k, v in cleaned.items()}
        object.__setattr__(self, "masses", cleaned)

    @property
    def mass_h(self) -> float:
        """Evidential mass assigned specifically to hypothesis H."""
        return self.masses.get(FOCAL_H, 0.0)

    @property
    def mass_not_h(self) -> float:
        """Evidential mass assigned specifically to hypothesis ¬H."""
        return self.masses.get(FOCAL_NOT_H, 0.0)

    @property
    def mass_theta(self) -> float:
        """Evidential mass assigned to unresolved uncertainty Θ = {H, ¬H}."""
        return self.masses.get(FOCAL_THETA, 0.0)

    @classmethod
    def vacuous(cls) -> "MassFunction":
        """Vacuous mass function: total uncertainty m(Θ) = 1.0."""
        return cls({FOCAL_THETA: 1.0})

    def combine(self, other: "MassFunction") -> Tuple["MassFunction", float]:
        """
        Combine this mass function with another using classical Dempster's rule of combination.
        
        Returns:
            Tuple of (combined_mass_function, step_conflict_K)
        """
        intersection_masses: Dict[FrozenSet[str], float] = defaultdict(float)
        conflict_k = 0.0

        for a, m_a in self.masses.items():
            for b, m_b in other.masses.items():
                product = m_a * m_b
                inter = a.intersection(b)
                if not inter:
                    conflict_k += product
                else:
                    intersection_masses[inter] += product

        # Total conflict check
        if conflict_k >= 1.0 - 1e-9:
            return MassFunction.vacuous(), 1.0

        normalization = 1.0 - conflict_k
        normalized_masses = {
            focal: mass / normalization
            for focal, mass in intersection_masses.items()
        }

        return MassFunction(normalized_masses), conflict_k


class DempsterShaferStrategy(ConfidenceFusionStrategy):
    """
    Dempster-Shafer Evidence Theory fusion strategy for ECDAT.
    
    Implements:
    - Intra-source aggregation using the Maximum-Support Principle
    - Shafer reliability discounting
    - Classical Dempster combination across distinct source categories
    - Explicit conflict detection and conservative demotion
    - Belief(H) as the evidence-based confidence score
    """

    @property
    def strategy_name(self) -> str:
        return "DempsterShafer"

    def assess(
        self,
        evidence_result: EvidenceResult,
        config: Optional[ConfidenceConfig] = None,
    ) -> InternalConfidenceAssessment:
        """
        Evaluate confidence for an EvidenceResult using Dempster-Shafer evidence theory.
        """
        cfg = config or ConfidenceConfig.default()

        if not evidence_result.evidence_items:
            # Vacuous evidence case
            return InternalConfidenceAssessment(
                finding_id=evidence_result.finding_id,
                confidence_score=0.0,
                belief=0.0,
                plausibility=1.0,
                uncertainty=1.0,
                conflict=0.0,
                conflicted=False,
                classification=classify_score(0.0, conflicted=False, config=cfg),
                supporting_evidence=(),
                explanation=generate_explanation(
                    finding_id=evidence_result.finding_id,
                    sources=(),
                    belief=0.0,
                    plausibility=1.0,
                    uncertainty=1.0,
                    conflict=0.0,
                    conflicted=False,
                    classification=classify_score(0.0, conflicted=False, config=cfg),
                ),
                strategy_name=self.strategy_name,
            )

        # 1. Group evidence items by source category
        items_by_source: Dict[str, List[EvidenceItem]] = defaultdict(list)
        for item in evidence_result.evidence_items:
            items_by_source[item.source.upper()].append(item)

        distinct_sources = tuple(sorted(items_by_source.keys()))

        # 2. Intra-Source Aggregation & Reliability Discounting for each source category
        source_masses: List[MassFunction] = []
        for src, items in items_by_source.items():
            discounted_bba = self._aggregate_and_discount_source(src, items, cfg)
            source_masses.append(discounted_bba)

        # 3. Cross-Source Dempster Combination
        combined_mass, total_conflict = self._combine_sources(source_masses)

        # 4. Calculate evidential quantities
        belief = combined_mass.mass_h
        plausibility = combined_mass.mass_h + combined_mass.mass_theta
        uncertainty = combined_mass.mass_theta

        # Invariant safety clamping
        belief = max(0.0, min(1.0, belief))
        plausibility = max(belief, min(1.0, plausibility))
        uncertainty = max(0.0, min(1.0, uncertainty))
        total_conflict = max(0.0, min(1.0, total_conflict))

        conflicted = total_conflict >= cfg.high_conflict_threshold

        # 5. Final confidence score equals Belief(H)
        confidence_score = belief

        # 6. Qualitative Classification
        classification = classify_score(
            score=confidence_score,
            conflicted=conflicted,
            config=cfg,
        )

        # 7. Deterministic Explanation
        explanation = generate_explanation(
            finding_id=evidence_result.finding_id,
            sources=distinct_sources,
            belief=belief,
            plausibility=plausibility,
            uncertainty=uncertainty,
            conflict=total_conflict,
            conflicted=conflicted,
            classification=classification,
        )

        return InternalConfidenceAssessment(
            finding_id=evidence_result.finding_id,
            confidence_score=confidence_score,
            belief=belief,
            plausibility=plausibility,
            uncertainty=uncertainty,
            conflict=total_conflict,
            conflicted=conflicted,
            classification=classification,
            supporting_evidence=distinct_sources,
            explanation=explanation,
            strategy_name=self.strategy_name,
        )

    def _aggregate_and_discount_source(
        self,
        source: str,
        items: List[EvidenceItem],
        config: ConfidenceConfig,
    ) -> MassFunction:
        """
        Aggregate multiple observations from the same source using the Maximum-Support Principle,
        then apply Shafer reliability discounting.
        """
        # Max-Support Rule: take the strongest observation within this source
        max_weight = max(config.get_strength_weight(item.strength) for item in items)
        
        # Raw BBA before discounting
        m_h = max_weight
        m_not_h = 0.0
        m_theta = 1.0 - m_h

        # Shafer Reliability Discounting
        r = config.get_source_reliability(source)
        m_disc_h = r * m_h
        m_disc_not_h = r * m_not_h
        m_disc_theta = (1.0 - r) + (r * m_theta)

        masses = {
            FOCAL_H: m_disc_h,
            FOCAL_THETA: m_disc_theta,
        }
        if m_disc_not_h > 1e-9:
            masses[FOCAL_NOT_H] = m_disc_not_h

        return MassFunction(masses)

    def _combine_sources(self, source_masses: List[MassFunction]) -> Tuple[MassFunction, float]:
        """
        Combine a sequence of discounted source mass functions using classical Dempster combination.
        Tracks cumulative conflict: K_total = 1 - prod(1 - K_step).
        """
        if not source_masses:
            return MassFunction.vacuous(), 0.0

        current_mass = source_masses[0]
        cumulative_non_conflict = 1.0

        for next_mass in source_masses[1:]:
            current_mass, step_k = current_mass.combine(next_mass)
            cumulative_non_conflict *= (1.0 - step_k)

        total_conflict = 1.0 - cumulative_non_conflict
        return current_mass, total_conflict

