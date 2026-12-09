"""
Input-validation, determinism and polarity-limitation tests for the
Dempster-Shafer confidence engine.

``MassFunction`` validation (proposal P3b) rejects, with ValueError:
- NaN and infinite masses (previously ``{H: nan}`` was silently coerced to
  ``m(H) = 1.0``, i.e. full belief);
- Boolean or non-numeric masses (previously ``True`` was accepted as 1.0);
- masses outside [0, 1];
- positive mass on the empty set;
- focal elements that are not frozensets or that contain labels outside the
  frame of discernment Θ = {H, NOT_H}.

Built-in evidence collectors produce supporting evidence only. The tests in
the last section pin that limitation down explicitly so a future change that
introduces contradictory evidence has to update them deliberately.
"""

import itertools
import math
from pathlib import Path

import pytest

from analysis.intelligence.confidence.configuration import ConfidenceConfig
from analysis.intelligence.confidence.pipeline import ConfidencePipeline
from analysis.intelligence.confidence.strategies.dempster_shafer import (
    EMPTY_SET,
    FOCAL_H,
    FOCAL_NOT_H,
    FOCAL_THETA,
    DempsterShaferStrategy,
    MassFunction,
)
from analysis.intelligence.contracts.evidence_contract import (
    ALLOWED_EVIDENCE_SOURCES,
    EvidenceItem,
    EvidenceResult,
)
from analysis.intelligence.evidence.evidence_pipeline import EvidencePipeline

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONFIGURATION_MISMATCH = PROJECT_ROOT / "demo_scenarios" / "configuration_mismatch"
DEMO_REPOSITORY = PROJECT_ROOT / "demo_repository"

NAN = float("nan")
INF = float("inf")


def _assert_masses_close(left: MassFunction, right: MassFunction, tol: float = 1e-12) -> None:
    keys = set(left.masses) | set(right.masses)
    for key in keys:
        assert math.isclose(left.masses.get(key, 0.0), right.masses.get(key, 0.0), abs_tol=tol), key


def _item(source: str, strength: str, location: str) -> EvidenceItem:
    return EvidenceItem(
        source=source,
        type="TEST_OBSERVATION",
        description=f"{source} {strength} observation at {location}",
        location=location,
        strength=strength,
    )


# ---------------------------------------------------------------------------
# 1. Probability-range and type validation
# ---------------------------------------------------------------------------

class TestMassRangeValidation:

    @pytest.mark.parametrize("masses", [
        {FOCAL_H: -0.1, FOCAL_THETA: 1.1},
        {FOCAL_H: 1.5},
        {FOCAL_H: 0.5, FOCAL_NOT_H: -0.5, FOCAL_THETA: 1.0},
    ], ids=["negative-and-over-one", "over-one", "negative-not-h"])
    def test_out_of_range_mass_is_rejected(self, masses):
        with pytest.raises(ValueError):
            MassFunction(masses)

    @pytest.mark.parametrize("masses", [
        {FOCAL_H: 0.5},
        {FOCAL_H: 0.5, FOCAL_THETA: 0.6},
        {},
    ], ids=["sum-below-one", "sum-above-one", "empty-mapping"])
    def test_masses_not_summing_to_one_are_rejected(self, masses):
        with pytest.raises(ValueError):
            MassFunction(masses)

    @pytest.mark.parametrize("masses", [
        {FOCAL_H: True},
        {FOCAL_H: False, FOCAL_THETA: 1.0},
        {FOCAL_H: True, FOCAL_THETA: False},
    ], ids=["true-as-one", "false-as-zero", "true-and-false"])
    def test_boolean_mass_is_rejected(self, masses):
        with pytest.raises(ValueError, match="real number"):
            MassFunction(masses)

    @pytest.mark.parametrize("bad", ["0.5", None, [0.5], complex(0.5, 0)],
                             ids=["string", "none", "list", "complex"])
    def test_non_numeric_mass_is_rejected(self, bad):
        with pytest.raises(ValueError, match="real number"):
            MassFunction({FOCAL_H: bad, FOCAL_THETA: 0.5})

    def test_integer_masses_remain_valid(self):
        mf = MassFunction({FOCAL_H: 1, FOCAL_THETA: 0})
        assert mf.masses == {FOCAL_H: 1.0}

    def test_tiny_float_error_is_tolerated_and_renormalized(self):
        mf = MassFunction({FOCAL_H: 0.7 + 5e-5, FOCAL_THETA: 0.3})
        assert math.isclose(sum(mf.masses.values()), 1.0, abs_tol=1e-12)

    def test_zero_mass_entries_are_dropped(self):
        mf = MassFunction({FOCAL_H: 1.0, FOCAL_NOT_H: 0.0, FOCAL_THETA: 0.0})
        assert mf.masses == {FOCAL_H: 1.0}

    def test_valid_bba_properties(self):
        mf = MassFunction({FOCAL_H: 0.6, FOCAL_NOT_H: 0.1, FOCAL_THETA: 0.3})
        assert math.isclose(mf.mass_h, 0.6)
        assert math.isclose(mf.mass_not_h, 0.1)
        assert math.isclose(mf.mass_theta, 0.3)


# ---------------------------------------------------------------------------
# 2. Non-finite masses
# ---------------------------------------------------------------------------

class TestNonFiniteMasses:

    @pytest.mark.parametrize("masses", [
        {FOCAL_H: INF},
        {FOCAL_H: -INF, FOCAL_THETA: 1.0},
        {FOCAL_H: INF, FOCAL_THETA: -INF},
    ], ids=["+inf", "-inf", "+inf-and-inf"])
    def test_infinity_is_rejected(self, masses):
        with pytest.raises(ValueError, match="finite"):
            MassFunction(masses)

    @pytest.mark.parametrize("masses", [
        {FOCAL_H: NAN},
        {FOCAL_THETA: NAN},
        {FOCAL_NOT_H: NAN, FOCAL_H: 0.0},
        {FOCAL_H: NAN, FOCAL_THETA: 1.0},
    ], ids=["nan-on-H", "nan-on-theta", "nan-on-not-H", "nan-with-valid-mass"])
    def test_nan_mass_is_rejected(self, masses):
        # Previously {H: nan} was coerced to m(H) = 1.0 (full belief).
        with pytest.raises(ValueError, match="finite"):
            MassFunction(masses)


# ---------------------------------------------------------------------------
# 3. Focal elements and the empty set
# ---------------------------------------------------------------------------

class TestFocalElements:

    @pytest.mark.parametrize("masses", [
        {frozenset({"X"}): 1.0},
        {frozenset({"H", "X"}): 0.5, FOCAL_H: 0.5},
        {frozenset({"h"}): 1.0},
        {"H": 1.0},
        {("H",): 1.0},
        {frozenset({1}): 1.0},
    ], ids=["unknown-label", "superset-of-frame", "wrong-case", "string-key",
            "tuple-key", "non-string-label"])
    def test_focal_element_outside_frame_is_rejected(self, masses):
        with pytest.raises(ValueError, match="Focal element"):
            MassFunction(masses)

    def test_unknown_focal_element_with_zero_mass_is_still_rejected(self):
        with pytest.raises(ValueError, match="Focal element"):
            MassFunction({frozenset({"X"}): 0.0, FOCAL_H: 1.0})

    @pytest.mark.parametrize("masses", [
        {EMPTY_SET: 0.5, FOCAL_H: 0.5},
        {EMPTY_SET: 1.0},
    ], ids=["partial", "all-mass"])
    def test_positive_mass_on_empty_set_is_rejected(self, masses):
        # Under Dempster's (closed-world) rule a BBA must give m(∅) = 0.
        with pytest.raises(ValueError, match="empty set"):
            MassFunction(masses)

    def test_all_valid_focal_elements_are_accepted(self):
        mf = MassFunction({FOCAL_H: 0.2, FOCAL_NOT_H: 0.3, FOCAL_THETA: 0.5})
        assert set(mf.masses) == {FOCAL_H, FOCAL_NOT_H, FOCAL_THETA}

    def test_zero_mass_on_empty_set_is_dropped(self):
        mf = MassFunction({EMPTY_SET: 0.0, FOCAL_H: 1.0})
        assert EMPTY_SET not in mf.masses
        assert mf.mass_h == 1.0

    @pytest.mark.parametrize("a,b", [
        ({FOCAL_H: 0.6, FOCAL_THETA: 0.4}, {FOCAL_NOT_H: 0.7, FOCAL_THETA: 0.3}),
        ({FOCAL_H: 1.0}, {FOCAL_NOT_H: 0.5, FOCAL_THETA: 0.5}),
        ({FOCAL_H: 0.2, FOCAL_NOT_H: 0.3, FOCAL_THETA: 0.5},
         {FOCAL_H: 0.4, FOCAL_NOT_H: 0.4, FOCAL_THETA: 0.2}),
    ])
    def test_combination_never_assigns_mass_to_empty_set(self, a, b):
        combined, k = MassFunction(a).combine(MassFunction(b))
        assert EMPTY_SET not in combined.masses
        assert 0.0 <= k <= 1.0
        assert math.isclose(sum(combined.masses.values()), 1.0, abs_tol=1e-9)

    def test_total_conflict_returns_vacuous_mass_and_k_of_one(self):
        combined, k = MassFunction({FOCAL_H: 1.0}).combine(MassFunction({FOCAL_NOT_H: 1.0}))
        assert k == 1.0
        assert combined.masses == {FOCAL_THETA: 1.0}

    def test_conflict_matches_hand_calculation(self):
        # K = m1(H) * m2(NOT_H) = 0.6 * 0.7 = 0.42
        _, k = MassFunction({FOCAL_H: 0.6, FOCAL_THETA: 0.4}).combine(
            MassFunction({FOCAL_NOT_H: 0.7, FOCAL_THETA: 0.3})
        )
        assert math.isclose(k, 0.42, abs_tol=1e-12)


# ---------------------------------------------------------------------------
# 4. Input-order determinism
# ---------------------------------------------------------------------------

BBAS = [
    {FOCAL_H: 0.6, FOCAL_THETA: 0.4},
    {FOCAL_NOT_H: 0.3, FOCAL_THETA: 0.7},
    {FOCAL_H: 0.2, FOCAL_NOT_H: 0.1, FOCAL_THETA: 0.7},
]


class TestInputOrderDeterminism:

    def test_mass_dict_insertion_order_is_irrelevant(self):
        forward = MassFunction({FOCAL_H: 0.5, FOCAL_NOT_H: 0.2, FOCAL_THETA: 0.3})
        reverse = MassFunction({FOCAL_THETA: 0.3, FOCAL_NOT_H: 0.2, FOCAL_H: 0.5})
        _assert_masses_close(forward, reverse, tol=0.0)

    @pytest.mark.parametrize("a,b", list(itertools.combinations(BBAS, 2)))
    def test_combination_is_commutative(self, a, b):
        ab, k_ab = MassFunction(a).combine(MassFunction(b))
        ba, k_ba = MassFunction(b).combine(MassFunction(a))
        _assert_masses_close(ab, ba)
        assert math.isclose(k_ab, k_ba, abs_tol=1e-12)

    def test_three_way_combination_is_order_independent(self):
        results = []
        for order in itertools.permutations(BBAS):
            current = MassFunction(order[0])
            for nxt in order[1:]:
                current, _ = current.combine(MassFunction(nxt))
            results.append(current)
        for other in results[1:]:
            _assert_masses_close(results[0], other)

    def test_strategy_output_is_independent_of_evidence_item_order(self):
        items = [
            _item("SOURCE_CODE", "STRONG", "app.py:10"),
            _item("SOURCE_CODE", "WEAK", "app.py:20"),
            _item("CONFIGURATION", "MEDIUM", "config/app.conf:3"),
            _item("DEPENDENCY", "WEAK", "requirements.txt:1"),
        ]
        strategy = DempsterShaferStrategy()
        baseline = None
        for order in itertools.permutations(items):
            result = strategy.assess(EvidenceResult(finding_id="crypto_order", evidence_items=order))
            snapshot = result.to_dict()
            if baseline is None:
                baseline = snapshot
                continue
            for key in ("belief", "plausibility", "uncertainty", "conflict", "confidence_score"):
                assert math.isclose(snapshot[key], baseline[key], abs_tol=1e-12), key
            for key in ("classification", "conflicted", "supporting_evidence", "explanation"):
                assert snapshot[key] == baseline[key], key

    def test_pipeline_output_is_identical_across_repeated_runs(self):
        evidence = EvidencePipeline().collect_for_repository(DEMO_REPOSITORY)
        first = ConfidencePipeline().process_evidence_results(evidence)
        second = ConfidencePipeline().process_evidence_results(evidence)
        assert {k: v.to_dict() for k, v in first.items()} == {k: v.to_dict() for k, v in second.items()}


# ---------------------------------------------------------------------------
# 5. Built-in evidence polarity limitation (current behaviour)
# ---------------------------------------------------------------------------

class TestBuiltInEvidencePolarityLimitation:
    """
    Built-in collectors can only produce supporting evidence:
    EvidenceItem has no polarity field, and the Dempster-Shafer strategy
    always builds a BBA with m(NOT_H) = 0. Contradiction is therefore
    exercised only at the MassFunction level (tests/test_confidence.py).
    If contradictory evidence is introduced, update these tests on purpose.
    """

    def test_evidence_item_has_no_polarity_field(self):
        fields = set(EvidenceItem.__dataclass_fields__)
        assert fields == {"source", "type", "description", "location", "strength"}

    @pytest.mark.parametrize("source", sorted(ALLOWED_EVIDENCE_SOURCES))
    @pytest.mark.parametrize("strength", ["STRONG", "MEDIUM", "WEAK", "UNRECOGNISED"])
    def test_per_source_bba_never_assigns_mass_to_not_h(self, source, strength):
        bba = DempsterShaferStrategy()._aggregate_and_discount_source(
            source, [_item(source, strength, "x:1")], ConfidenceConfig.default()
        )
        assert bba.mass_not_h == 0.0
        assert math.isclose(bba.mass_h + bba.mass_theta, 1.0, abs_tol=1e-9)

    @pytest.mark.parametrize("repository", [DEMO_REPOSITORY, CONFIGURATION_MISMATCH],
                             ids=["demo_repository", "configuration_mismatch"])
    def test_normal_scan_never_produces_conflict(self, repository):
        evidence = EvidencePipeline().collect_for_repository(repository)
        assert evidence, "expected at least one finding"
        pipeline = ConfidencePipeline()
        for evidence_result in evidence.values():
            assessment = pipeline.assess_finding_internal(evidence_result)
            assert assessment.conflict == 0.0
            assert assessment.conflicted is False
            # No mass on NOT_H, so Pl(H) = 1 (up to floating-point rounding).
            assert math.isclose(assessment.plausibility, 1.0, abs_tol=1e-9)

    def test_configuration_mismatch_scenario_is_not_detected_as_conflict(self):
        """
        Source code uses ECDSA while configuration declares RSA2048. A reader
        might expect conflict here; with supporting-only collectors the ECDSA
        finding simply lacks configuration support (Unknown != False).
        """
        evidence = EvidencePipeline().collect_for_repository(CONFIGURATION_MISMATCH)
        ecdsa = [r for r in evidence.values()
                 if any("ECDSA" in i.description for i in r.evidence_items)]
        assert len(ecdsa) == 1
        assessment = ConfidencePipeline().assess_finding_internal(ecdsa[0])
        assert {i.source for i in ecdsa[0].evidence_items} == {"SOURCE_CODE"}
        assert assessment.conflict == 0.0
        assert assessment.classification == "PROBABLE"
