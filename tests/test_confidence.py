"""
Comprehensive Test Suite for ECDAT Step 3: Confidence Engine.

Verifies:
1.  Empty evidence result (vacuous belief, score 0.0, UNKNOWN).
2.  Single strong source evidence (SOURCE ONLY TEST).
3.  Single medium source evidence.
4.  Single weak source evidence.
5.  Dependency only evidence (DEPENDENCY ONLY TEST: 0.075, UNKNOWN).
6.  Configuration only evidence (0.455, POSSIBLE).
7.  Certificate only evidence (0.7225, PROBABLE).
8.  Runtime only evidence (0.8075, CONFIRMED).
9.  Source plus configuration (SOURCE PLUS CONFIGURATION TEST: 0.8719, CONFIRMED).
10. Source plus dependency combination (0.7826, PROBABLE).
11. Multiple source categories (Source + Config + Dependency: 0.8815, CONFIRMED).
12. Important duplication test: 1 observation vs 4 observations from same source (Max-Support Principle).
13. Multiple observations of mixed strengths within one source category.
14. Single contradictory evidence (mass on NOT_H).
15. Supporting plus contradictory evidence conflict (CONFLICT TEST: K = 0.56, demotion).
16. Multiple contradictory sources sequential combination.
17. Total conflict handling (TOTAL CONFLICT: K = 1.0, division-by-zero protection).
18. Near total conflict handling (K = 0.998, numerical stability).
19. Zero reliability discounting (r = 0.0 -> vacuous uncertainty).
20. Full reliability discounting (r = 1.0 -> no discount).
21. Zero strength weight (w = 0.0 -> vacuous).
22. Missing configuration does not imply falsehood (absence is not negation).
23. Missing runtime does not imply falsehood.
24. Mathematical invariants across diverse BBA combinations.
25. Classification boundary: CONFIRMED (0.80 vs 0.7999).
26. Classification boundary: PROBABLE (0.60 vs 0.5999).
27. Classification boundary: POSSIBLE (0.30 vs 0.2999).
28. Classification boundary: UNKNOWN (0.0 to 0.2999).
29. Conservative conflict demotion across all tiers.
30. Deterministic output reproducibility.
31. Deterministic explanation generation.
32. Conflict explanation text generation (high, minor, none).
33. Configuration changes alter results predictably.
34. Strategy replacement (DIP compliance via mock strategy).
35. InternalConfidenceAssessment adapter roundtrip and JSON serialization.
36. Demo repository evaluation (Cases A-D CONFIRMED, Case E PROBABLE).
"""

import json
from pathlib import Path
import sys
import unittest

# Ensure project root is on sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from analysis.intelligence.contracts.evidence_contract import (
    ConfidenceClassification,
    ConfidenceResult,
    EvidenceItem,
    EvidenceResult,
    EvidenceSource,
)
from analysis.intelligence.confidence.base import ConfidenceFusionStrategy
from analysis.intelligence.confidence.classification import classify_score
from analysis.intelligence.confidence.configuration import ConfidenceConfig
from analysis.intelligence.confidence.explanation import generate_explanation
from analysis.intelligence.confidence.models import (
    EvidencePolarity,
    InternalConfidenceAssessment,
)
from analysis.intelligence.confidence.pipeline import ConfidencePipeline
from analysis.intelligence.confidence.strategies.dempster_shafer import (
    DempsterShaferStrategy,
    EMPTY_SET,
    FOCAL_H,
    FOCAL_NOT_H,
    FOCAL_THETA,
    MassFunction,
)


class TestConfidenceEngine(unittest.TestCase):
    """Extensive unit and integration tests for the ECDAT Confidence Engine."""

    @classmethod
    def setUpClass(cls):
        cls.demo_repo_path = PROJECT_ROOT / "demo_repository"
        assert cls.demo_repo_path.exists(), f"Demo repository not found at {cls.demo_repo_path}"
        cls.config = ConfidenceConfig.default()
        cls.strategy = DempsterShaferStrategy()
        cls.pipeline = ConfidencePipeline(strategy=cls.strategy, config=cls.config)

    # -------------------------------------------------------------------------
    # Test 1: Empty Evidence Result
    # -------------------------------------------------------------------------
    def test_01_empty_evidence_result(self):
        """Empty evidence must evaluate to vacuous belief (score 0.0, UNKNOWN)."""
        empty_ev = EvidenceResult(
            finding_id="empty-finding-001",
            evidence_items=(),
        )
        assessment = self.strategy.assess(empty_ev, self.config)

        self.assertEqual(assessment.finding_id, "empty-finding-001")
        self.assertEqual(assessment.confidence_score, 0.0)
        self.assertEqual(assessment.belief, 0.0)
        self.assertEqual(assessment.plausibility, 1.0)
        self.assertEqual(assessment.uncertainty, 1.0)
        self.assertEqual(assessment.conflict, 0.0)
        self.assertFalse(assessment.conflicted)
        self.assertEqual(assessment.classification, ConfidenceClassification.UNKNOWN.value)
        self.assertEqual(assessment.supporting_evidence, ())
        self.assertIn("No empirical evidence items were provided", assessment.explanation)

        pub_result = assessment.to_confidence_result()
        self.assertIsInstance(pub_result, ConfidenceResult)
        self.assertEqual(pub_result.confidence_score, 0.0)
        self.assertEqual(pub_result.classification, ConfidenceClassification.UNKNOWN.value)

    # -------------------------------------------------------------------------
    # Test 2: Source Only Strong (SOURCE ONLY TEST)
    # -------------------------------------------------------------------------
    def test_02_source_only_strong(self):
        """
        Verify Source Only with STRONG evidence:
        STRONG = 0.85, SOURCE_CODE reliability = 0.90
        Discounted mass: m_disc(H) = 0.90 * 0.85 = 0.765
        Discounted uncertainty: m_disc(Theta) = 0.10 + 0.90 * 0.15 = 0.235
        Belief = 0.765, Plausibility = 1.0, Uncertainty = 0.235
        Classification: PROBABLE (0.765 in [0.60, 0.80))
        """
        item = EvidenceItem(
            source=EvidenceSource.SOURCE_CODE.value,
            type="STATIC_CODE",
            description="Direct static source code analysis identified RSA signing",
            location="auth/auth.py:29",
            strength="STRONG",
        )
        ev_result = EvidenceResult(finding_id="find-source-strong", evidence_items=(item,))
        assessment = self.strategy.assess(ev_result, self.config)

        self.assertAlmostEqual(assessment.belief, 0.765, places=5)
        self.assertAlmostEqual(assessment.plausibility, 1.0, places=5)
        self.assertAlmostEqual(assessment.uncertainty, 0.235, places=5)
        self.assertAlmostEqual(assessment.conflict, 0.0, places=5)
        self.assertAlmostEqual(assessment.confidence_score, 0.765, places=5)
        self.assertEqual(assessment.classification, ConfidenceClassification.PROBABLE.value)

    # -------------------------------------------------------------------------
    # Test 3: Source Only Medium
    # -------------------------------------------------------------------------
    def test_03_source_only_medium(self):
        """
        Verify Source Only with MEDIUM evidence:
        MEDIUM = 0.65, SOURCE_CODE reliability = 0.90
        m_disc(H) = 0.90 * 0.65 = 0.585
        Classification: POSSIBLE (0.585 in [0.30, 0.60))
        """
        item = EvidenceItem(
            source=EvidenceSource.SOURCE_CODE.value,
            type="STATIC_CODE",
            description="Source match with moderate certainty",
            location="src/crypto.py:10",
            strength="MEDIUM",
        )
        ev_result = EvidenceResult(finding_id="find-source-medium", evidence_items=(item,))
        assessment = self.strategy.assess(ev_result, self.config)

        self.assertAlmostEqual(assessment.belief, 0.585, places=5)
        self.assertAlmostEqual(assessment.uncertainty, 0.415, places=5)
        self.assertEqual(assessment.classification, ConfidenceClassification.POSSIBLE.value)

    # -------------------------------------------------------------------------
    # Test 4: Source Only Weak
    # -------------------------------------------------------------------------
    def test_04_source_only_weak(self):
        """
        Verify Source Only with WEAK evidence:
        WEAK = 0.25, SOURCE_CODE reliability = 0.90
        m_disc(H) = 0.90 * 0.25 = 0.225
        Classification: UNKNOWN (< 0.30)
        """
        item = EvidenceItem(
            source=EvidenceSource.SOURCE_CODE.value,
            type="STATIC_CODE",
            description="Source match with weak heuristic",
            location="src/crypto.py:20",
            strength="WEAK",
        )
        ev_result = EvidenceResult(finding_id="find-source-weak", evidence_items=(item,))
        assessment = self.strategy.assess(ev_result, self.config)

        self.assertAlmostEqual(assessment.belief, 0.225, places=5)
        self.assertAlmostEqual(assessment.uncertainty, 0.775, places=5)
        self.assertEqual(assessment.classification, ConfidenceClassification.UNKNOWN.value)

    # -------------------------------------------------------------------------
    # Test 5: Dependency Only (DEPENDENCY ONLY TEST)
    # -------------------------------------------------------------------------
    def test_05_dependency_only(self):
        """
        Verify DEPENDENCY only produces weak confidence:
        WEAK = 0.25, DEPENDENCY reliability = 0.30
        Expected belief: 0.30 * 0.25 = 0.075
        Plausibility: 1.0, Uncertainty: 0.925
        Classification: UNKNOWN (< 0.30)
        """
        item = EvidenceItem(
            source=EvidenceSource.DEPENDENCY.value,
            type="DEPENDENCY_REFERENCE",
            description="Project declares dependency cryptography>=41.0.0",
            location="requirements.txt:1",
            strength="WEAK",
        )
        ev_result = EvidenceResult(finding_id="find-dep-only", evidence_items=(item,))
        assessment = self.strategy.assess(ev_result, self.config)

        self.assertAlmostEqual(assessment.belief, 0.075, places=5)
        self.assertAlmostEqual(assessment.plausibility, 1.0, places=5)
        self.assertAlmostEqual(assessment.uncertainty, 0.925, places=5)
        self.assertAlmostEqual(assessment.confidence_score, 0.075, places=5)
        self.assertEqual(assessment.classification, ConfidenceClassification.UNKNOWN.value)

    # -------------------------------------------------------------------------
    # Test 6: Configuration Only
    # -------------------------------------------------------------------------
    def test_06_configuration_only(self):
        """
        Verify CONFIGURATION only evidence:
        MEDIUM = 0.65, CONFIGURATION reliability = 0.70
        Expected belief: 0.70 * 0.65 = 0.455
        Classification: POSSIBLE (0.455 in [0.30, 0.60))
        """
        item = EvidenceItem(
            source=EvidenceSource.CONFIGURATION.value,
            type="CONFIG_SETTING",
            description="Observed setting cipher = AES-256",
            location="config/security.conf:5",
            strength="MEDIUM",
        )
        ev_result = EvidenceResult(finding_id="find-cfg-only", evidence_items=(item,))
        assessment = self.strategy.assess(ev_result, self.config)

        self.assertAlmostEqual(assessment.belief, 0.455, places=5)
        self.assertAlmostEqual(assessment.uncertainty, 0.545, places=5)
        self.assertEqual(assessment.classification, ConfidenceClassification.POSSIBLE.value)

    # -------------------------------------------------------------------------
    # Test 7: Certificate Only
    # -------------------------------------------------------------------------
    def test_07_certificate_only(self):
        """
        Verify CERTIFICATE only evidence:
        STRONG = 0.85, CERTIFICATE reliability = 0.85
        Expected belief: 0.85 * 0.85 = 0.7225
        Classification: PROBABLE (0.7225 in [0.60, 0.80))
        """
        item = EvidenceItem(
            source=EvidenceSource.CERTIFICATE.value,
            type="CERTIFICATE_PROPERTY",
            description="Certificate signature algorithm sha256WithRSAEncryption",
            location="certs/server.crt",
            strength="STRONG",
        )
        ev_result = EvidenceResult(finding_id="find-cert-only", evidence_items=(item,))
        assessment = self.strategy.assess(ev_result, self.config)

        self.assertAlmostEqual(assessment.belief, 0.7225, places=5)
        self.assertEqual(assessment.classification, ConfidenceClassification.PROBABLE.value)

    # -------------------------------------------------------------------------
    # Test 8: Runtime Only
    # -------------------------------------------------------------------------
    def test_08_runtime_only(self):
        """
        Verify RUNTIME only evidence:
        STRONG = 0.85, RUNTIME reliability = 0.95
        Expected belief: 0.95 * 0.85 = 0.8075
        Classification: CONFIRMED (0.8075 >= 0.80)
        """
        item = EvidenceItem(
            source=EvidenceSource.RUNTIME.value,
            type="RUNTIME_OBSERVATION",
            description="Active TLS handshake observed TLS_AES_256_GCM_SHA384",
            location="sensor:443",
            strength="STRONG",
        )
        ev_result = EvidenceResult(finding_id="find-runtime-only", evidence_items=(item,))
        assessment = self.strategy.assess(ev_result, self.config)

        self.assertAlmostEqual(assessment.belief, 0.8075, places=5)
        self.assertEqual(assessment.classification, ConfidenceClassification.CONFIRMED.value)

    # -------------------------------------------------------------------------
    # Test 9: Source Plus Configuration Hand Calculated (SOURCE PLUS CONFIG TEST)
    # -------------------------------------------------------------------------
    def test_09_source_plus_configuration_hand_calculated(self):
        """
        Verify Source Plus Configuration hand calculated non-conflicting case:
        Source: STRONG (0.85), r=0.90 -> m1(H)=0.765, m1(Theta)=0.235
        Config: MEDIUM (0.65), r=0.70 -> m2(H)=0.455, m2(Theta)=0.545
        Combination (K=0.0):
        m12(H) = (0.765 * 0.455) + (0.765 * 0.545) + (0.235 * 0.455)
               = 0.348075 + 0.416925 + 0.106925 = 0.871925
        m12(Theta) = 0.235 * 0.545 = 0.128075
        Belief = 0.871925, Plausibility = 1.0, Uncertainty = 0.128075
        Classification: CONFIRMED (>= 0.80)
        """
        item_source = EvidenceItem(
            source=EvidenceSource.SOURCE_CODE.value,
            type="STATIC_CODE",
            description="Source analysis match",
            location="src/crypto.py:42",
            strength="STRONG",
        )
        item_config = EvidenceItem(
            source=EvidenceSource.CONFIGURATION.value,
            type="CONFIG_SETTING",
            description="Configuration setting observed",
            location="config/app.conf:15",
            strength="MEDIUM",
        )
        ev_result = EvidenceResult(finding_id="find-src-cfg", evidence_items=(item_source, item_config))
        assessment = self.strategy.assess(ev_result, self.config)

        self.assertAlmostEqual(assessment.belief, 0.871925, places=5)
        self.assertAlmostEqual(assessment.plausibility, 1.0, places=5)
        self.assertAlmostEqual(assessment.uncertainty, 0.128075, places=5)
        self.assertAlmostEqual(assessment.conflict, 0.0, places=5)
        self.assertAlmostEqual(assessment.confidence_score, 0.871925, places=5)
        self.assertEqual(assessment.classification, ConfidenceClassification.CONFIRMED.value)

    # -------------------------------------------------------------------------
    # Test 10: Source Plus Dependency Combination
    # -------------------------------------------------------------------------
    def test_10_source_plus_dependency(self):
        """
        Verify Source Plus Dependency combination (Case E pattern):
        m1(H) = 0.765, m1(Theta) = 0.235
        m2(H) = 0.075, m2(Theta) = 0.925
        m12(H) = (0.765*0.075) + (0.765*0.925) + (0.235*0.075) = 0.782625
        m12(Theta) = 0.235 * 0.925 = 0.217375
        Score: 0.7826, Classification: PROBABLE
        """
        item_source = EvidenceItem(
            source=EvidenceSource.SOURCE_CODE.value,
            type="STATIC_CODE",
            description="TripleDES static call",
            location="legacy/legacy.py:40",
            strength="STRONG",
        )
        item_dep = EvidenceItem(
            source=EvidenceSource.DEPENDENCY.value,
            type="DEPENDENCY_REFERENCE",
            description="pycryptodome dependency",
            location="requirements.txt:2",
            strength="WEAK",
        )
        ev_result = EvidenceResult(finding_id="find-src-dep", evidence_items=(item_source, item_dep))
        assessment = self.strategy.assess(ev_result, self.config)

        self.assertAlmostEqual(assessment.belief, 0.782625, places=5)
        self.assertAlmostEqual(assessment.uncertainty, 0.217375, places=5)
        self.assertEqual(assessment.classification, ConfidenceClassification.PROBABLE.value)

    # -------------------------------------------------------------------------
    # Test 11: Multiple Source Categories (Three Sources)
    # -------------------------------------------------------------------------
    def test_11_multiple_source_categories_three_sources(self):
        """
        Combine Source (0.765) + Config (0.455) + Dependency (0.075):
        m12(H) = 0.871925, m12(Theta) = 0.128075
        m123(H) = (0.871925 * 0.075) + (0.871925 * 0.925) + (0.128075 * 0.075) = 0.881531
        m123(Theta) = 0.128075 * 0.925 = 0.118469
        Score = 0.8815, Classification = CONFIRMED
        """
        items = (
            EvidenceItem("SOURCE_CODE", "STATIC_CODE", "Direct call", "app.py:1", "STRONG"),
            EvidenceItem("CONFIGURATION", "CONFIG_SETTING", "Config line", "app.conf:1", "MEDIUM"),
            EvidenceItem("DEPENDENCY", "DEPENDENCY_REFERENCE", "Lib present", "reqs.txt:1", "WEAK"),
        )
        ev_result = EvidenceResult(finding_id="find-3-sources", evidence_items=items)
        assessment = self.strategy.assess(ev_result, self.config)

        self.assertAlmostEqual(assessment.belief, 0.881531, places=5)
        self.assertAlmostEqual(assessment.uncertainty, 0.118469, places=5)
        self.assertEqual(assessment.classification, ConfidenceClassification.CONFIRMED.value)

    # -------------------------------------------------------------------------
    # Test 12: Important Duplication Test (Max-Support Principle)
    # -------------------------------------------------------------------------
    def test_12_important_duplication_test_max_support(self):
        """
        Explicitly prove that adding multiple observations from the same source
        category does NOT produce pseudo-independence inflation.
        Compare: 1 SOURCE_CODE observation vs. 4 SOURCE_CODE observations.
        Both must produce strictly identical belief (0.765).
        """
        # 1 SOURCE_CODE observation
        ev_single = EvidenceResult(
            finding_id="find-single",
            evidence_items=(
                EvidenceItem("SOURCE_CODE", "STATIC_CODE", "RSA call 1", "auth/auth.py:10", "STRONG"),
            ),
        )
        assessment_single = self.strategy.assess(ev_single, self.config)

        # 4 SOURCE_CODE observations
        ev_quad = EvidenceResult(
            finding_id="find-quad",
            evidence_items=(
                EvidenceItem("SOURCE_CODE", "STATIC_CODE", "RSA call 1", "auth/auth.py:10", "STRONG"),
                EvidenceItem("SOURCE_CODE", "STATIC_CODE", "RSA call 2", "auth/auth.py:15", "STRONG"),
                EvidenceItem("SOURCE_CODE", "STATIC_CODE", "RSA call 3", "auth/auth.py:20", "STRONG"),
                EvidenceItem("SOURCE_CODE", "STATIC_CODE", "RSA call 4", "auth/auth.py:25", "STRONG"),
            ),
        )
        assessment_quad = self.strategy.assess(ev_quad, self.config)

        # Must not multiply confidence: scores must be identical
        self.assertAlmostEqual(assessment_single.belief, assessment_quad.belief, places=6)
        self.assertAlmostEqual(assessment_single.uncertainty, assessment_quad.uncertainty, places=6)
        self.assertEqual(assessment_single.classification, assessment_quad.classification)

    # -------------------------------------------------------------------------
    # Test 13: Multiple Observations Mixed Strengths Within Source
    # -------------------------------------------------------------------------
    def test_13_multiple_observations_mixed_strengths_within_source(self):
        """
        Multiple observations within one source category (CONFIGURATION) of mixed strengths:
        WEAK (0.25), MEDIUM (0.65), STRONG (0.85).
        Max-Support selects max(0.25, 0.65, 0.85) = 0.85.
        Discounted with r=0.70: m(H) = 0.70 * 0.85 = 0.595, m(Theta) = 0.405.
        """
        items = (
            EvidenceItem("CONFIGURATION", "CONFIG_SETTING", "Setting 1", "conf:1", "WEAK"),
            EvidenceItem("CONFIGURATION", "CONFIG_SETTING", "Setting 2", "conf:2", "MEDIUM"),
            EvidenceItem("CONFIGURATION", "CONFIG_SETTING", "Setting 3", "conf:3", "STRONG"),
        )
        ev_result = EvidenceResult(finding_id="find-mixed-src", evidence_items=items)
        assessment = self.strategy.assess(ev_result, self.config)

        self.assertAlmostEqual(assessment.belief, 0.595, places=5)
        self.assertAlmostEqual(assessment.uncertainty, 0.405, places=5)
        self.assertEqual(assessment.classification, ConfidenceClassification.POSSIBLE.value)

    # -------------------------------------------------------------------------
    # Test 14: Single Contradictory Evidence
    # -------------------------------------------------------------------------
    def test_14_single_contradictory_evidence(self):
        """
        Verify BBA representing contradictory evidence with mass on NOT_H:
        m(NOT_H) = 0.80, m(Theta) = 0.20
        Belief(H) = 0.0, Plausibility(H) = 0.20, Uncertainty = 0.20
        """
        bba = MassFunction({FOCAL_NOT_H: 0.80, FOCAL_THETA: 0.20})
        self.assertEqual(bba.mass_h, 0.0)
        self.assertEqual(bba.mass_not_h, 0.80)
        self.assertEqual(bba.mass_theta, 0.20)

        # Invariant checks
        self.assertEqual(bba.mass_h + bba.mass_not_h + bba.mass_theta, 1.0)

    # -------------------------------------------------------------------------
    # Test 15: Supporting Plus Contradictory Evidence (CONFLICT TEST)
    # -------------------------------------------------------------------------
    def test_15_supporting_plus_contradictory_evidence_conflict(self):
        """
        Conflict Test:
        m1(H) = 0.8, m1(Theta) = 0.2
        m2(NOT_H) = 0.7, m2(Theta) = 0.3
        Conflict: K = m1(H) * m2(NOT_H) = 0.8 * 0.7 = 0.56 (>= 0.50)
        Normalization: 1 - K = 0.44
        Combined:
        m12(H) = (0.8 * 0.3) / 0.44 = 0.24 / 0.44 ~ 0.54545
        m12(NOT_H) = (0.2 * 0.7) / 0.44 = 0.14 / 0.44 ~ 0.31818
        m12(Theta) = (0.2 * 0.3) / 0.44 = 0.06 / 0.44 ~ 0.13636
        Verify: conflict coefficient, belief, plausibility, uncertainty, conflicted flag, classification demotion.
        """
        bba1 = MassFunction({FOCAL_H: 0.8, FOCAL_THETA: 0.2})
        bba2 = MassFunction({FOCAL_NOT_H: 0.7, FOCAL_THETA: 0.3})

        combined, k = bba1.combine(bba2)

        self.assertAlmostEqual(k, 0.56, places=5)
        self.assertAlmostEqual(combined.mass_h, 0.24 / 0.44, places=5)
        self.assertAlmostEqual(combined.mass_not_h, 0.14 / 0.44, places=5)
        self.assertAlmostEqual(combined.mass_theta, 0.06 / 0.44, places=5)

        belief_h = combined.mass_h
        plaus_h = combined.mass_h + combined.mass_theta
        unc_h = combined.mass_theta

        self.assertAlmostEqual(plaus_h - belief_h, unc_h, places=5)

        # High conflict check
        self.assertGreaterEqual(k, self.config.high_conflict_threshold)

        # Classification demotion: score = 0.85 with conflicted=True becomes PROBABLE
        demoted = classify_score(0.85, conflicted=True, config=self.config)
        self.assertEqual(demoted, ConfidenceClassification.PROBABLE.value)

    # -------------------------------------------------------------------------
    # Test 16: Multiple Contradictory Sources
    # -------------------------------------------------------------------------
    def test_16_multiple_contradictory_sources(self):
        """
        Sequential combination of multiple contradictory sources:
        Source 1: m1(H) = 0.8, m1(Theta) = 0.2
        Source 2: m2(NOT_H) = 0.4, m2(Theta) = 0.6
        Source 3: m3(NOT_H) = 0.3, m3(Theta) = 0.7
        Verify cumulative conflict tracking and mass normalization.
        """
        m1 = MassFunction({FOCAL_H: 0.8, FOCAL_THETA: 0.2})
        m2 = MassFunction({FOCAL_NOT_H: 0.4, FOCAL_THETA: 0.6})
        m3 = MassFunction({FOCAL_NOT_H: 0.3, FOCAL_THETA: 0.7})

        m12, k1 = m1.combine(m2)
        self.assertAlmostEqual(k1, 0.32, places=5)

        m123, k2 = m12.combine(m3)
        self.assertGreater(k2, 0.0)

        total_mass = sum(m123.masses.values())
        self.assertAlmostEqual(total_mass, 1.0, places=5)

    # -------------------------------------------------------------------------
    # Test 17: Total Conflict (TOTAL CONFLICT TEST)
    # -------------------------------------------------------------------------
    def test_17_total_conflict(self):
        """
        When two sources are in 100% contradiction (K = 1.0):
        m1(H) = 1.0, m2(NOT_H) = 1.0
        Verify K = 1.0 does NOT cause ZeroDivisionError and safely returns vacuous BBA.
        """
        bba_all_h = MassFunction({FOCAL_H: 1.0})
        bba_all_not_h = MassFunction({FOCAL_NOT_H: 1.0})

        combined, conflict_k = bba_all_h.combine(bba_all_not_h)

        self.assertAlmostEqual(conflict_k, 1.0, places=6)
        self.assertEqual(combined.mass_theta, 1.0)
        self.assertEqual(combined.mass_h, 0.0)
        self.assertEqual(combined.mass_not_h, 0.0)

    # -------------------------------------------------------------------------
    # Test 18: Near Total Conflict
    # -------------------------------------------------------------------------
    def test_18_near_total_conflict(self):
        """
        Verify numerical stability when K is extremely close to 1.0:
        m1(H) = 0.999, m1(Theta) = 0.001
        m2(NOT_H) = 0.999, m2(Theta) = 0.001
        K = 0.998001, 1 - K = 0.001999
        Combined masses must remain valid and sum to 1.0.
        """
        bba1 = MassFunction({FOCAL_H: 0.999, FOCAL_THETA: 0.001})
        bba2 = MassFunction({FOCAL_NOT_H: 0.999, FOCAL_THETA: 0.001})

        combined, k = bba1.combine(bba2)

        self.assertAlmostEqual(k, 0.998001, places=6)
        self.assertAlmostEqual(sum(combined.masses.values()), 1.0, places=5)
        self.assertGreaterEqual(combined.mass_h, 0.0)
        self.assertGreaterEqual(combined.mass_not_h, 0.0)

    # -------------------------------------------------------------------------
    # Test 19: Zero Reliability Discounting
    # -------------------------------------------------------------------------
    def test_19_zero_reliability_discounting(self):
        """
        When source reliability r = 0.0, the evidence must be totally discounted to Theta:
        m_disc(Theta) = 1.0, m_disc(H) = 0.0
        """
        cfg_zero = ConfidenceConfig(
            source_reliability={"SOURCE_CODE": 0.0},
            strength_weights={"STRONG": 0.85},
            classification_thresholds={},
            high_conflict_threshold=0.50,
        )
        items = [EvidenceItem("SOURCE_CODE", "STATIC_CODE", "Call", "app.py:1", "STRONG")]
        bba = self.strategy._aggregate_and_discount_source("SOURCE_CODE", items, cfg_zero)

        self.assertEqual(bba.mass_h, 0.0)
        self.assertEqual(bba.mass_theta, 1.0)

    # -------------------------------------------------------------------------
    # Test 20: Full Reliability Discounting
    # -------------------------------------------------------------------------
    def test_20_full_reliability_discounting(self):
        """
        When source reliability r = 1.0, zero discounting occurs:
        m_disc(H) = m(H) = 0.85, m_disc(Theta) = 0.15
        """
        cfg_one = ConfidenceConfig(
            source_reliability={"SOURCE_CODE": 1.0},
            strength_weights={"STRONG": 0.85},
            classification_thresholds={},
            high_conflict_threshold=0.50,
        )
        items = [EvidenceItem("SOURCE_CODE", "STATIC_CODE", "Call", "app.py:1", "STRONG")]
        bba = self.strategy._aggregate_and_discount_source("SOURCE_CODE", items, cfg_one)

        self.assertAlmostEqual(bba.mass_h, 0.85, places=6)
        self.assertAlmostEqual(bba.mass_theta, 0.15, places=6)

    # -------------------------------------------------------------------------
    # Test 21: Zero Strength Weight
    # -------------------------------------------------------------------------
    def test_21_zero_strength_weight(self):
        """
        When strength weight w = 0.0, no evidential support is assigned to H:
        m(H) = 0.0, m(Theta) = 1.0
        """
        cfg_zero_w = ConfidenceConfig(
            source_reliability={"SOURCE_CODE": 0.90},
            strength_weights={"ZERO": 0.0},
            classification_thresholds={},
            high_conflict_threshold=0.50,
        )
        items = [EvidenceItem("SOURCE_CODE", "STATIC_CODE", "Call", "app.py:1", "ZERO")]
        bba = self.strategy._aggregate_and_discount_source("SOURCE_CODE", items, cfg_zero_w)

        self.assertEqual(bba.mass_h, 0.0)
        self.assertEqual(bba.mass_theta, 1.0)

    # -------------------------------------------------------------------------
    # Test 22: Missing Configuration Does Not Imply Falsehood
    # -------------------------------------------------------------------------
    def test_22_missing_configuration_does_not_imply_falsehood(self):
        """
        Absence of configuration evidence must remain in evidential uncertainty Theta.
        It must NEVER create mass on NOT_H.
        """
        item = EvidenceItem("SOURCE_CODE", "STATIC_CODE", "Call", "auth.py:1", "STRONG")
        ev_result = EvidenceResult(finding_id="find-no-config", evidence_items=(item,))
        assessment = self.strategy.assess(ev_result, self.config)

        # NOT_H mass is 0.0, belief in finding applicability remains positive
        self.assertAlmostEqual(assessment.belief, 0.765, places=5)
        self.assertAlmostEqual(assessment.uncertainty, 0.235, places=5)
        self.assertEqual(assessment.conflict, 0.0)

    # -------------------------------------------------------------------------
    # Test 23: Missing Runtime Does Not Imply Falsehood
    # -------------------------------------------------------------------------
    def test_23_missing_runtime_does_not_imply_falsehood(self):
        """
        Absence of runtime observation must NOT be treated as contradictory evidence.
        """
        items = (
            EvidenceItem("SOURCE_CODE", "STATIC_CODE", "Call", "pay.py:1", "STRONG"),
            EvidenceItem("CONFIGURATION", "CONFIG_SETTING", "Conf", "pay.conf:1", "MEDIUM"),
        )
        ev_result = EvidenceResult(finding_id="find-no-runtime", evidence_items=items)
        assessment = self.strategy.assess(ev_result, self.config)

        self.assertAlmostEqual(assessment.belief, 0.871925, places=5)
        self.assertFalse(assessment.conflicted)

    # -------------------------------------------------------------------------
    # Test 24: Mathematical Invariants Across Combinations
    # -------------------------------------------------------------------------
    def test_24_mathematical_invariants_across_combinations(self):
        """
        Verify fundamental Dempster-Shafer invariants across a grid of combinations:
        - Mass sum == 1.0
        - 0 <= Belief <= Plausibility <= 1.0
        - Uncertainty = Plausibility - Belief
        - 0 <= Conflict <= 1.0
        """
        test_bbas = [
            MassFunction.vacuous(),
            MassFunction({FOCAL_H: 0.7, FOCAL_THETA: 0.3}),
            MassFunction({FOCAL_NOT_H: 0.4, FOCAL_THETA: 0.6}),
            MassFunction({FOCAL_H: 0.5, FOCAL_NOT_H: 0.2, FOCAL_THETA: 0.3}),
        ]
        for m1 in test_bbas:
            for m2 in test_bbas:
                combined, k = m1.combine(m2)
                self.assertAlmostEqual(sum(combined.masses.values()), 1.0, places=5)
                bel = combined.mass_h
                pl = combined.mass_h + combined.mass_theta
                unc = combined.mass_theta
                self.assertGreaterEqual(bel, 0.0)
                self.assertLessEqual(bel, pl)
                self.assertLessEqual(pl, 1.0 + 1e-6)
                self.assertAlmostEqual(unc, pl - bel, places=5)
                self.assertGreaterEqual(k, 0.0)
                self.assertLessEqual(k, 1.0 + 1e-6)

    # -------------------------------------------------------------------------
    # Test 25: Classification Boundary CONFIRMED
    # -------------------------------------------------------------------------
    def test_25_classification_boundary_confirmed(self):
        """Verify boundary condition for CONFIRMED (>= 0.80)."""
        self.assertEqual(classify_score(0.8000, False, self.config), ConfidenceClassification.CONFIRMED.value)
        self.assertEqual(classify_score(0.7999, False, self.config), ConfidenceClassification.PROBABLE.value)

    # -------------------------------------------------------------------------
    # Test 26: Classification Boundary PROBABLE
    # -------------------------------------------------------------------------
    def test_26_classification_boundary_probable(self):
        """Verify boundary condition for PROBABLE ([0.60, 0.80))."""
        self.assertEqual(classify_score(0.6000, False, self.config), ConfidenceClassification.PROBABLE.value)
        self.assertEqual(classify_score(0.5999, False, self.config), ConfidenceClassification.POSSIBLE.value)

    # -------------------------------------------------------------------------
    # Test 27: Classification Boundary POSSIBLE
    # -------------------------------------------------------------------------
    def test_27_classification_boundary_possible(self):
        """Verify boundary condition for POSSIBLE ([0.30, 0.60))."""
        self.assertEqual(classify_score(0.3000, False, self.config), ConfidenceClassification.POSSIBLE.value)
        self.assertEqual(classify_score(0.2999, False, self.config), ConfidenceClassification.UNKNOWN.value)

    # -------------------------------------------------------------------------
    # Test 28: Classification Boundary UNKNOWN
    # -------------------------------------------------------------------------
    def test_28_classification_boundary_unknown(self):
        """Verify boundary condition for UNKNOWN (< 0.30)."""
        self.assertEqual(classify_score(0.0000, False, self.config), ConfidenceClassification.UNKNOWN.value)
        self.assertEqual(classify_score(0.1500, False, self.config), ConfidenceClassification.UNKNOWN.value)

    # -------------------------------------------------------------------------
    # Test 29: Conservative Conflict Demotion Across All Tiers
    # -------------------------------------------------------------------------
    def test_29_conservative_conflict_demotion_all_tiers(self):
        """
        Verify the ECDAT conservative conflict demotion safety policy:
        CONFIRMED -> PROBABLE
        PROBABLE  -> POSSIBLE
        POSSIBLE  -> POSSIBLE
        UNKNOWN   -> UNKNOWN
        """
        self.assertEqual(classify_score(0.85, conflicted=True, config=self.config), "PROBABLE")
        self.assertEqual(classify_score(0.70, conflicted=True, config=self.config), "POSSIBLE")
        self.assertEqual(classify_score(0.45, conflicted=True, config=self.config), "POSSIBLE")
        self.assertEqual(classify_score(0.15, conflicted=True, config=self.config), "UNKNOWN")

    # -------------------------------------------------------------------------
    # Test 30: Deterministic Output Reproducibility
    # -------------------------------------------------------------------------
    def test_30_deterministic_output(self):
        """Running the assessment multiple times on the same input produces identical output."""
        items = (
            EvidenceItem("SOURCE_CODE", "STATIC_CODE", "Call", "a.py:1", "STRONG"),
            EvidenceItem("CONFIGURATION", "CONFIG_SETTING", "Conf", "a.conf:1", "MEDIUM"),
        )
        ev = EvidenceResult("find-repro", items)

        res1 = self.pipeline.assess_finding(ev)
        res2 = self.pipeline.assess_finding(ev)

        self.assertEqual(res1.to_dict(), res2.to_dict())

    # -------------------------------------------------------------------------
    # Test 31: Deterministic Explanation Generation
    # -------------------------------------------------------------------------
    def test_31_deterministic_explanation(self):
        """Verify deterministic, auditable explanation generation."""
        expl1 = generate_explanation(
            finding_id="find-det-01",
            sources=("SOURCE_CODE", "CONFIGURATION"),
            belief=0.8719,
            plausibility=1.0,
            uncertainty=0.1281,
            conflict=0.0,
            conflicted=False,
            classification="CONFIRMED",
        )
        expl2 = generate_explanation(
            finding_id="find-det-01",
            sources=("SOURCE_CODE", "CONFIGURATION"),
            belief=0.8719,
            plausibility=1.0,
            uncertainty=0.1281,
            conflict=0.0,
            conflicted=False,
            classification="CONFIRMED",
        )
        self.assertEqual(expl1, expl2)
        self.assertIn("CONFIRMED", expl1)
        self.assertIn("0.87", expl1)

    # -------------------------------------------------------------------------
    # Test 32: Conflict Explanation Text Generation
    # -------------------------------------------------------------------------
    def test_32_conflict_explanation_text(self):
        """Verify explanation variations for high conflict, minor conflict, and no conflict."""
        # High conflict
        high_expl = generate_explanation(
            finding_id="f1", sources=("SOURCE_CODE",), belief=0.55, plausibility=0.68,
            uncertainty=0.13, conflict=0.56, conflicted=True, classification="POSSIBLE"
        )
        self.assertIn("Significant evidence conflict", high_expl)
        self.assertIn("Conservative conflict demotion policy was applied", high_expl)

        # Minor conflict
        minor_expl = generate_explanation(
            finding_id="f2", sources=("SOURCE_CODE",), belief=0.75, plausibility=0.90,
            uncertainty=0.15, conflict=0.10, conflicted=False, classification="PROBABLE"
        )
        self.assertIn("Minor evidential conflict", minor_expl)

        # No conflict
        clean_expl = generate_explanation(
            finding_id="f3", sources=("SOURCE_CODE",), belief=0.88, plausibility=1.0,
            uncertainty=0.12, conflict=0.0, conflicted=False, classification="CONFIRMED"
        )
        self.assertIn("No significant evidence conflict was detected", clean_expl)

    # -------------------------------------------------------------------------
    # Test 33: Configuration Changes Alter Results Predictably
    # -------------------------------------------------------------------------
    def test_33_configuration_changes_alter_results_predictably(self):
        """Altering config parameters changes fusion results deterministically."""
        custom_cfg = ConfidenceConfig(
            source_reliability={"SOURCE_CODE": 0.50},
            strength_weights={"STRONG": 0.85},
            classification_thresholds={"CONFIRMED": 0.80, "PROBABLE": 0.60, "POSSIBLE": 0.30},
            high_conflict_threshold=0.50,
        )
        item = EvidenceItem("SOURCE_CODE", "STATIC_CODE", "Call", "app.py:1", "STRONG")
        ev = EvidenceResult("find-cfg-change", (item,))

        # With r=0.50, belief = 0.50 * 0.85 = 0.425 -> POSSIBLE
        assessment = self.strategy.assess(ev, custom_cfg)
        self.assertAlmostEqual(assessment.belief, 0.425, places=5)
        self.assertEqual(assessment.classification, ConfidenceClassification.POSSIBLE.value)

    # -------------------------------------------------------------------------
    # Test 34: Strategy Replacement (DIP Compliance)
    # -------------------------------------------------------------------------
    def test_34_strategy_replacement_dip(self):
        """Pipeline works seamlessly with an alternative strategy implementation."""
        class MockStrategy(ConfidenceFusionStrategy):
            @property
            def strategy_name(self) -> str:
                return "MockFusion"

            def assess(self, evidence_result: EvidenceResult, config=None) -> InternalConfidenceAssessment:
                return InternalConfidenceAssessment(
                    finding_id=evidence_result.finding_id,
                    confidence_score=0.9999,
                    belief=0.9999,
                    plausibility=1.0,
                    uncertainty=0.0001,
                    conflict=0.0,
                    conflicted=False,
                    classification="CONFIRMED",
                    supporting_evidence=("SOURCE_CODE",),
                    explanation="Mock assessment",
                    strategy_name=self.strategy_name,
                )

        mock_pipeline = ConfidencePipeline(strategy=MockStrategy())
        ev = EvidenceResult("find-mock", ())
        conf_res = mock_pipeline.assess_finding(ev)

        self.assertEqual(conf_res.confidence_score, 0.9999)
        self.assertEqual(conf_res.classification, "CONFIRMED")

    # -------------------------------------------------------------------------
    # Test 35: Internal Assessment Adapter Roundtrip
    # -------------------------------------------------------------------------
    def test_35_internal_assessment_adapter_roundtrip(self):
        """Internal assessment adapts cleanly to public contract and serializes to JSON."""
        assessment = InternalConfidenceAssessment(
            finding_id="find-adapter-01",
            confidence_score=0.881523,
            belief=0.881523,
            plausibility=1.0,
            uncertainty=0.118477,
            conflict=0.0,
            conflicted=False,
            classification="CONFIRMED",
            supporting_evidence=("SOURCE_CODE", "CONFIGURATION"),
            explanation="Detailed explanation",
            strategy_name="DempsterShafer",
        )
        pub_res = assessment.to_confidence_result()
        self.assertEqual(pub_res.finding_id, "find-adapter-01")
        self.assertEqual(pub_res.confidence_score, 0.8815)
        self.assertEqual(pub_res.classification, "CONFIRMED")

        data = json.loads(pub_res.to_json())
        self.assertEqual(data["finding_id"], "find-adapter-01")
        self.assertEqual(data["confidence_score"], 0.8815)

    # -------------------------------------------------------------------------
    # Test 36: Demo Repository Evaluation (Cases A-D CONFIRMED, Case E PROBABLE)
    # -------------------------------------------------------------------------
    def test_36_demo_repository_evaluation(self):
        """
        Execute full Discovery -> Evidence -> Confidence on demo repository.
        Verify:
        - Cases A, B, C, D (corroborated by config + dependency) achieve CONFIRMED (~0.8815).
        - Case E (TripleDES, source + dependency only, no config) achieves PROBABLE (~0.7826).
        """
        results_map = self.pipeline.evaluate_repository(self.demo_repo_path)
        self.assertGreaterEqual(len(results_map), 5)

        conf_results = list(results_map.values())
        scores = {cr.confidence_score for cr in conf_results}
        self.assertIn(0.8815, scores)
        self.assertIn(0.7826, scores)

        classifications = {cr.classification for cr in conf_results}
        self.assertIn("CONFIRMED", classifications)
        self.assertIn("PROBABLE", classifications)


if __name__ == "__main__":
    unittest.main()
