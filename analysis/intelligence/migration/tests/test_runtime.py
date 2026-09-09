"""
Tests for Runtime Adapter and Runtime Status Integration in Migration Guidance Engine.

Validates that:
1. Canonical upstream Runtime outcomes (ComparisonOutcome) are correctly mapped to Migration RuntimeStatus.
2. RuntimeComparisonResult objects, enums, strings, None, and unknown inputs are handled gracefully.
3. Runtime status affects guidance appropriately (CORROBORATED triggers runtime validation,
   SHADOW triggers unexercised path check without marking code dead, MISMATCH and RUNTIME_ONLY
   trigger manual review and investigations).
"""

from dataclasses import dataclass
from typing import Optional, Tuple
import unittest

from analysis.intelligence.contracts.runtime_contract import (
    ComparisonOutcome,
    RuntimeComparisonResult,
)
from analysis.intelligence.migration.guidance import DeterministicMigrationStrategy
from analysis.intelligence.migration.models import GuidanceType, RuntimeStatus
from analysis.intelligence.migration.runtime_adapter import adapt_runtime_status


@dataclass
class SimpleFinding:
    id: str = "find_runtime"
    algorithm: str = "RSA"
    variant: Optional[str] = "2048"
    operation: str = "SIGN"
    purpose: str = "AUTHENTICATION"
    file: str = "auth/token.py"
    line: int = 15


@dataclass
class SimpleConfidence:
    finding_id: str = "find_runtime"
    confidence_score: float = 0.95
    classification: str = "CONFIRMED"


@dataclass
class SimpleRisk:
    finding_id: str = "find_runtime"
    overall_risk_classification: str = "HIGH"
    assessment_state: str = "ASSESSED"
    confidence_score: float = 0.95
    confidence_classification: str = "CONFIRMED"


@dataclass
class SimplePQC:
    finding_id: str = "find_runtime"
    input_algorithm: str = "RSA"
    input_variant: Optional[str] = "2048"
    input_operation: str = "SIGN"
    recommended_action: str = "MIGRATE_TO_PQC"
    primary_candidate: Optional[str] = "ML-DSA"
    alternate_candidates: Tuple[str, ...] = ("SLH-DSA",)
    migration_strategy: str = "DIRECT_REPLACEMENT"
    migration_priority: str = "HIGH"
    risk_assessment_state: str = "ASSESSED"
    confidence_score: float = 0.95
    confidence_classification: str = "CONFIRMED"
    requires_manual_review: bool = False
    unknown_factors: Tuple[str, ...] = ()


class TestRuntimeAdapter(unittest.TestCase):
    """Test unit mapping of upstream runtime concepts into Migration RuntimeStatus."""

    def test_01_adapt_from_runtime_comparison_result_object(self):
        """Adapt from actual RuntimeComparisonResult contract objects."""
        # CORROBORATED
        res_corrob = RuntimeComparisonResult(
            finding_id="f1",
            observation_id="o1",
            outcome=ComparisonOutcome.CORROBORATED.value,
            explanation="Corroborated by runtime observation.",
        )
        self.assertEqual(adapt_runtime_status(res_corrob), RuntimeStatus.CORROBORATED.value)

        # STATIC_ONLY_UNVERIFIED -> SHADOW
        res_shadow = RuntimeComparisonResult(
            finding_id="f1",
            observation_id=None,
            outcome=ComparisonOutcome.STATIC_ONLY_UNVERIFIED.value,
            explanation="Unobserved at runtime.",
        )
        self.assertEqual(adapt_runtime_status(res_shadow), RuntimeStatus.SHADOW.value)

        # RUNTIME_ONLY_UNMAPPED -> RUNTIME_ONLY
        res_rt_only = RuntimeComparisonResult(
            finding_id=None,
            observation_id="o1",
            outcome=ComparisonOutcome.RUNTIME_ONLY_UNMAPPED.value,
            explanation="Observed only at runtime.",
        )
        self.assertEqual(adapt_runtime_status(res_rt_only), RuntimeStatus.RUNTIME_ONLY.value)

        # NO_RUNTIME_COVERAGE -> NOT_AVAILABLE
        res_no_cov = RuntimeComparisonResult(
            finding_id="f1",
            observation_id=None,
            outcome=ComparisonOutcome.NO_RUNTIME_COVERAGE.value,
            explanation="No runtime capture enabled.",
        )
        self.assertEqual(adapt_runtime_status(res_no_cov), RuntimeStatus.NOT_AVAILABLE.value)

        # OUT_OF_RUNTIME_SCOPE -> NOT_AVAILABLE
        res_out_scope = RuntimeComparisonResult(
            finding_id="f1",
            observation_id=None,
            outcome=ComparisonOutcome.OUT_OF_RUNTIME_SCOPE.value,
            explanation="Out of scope for runtime.",
        )
        self.assertEqual(adapt_runtime_status(res_out_scope), RuntimeStatus.NOT_AVAILABLE.value)

    def test_02_adapt_from_enums(self):
        """Adapt directly from ComparisonOutcome or RuntimeStatus enums."""
        self.assertEqual(adapt_runtime_status(ComparisonOutcome.CORROBORATED), RuntimeStatus.CORROBORATED.value)
        self.assertEqual(adapt_runtime_status(ComparisonOutcome.STATIC_ONLY_UNVERIFIED), RuntimeStatus.SHADOW.value)
        self.assertEqual(adapt_runtime_status(ComparisonOutcome.RUNTIME_ONLY_UNMAPPED), RuntimeStatus.RUNTIME_ONLY.value)
        self.assertEqual(adapt_runtime_status(ComparisonOutcome.NO_RUNTIME_COVERAGE), RuntimeStatus.NOT_AVAILABLE.value)
        self.assertEqual(adapt_runtime_status(ComparisonOutcome.OUT_OF_RUNTIME_SCOPE), RuntimeStatus.NOT_AVAILABLE.value)

        self.assertEqual(adapt_runtime_status(RuntimeStatus.MISMATCH), RuntimeStatus.MISMATCH.value)
        self.assertEqual(adapt_runtime_status(RuntimeStatus.CORROBORATED), RuntimeStatus.CORROBORATED.value)
        self.assertEqual(adapt_runtime_status(RuntimeStatus.SHADOW), RuntimeStatus.SHADOW.value)

    def test_03_adapt_from_strings(self):
        """Adapt from direct canonical strings."""
        self.assertEqual(adapt_runtime_status("CORROBORATED"), RuntimeStatus.CORROBORATED.value)
        self.assertEqual(adapt_runtime_status("corroborated"), RuntimeStatus.CORROBORATED.value)
        self.assertEqual(adapt_runtime_status("STATIC_ONLY_UNVERIFIED"), RuntimeStatus.SHADOW.value)
        self.assertEqual(adapt_runtime_status("SHADOW"), RuntimeStatus.SHADOW.value)
        self.assertEqual(adapt_runtime_status("RUNTIME_ONLY_UNMAPPED"), RuntimeStatus.RUNTIME_ONLY.value)
        self.assertEqual(adapt_runtime_status("RUNTIME_ONLY"), RuntimeStatus.RUNTIME_ONLY.value)
        self.assertEqual(adapt_runtime_status("NO_RUNTIME_COVERAGE"), RuntimeStatus.NOT_AVAILABLE.value)
        self.assertEqual(adapt_runtime_status("NOT_AVAILABLE"), RuntimeStatus.NOT_AVAILABLE.value)
        self.assertEqual(adapt_runtime_status("MISMATCH"), RuntimeStatus.MISMATCH.value)

    def test_04_adapt_from_none_and_unknown(self):
        """Adapt from None, empty string, or unrecognized types."""
        self.assertEqual(adapt_runtime_status(None), RuntimeStatus.NOT_AVAILABLE.value)
        self.assertEqual(adapt_runtime_status(""), RuntimeStatus.NOT_AVAILABLE.value)
        self.assertEqual(adapt_runtime_status("NON_EXISTENT_STATUS"), RuntimeStatus.UNKNOWN.value)
        self.assertEqual(adapt_runtime_status(12345), RuntimeStatus.UNKNOWN.value)


class TestRuntimeGuidanceIntegration(unittest.TestCase):
    """Test how runtime status is applied within the migration guidance pipeline."""

    def setUp(self):
        self.strategy = DeterministicMigrationStrategy()

    def test_01_corroborated_adds_runtime_validation(self):
        """CORROBORATED status requires runtime traffic and handshake validation."""
        finding = SimpleFinding(algorithm="RSA", operation="SIGN")
        pqc = SimplePQC(primary_candidate="ML-DSA")
        res_corrob = RuntimeComparisonResult(
            finding_id="find_runtime",
            observation_id="obs_1",
            outcome="CORROBORATED",
            explanation="Corroborated live.",
        )
        guidance = self.strategy.generate_guidance(
            finding, SimpleConfidence(), SimpleRisk(), pqc, runtime_status=res_corrob
        )

        self.assertEqual(guidance.runtime_status, RuntimeStatus.CORROBORATED.value)
        self.assertEqual(guidance.recommended_target, "ML-DSA")
        self.assertTrue(
            any("runtime handshake and traffic verification" in v for v in guidance.validation_steps)
        )
        self.assertIn("[Runtime Validation]", guidance.explanation)

    def test_02_shadow_adds_unexercised_path_precheck(self):
        """SHADOW status checks conditional/unexercised paths without declaring code dead."""
        finding = SimpleFinding(algorithm="RSA", operation="SIGN")
        pqc = SimplePQC(primary_candidate="ML-DSA")
        res_shadow = RuntimeComparisonResult(
            finding_id="find_runtime",
            observation_id=None,
            outcome="STATIC_ONLY_UNVERIFIED",
            explanation="Unobserved live.",
        )
        guidance = self.strategy.generate_guidance(
            finding, SimpleConfidence(), SimpleRisk(), pqc, runtime_status=res_shadow
        )

        self.assertEqual(guidance.runtime_status, RuntimeStatus.SHADOW.value)
        self.assertEqual(guidance.recommended_target, "ML-DSA")
        # Must not falsely claim code is unused or dead
        self.assertFalse(any("dead code" in c.lower() for c in guidance.pre_migration_checks))
        self.assertTrue(
            any("inactive, conditional, test, fallback, or unexercised" in c for c in guidance.pre_migration_checks)
        )
        self.assertIn("not observed during the available runtime observation window", guidance.explanation)

    def test_03_runtime_only_requires_manual_review(self):
        """RUNTIME_ONLY status flags manual review and searches static source surfaces."""
        finding = SimpleFinding(algorithm="RSA", operation="SIGN")
        pqc = SimplePQC(primary_candidate="ML-DSA")
        res_rt = RuntimeComparisonResult(
            finding_id=None,
            observation_id="obs_1",
            outcome="RUNTIME_ONLY_UNMAPPED",
            explanation="Observed live only.",
        )
        guidance = self.strategy.generate_guidance(
            finding, SimpleConfidence(), SimpleRisk(), pqc, runtime_status=res_rt
        )

        self.assertEqual(guidance.runtime_status, RuntimeStatus.RUNTIME_ONLY.value)
        self.assertTrue(guidance.manual_review_required)
        self.assertIn("static_code_mapping", guidance.unknown_factors)
        self.assertTrue(
            any("generated code, external dependencies, configuration" in a for a in guidance.recommended_actions)
        )

    def test_04_mismatch_requires_manual_review(self):
        """MISMATCH status flags manual review and discrepancy resolution."""
        finding = SimpleFinding(algorithm="RSA", operation="SIGN")
        pqc = SimplePQC(primary_candidate="ML-DSA")
        guidance = self.strategy.generate_guidance(
            finding, SimpleConfidence(), SimpleRisk(), pqc, runtime_status="MISMATCH"
        )

        self.assertEqual(guidance.runtime_status, RuntimeStatus.MISMATCH.value)
        self.assertTrue(guidance.manual_review_required)
        self.assertIn("runtime_discrepancy", guidance.unknown_factors)
        self.assertTrue(
            any("discrepancy between static" in a for a in guidance.recommended_actions)
        )


if __name__ == "__main__":
    unittest.main()

