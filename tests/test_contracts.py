"""
Contract-Level Unit Tests for ECDAT Shared Intelligence Contracts.

Tests the data contracts between Evidence Layer and Confidence Engine.
Does NOT test Evidence collection or Confidence Engine evaluation logic.
"""

from dataclasses import FrozenInstanceError
import json
from pathlib import Path
import sys
import unittest

# Ensure project root is on sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from analysis.intelligence.contracts import (
    EvidenceSource,
    ALLOWED_EVIDENCE_SOURCES,
    ConfidenceClassification,
    ALLOWED_CONFIDENCE_CLASSIFICATIONS,
    EvidenceItem,
    EvidenceResult,
    ConfidenceResult,
)


class TestEvidenceConfidenceContracts(unittest.TestCase):
    """Unit tests verifying the integrity of the shared contracts."""

    def test_01_evidence_item_creation(self):
        """Test that EvidenceItem can be instantiated with valid attributes."""
        item = EvidenceItem(
            source=EvidenceSource.SOURCE_CODE.value,
            type="STATIC_CODE",
            description="RSA 2048 signing operation detected",
            location="auth/auth.py:29",
            strength="STRONG",
        )
        self.assertEqual(item.source, "SOURCE_CODE")
        self.assertEqual(item.type, "STATIC_CODE")
        self.assertEqual(item.description, "RSA 2048 signing operation detected")
        self.assertEqual(item.location, "auth/auth.py:29")
        self.assertEqual(item.strength, "STRONG")

    def test_02_evidence_item_invalid_source_rejected(self):
        """Test that unknown/invalid evidence sources are rejected."""
        with self.assertRaises(ValueError):
            EvidenceItem(
                source="INVALID_SOURCE",
                type="STATIC_CODE",
                description="Test description",
                location="test.py:1",
                strength="STRONG",
            )

    def test_03_evidence_item_immutability(self):
        """Test that EvidenceItem is frozen and cannot be mutated."""
        item = EvidenceItem(
            source="SOURCE_CODE",
            type="STATIC_CODE",
            description="Test",
            location="test.py:1",
            strength="STRONG",
        )
        with self.assertRaises(FrozenInstanceError):
            item.description = "Mutated"

    def test_04_evidence_result_creation_and_finding_id_preservation(self):
        """Test EvidenceResult instantiation and finding_id preservation."""
        item = EvidenceItem(
            source="CONFIGURATION",
            type="CONFIG_SETTING",
            description="AES-256 configured in security.conf",
            location="config/security.conf:10",
            strength="MEDIUM",
        )
        result = EvidenceResult(
            finding_id="crypto_test_001",
            evidence_items=(item,),
        )
        self.assertEqual(result.finding_id, "crypto_test_001")
        self.assertEqual(len(result.evidence_items), 1)
        self.assertEqual(result.evidence_items[0], item)

    def test_05_evidence_result_immutability(self):
        """Test that EvidenceResult is frozen and cannot be mutated."""
        result = EvidenceResult(finding_id="crypto_test_001")
        with self.assertRaises(FrozenInstanceError):
            result.finding_id = "mutated_id"

    def test_06_confidence_result_creation(self):
        """Test ConfidenceResult instantiation with valid score and classification."""
        conf = ConfidenceResult(
            finding_id="crypto_test_001",
            confidence_score=0.85,
            classification=ConfidenceClassification.PROBABLE.value,
            supporting_evidence=("SOURCE_CODE", "CONFIGURATION"),
            explanation="Corroborated by source and config.",
        )
        self.assertEqual(conf.finding_id, "crypto_test_001")
        self.assertEqual(conf.confidence_score, 0.85)
        self.assertEqual(conf.classification, "PROBABLE")
        self.assertEqual(conf.supporting_evidence, ("SOURCE_CODE", "CONFIGURATION"))
        self.assertEqual(conf.explanation, "Corroborated by source and config.")

    def test_07_confidence_score_bounds_validation(self):
        """Test that scores < 0.0 or > 1.0 are rejected."""
        with self.assertRaises(ValueError):
            ConfidenceResult(
                finding_id="crypto_test_001",
                confidence_score=-0.01,
                classification="PROBABLE",
                supporting_evidence=("SOURCE_CODE",),
                explanation="Out of bounds negative score.",
            )

        with self.assertRaises(ValueError):
            ConfidenceResult(
                finding_id="crypto_test_001",
                confidence_score=1.01,
                classification="PROBABLE",
                supporting_evidence=("SOURCE_CODE",),
                explanation="Out of bounds high score.",
            )

        # Exact boundary values 0.0 and 1.0 must be accepted
        conf_zero = ConfidenceResult(
            finding_id="crypto_test_001",
            confidence_score=0.0,
            classification="UNKNOWN",
            supporting_evidence=(),
            explanation="Zero confidence.",
        )
        self.assertEqual(conf_zero.confidence_score, 0.0)

        conf_one = ConfidenceResult(
            finding_id="crypto_test_001",
            confidence_score=1.0,
            classification="CONFIRMED",
            supporting_evidence=("SOURCE_CODE",),
            explanation="Maximum confidence.",
        )
        self.assertEqual(conf_one.confidence_score, 1.0)

    def test_08_invalid_confidence_classification_rejected(self):
        """Test that classifications outside ALLOWED_CONFIDENCE_CLASSIFICATIONS are rejected."""
        with self.assertRaises(ValueError):
            ConfidenceResult(
                finding_id="crypto_test_001",
                confidence_score=0.5,
                classification="CERTAIN",  # Not in ALLOWED_CONFIDENCE_CLASSIFICATIONS
                supporting_evidence=("SOURCE_CODE",),
                explanation="Invalid classification name.",
            )

    def test_09_json_serialization_roundtrip(self):
        """Test that contract objects serialize to and deserialize from JSON cleanly."""
        item = EvidenceItem(
            source="SOURCE_CODE",
            type="STATIC_CODE",
            description="SHA1 usage in legacy.py",
            location="legacy/legacy.py:18",
            strength="STRONG",
        )
        ev_result = EvidenceResult(
            finding_id="crypto_ee9fc7d25467",
            evidence_items=(item,),
        )
        
        # Test EvidenceResult JSON roundtrip
        json_str = ev_result.to_json()
        self.assertIsInstance(json_str, str)
        parsed_dict = json.loads(json_str)
        self.assertEqual(parsed_dict["finding_id"], "crypto_ee9fc7d25467")
        self.assertEqual(len(parsed_dict["evidence_items"]), 1)

        restored_ev = EvidenceResult.from_json(json_str)
        self.assertEqual(restored_ev, ev_result)

        # Test ConfidenceResult JSON roundtrip
        conf = ConfidenceResult(
            finding_id="crypto_ee9fc7d25467",
            confidence_score=0.90,
            classification="CONFIRMED",
            supporting_evidence=("SOURCE_CODE",),
            explanation="Confirmed via static code analysis.",
        )
        conf_json = conf.to_json()
        parsed_conf_dict = json.loads(conf_json)
        self.assertEqual(parsed_conf_dict["confidence_score"], 0.90)

        restored_conf = ConfidenceResult.from_json(conf_json)
        self.assertEqual(restored_conf, conf)

    def test_10_allowed_sources_coverage(self):
        """Test that all 5 required source categories are represented in ALLOWED_EVIDENCE_SOURCES."""
        expected_sources = {
            "SOURCE_CODE",
            "CONFIGURATION",
            "DEPENDENCY",
            "CERTIFICATE",
            "RUNTIME",
        }
        self.assertEqual(ALLOWED_EVIDENCE_SOURCES, expected_sources)


if __name__ == "__main__":
    unittest.main()

