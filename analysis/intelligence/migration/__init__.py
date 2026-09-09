"""
ECDAT Migration Guidance Engine Package.

Model Version: ECDAT_MIGRATION_V1
Authoritative Specification: docs/migration_guidance_specification.md
Authoritative Contract: docs/contracts/migration_guidance_contract.md

Provides deterministic, actionable, and human-readable post-quantum and classical
migration guidance strictly downstream of Discovery, Evidence, Confidence,
Risk, PQC, and Runtime layers.
"""

from analysis.intelligence.migration.base import MigrationGuidanceStrategy
from analysis.intelligence.migration.explanation import ADVISORY_DISCLAIMER, build_explanation
from analysis.intelligence.migration.guidance import DeterministicMigrationStrategy
from analysis.intelligence.migration.models import (
    ALLOWED_GUIDANCE_TYPES,
    ALLOWED_MIGRATION_PRIORITIES,
    ALLOWED_MIGRATION_STRATEGIES,
    ALLOWED_RUNTIME_STATUSES,
    MIGRATION_MODEL_VERSION,
    GuidanceType,
    MigrationGuidance,
    MigrationPriority,
    MigrationStrategy,
    RuntimeStatus,
)
from analysis.intelligence.migration.pipeline import MigrationPipeline
from analysis.intelligence.migration.runtime_adapter import adapt_runtime_status

__all__ = [
    "MIGRATION_MODEL_VERSION",
    "GuidanceType",
    "RuntimeStatus",
    "MigrationStrategy",
    "MigrationPriority",
    "ALLOWED_GUIDANCE_TYPES",
    "ALLOWED_RUNTIME_STATUSES",
    "ALLOWED_MIGRATION_STRATEGIES",
    "ALLOWED_MIGRATION_PRIORITIES",
    "MigrationGuidance",
    "MigrationGuidanceStrategy",
    "DeterministicMigrationStrategy",
    "MigrationPipeline",
    "adapt_runtime_status",
    "build_explanation",
    "ADVISORY_DISCLAIMER",
]

