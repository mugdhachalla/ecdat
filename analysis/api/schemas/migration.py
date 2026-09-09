"""
Migration Guidance response schema.

Field-for-field mirror of analysis/intelligence/migration/models.py's
MigrationGuidance.to_dict(). Populated exclusively via
`MigrationGuidanceSchema(**guidance.to_dict())`, where `guidance` is always
produced by calling the real MigrationPipeline -- never constructed by hand.
"""

from typing import List, Optional

from pydantic import BaseModel


class MigrationGuidanceSchema(BaseModel):
    finding_id: str
    model_version: str
    current_algorithm: str
    current_variant: Optional[str] = None
    current_operation: str
    current_purpose: str
    current_location: str
    guidance_type: str
    recommended_target: Optional[str] = None
    alternate_targets: List[str]
    migration_strategy: str
    migration_priority: str
    recommended_actions: List[str]
    pre_migration_checks: List[str]
    compatibility_considerations: List[str]
    validation_steps: List[str]
    runtime_status: str
    manual_review_required: bool
    confidence_score: float
    confidence_classification: str
    risk_assessment_state: str
    unknown_factors: List[str]
    policy_references: List[str]
    explanation: str


class MigrationGuidanceResponse(BaseModel):
    """Composed response for GET /findings/{finding_id}/migration."""

    finding_id: str
    migration_guidance: Optional[MigrationGuidanceSchema] = None
    unavailable_reason: Optional[str] = None
