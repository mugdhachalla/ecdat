"""
PQC response schema.

Field-for-field mirror of analysis/intelligence/contracts/pqc_contract.py's
PQCRecommendation.to_dict(). Populated exclusively via
`PQCRecommendationSchema(**recommendation.to_dict())`.
"""

from typing import List, Optional

from pydantic import BaseModel


class PQCRecommendationSchema(BaseModel):
    finding_id: str
    model_version: str
    input_algorithm: str
    input_variant: Optional[str] = None
    input_operation: str
    quantum_vulnerability_status: str
    recommended_action: str
    primary_candidate: Optional[str] = None
    alternate_candidates: List[str]
    migration_strategy: str
    migration_priority: str
    risk_assessment_state: str
    confidence_score: float
    confidence_classification: str
    requires_manual_review: bool
    policy_references: List[str]
    unknown_factors: List[str]
    explanation: str
