"""
Finding response schemas.

CryptoFindingSchema mirrors analysis/normalization/findings.py's
CryptoFinding.to_dict(). EvidenceItemSchema mirrors
analysis/intelligence/contracts/evidence_contract.py's EvidenceItem.to_dict().
FindingListItemSchema and FindingDetailResponse are the two API-composition
DTOs this layer introduces (Step 24): every field on them is either copied
verbatim from one upstream contract or explicitly documented below as
composition/persistence metadata -- never a new computed value.
"""

from typing import List, Optional

from pydantic import BaseModel

from analysis.api.schemas.migration import MigrationGuidanceSchema
from analysis.api.schemas.pqc import PQCRecommendationSchema
from analysis.api.schemas.risk import RiskAssessmentSchema
from analysis.api.schemas.runtime import RuntimeComparisonResultSchema


class CryptoFindingSchema(BaseModel):
    id: str
    asset: str
    algorithm: str
    variant: Optional[str] = None
    operation: str
    purpose: str
    file: str
    line: int
    evidence_sources: List[str]


class EvidenceItemSchema(BaseModel):
    source: str
    type: str
    description: str
    location: str
    strength: str


class FindingListItemSchema(BaseModel):
    """
    One Inventory-table row. `finding` fields are CryptoFinding verbatim; the
    `latest_*` fields are copied verbatim from the finding's most recent
    RiskAssessment/PQCRecommendation row (persistence metadata: "what do we
    currently know", not a recalculation) -- all None when the finding has
    not yet been risk/PQC-assessed, never coerced to a default classification.
    """

    finding: CryptoFindingSchema
    latest_overall_risk_classification: Optional[str] = None
    latest_risk_assessment_state: Optional[str] = None
    latest_confidence_classification: Optional[str] = None
    latest_confidence_score: Optional[float] = None
    latest_quantum_urgency: Optional[str] = None
    latest_recommended_action: Optional[str] = None
    latest_migration_priority: Optional[str] = None
    latest_quantum_vulnerability_status: Optional[str] = None


class FindingDetailResponse(BaseModel):
    """
    Composed investigation view for GET /findings/{finding_id}. `finding` and
    `evidence` come straight from persistence; `risk_assessment` and
    `pqc_recommendation` are the finding's latest persisted rows (None if not
    yet assessed); `migration_guidance` is computed on demand by the real
    MigrationPipeline (None only if risk/PQC are themselves unavailable, so
    guidance has no upstream input to consume); `runtime` is the finding's
    RuntimeComparisonResult against the most recent snapshot (see
    analysis/api/services/runtime_service.py) -- never None, since the
    Runtime ComparisonEngine itself always yields an explicit outcome
    (including NO_RUNTIME_COVERAGE / OUT_OF_RUNTIME_SCOPE) rather than
    omitting a result.
    """

    finding: CryptoFindingSchema
    evidence: List[EvidenceItemSchema]
    risk_assessment: Optional[RiskAssessmentSchema] = None
    pqc_recommendation: Optional[PQCRecommendationSchema] = None
    migration_guidance: Optional[MigrationGuidanceSchema] = None
    runtime: RuntimeComparisonResultSchema
