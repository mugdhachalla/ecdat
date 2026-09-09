"""
Risk response schemas.

Field-for-field mirror of analysis/intelligence/contracts/risk_contract.py's
RiskAssessment.to_dict()/RiskFactors.to_dict(). Populated exclusively via
`RiskAssessmentSchema(**risk_assessment.to_dict())` -- never constructed by
hand from raw finding data. UNKNOWN and UNCERTAIN pass through as ordinary
string values, exactly as the Risk Engine produced them.
"""

from typing import List, Optional

from pydantic import BaseModel


class RiskFactorsSchema(BaseModel):
    quantum_urgency: Optional[str] = None
    business_criticality: Optional[str] = None
    data_sensitivity: Optional[str] = None
    external_exposure: Optional[str] = None
    normalized_quantum_urgency: Optional[float] = None
    normalized_business_criticality: Optional[float] = None
    normalized_data_sensitivity: Optional[float] = None
    normalized_external_exposure: Optional[float] = None


class RiskAssessmentSchema(BaseModel):
    finding_id: str
    model_version: str
    cryptographic_severity: str
    quantum_urgency: str
    quantum_exposure_ratio: Optional[float] = None
    contextual_priority_score: float
    contextual_priority_classification: str
    overall_risk_classification: str
    confidence_score: float
    confidence_classification: str
    assessment_state: str
    risk_factors: RiskFactorsSchema
    unknown_factors: List[str]
    explanation: str
