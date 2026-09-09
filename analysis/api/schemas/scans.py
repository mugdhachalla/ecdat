"""
Scan request/response schemas.

RiskContextSchema mirrors analysis/intelligence/contracts/risk_contract.py's
RiskContext field-for-field. Per LOCKED DECISION 1, every field defaults to
None (never a business default like LOW/INTERNAL) -- an absent
RiskContext is passed to the Risk Engine as None, which is exactly what
RiskEngine.assess_batch()/DeterministicRiskStrategy already treat as "no
context supplied" (see analysis/intelligence/risk/strategies/deterministic.py:
`ctx = context or RiskContext()`), not something invented at the API layer.
"""

from typing import List, Optional

from pydantic import BaseModel


class RiskContextSchema(BaseModel):
    protection_lifetime: Optional[float] = None
    migration_time: Optional[float] = None
    quantum_planning_horizon: Optional[float] = None
    business_criticality: Optional[str] = None
    data_sensitivity: Optional[str] = None
    external_exposure: Optional[str] = None


class ScanRequest(BaseModel):
    repository_path: str
    # Display label only; defaults to the path's own final segment when
    # omitted (a syntactic fallback, not an intelligence decision -- see
    # analysis/intelligence/persistence/repositories.py's own non-empty-name
    # requirement).
    repository_name: Optional[str] = None
    risk_context: Optional[RiskContextSchema] = None


class ScanResponse(BaseModel):
    repository_id: str
    repository_name: str
    findings_count: int
    finding_ids: List[str]
    risk_context_provided: bool
    status: str
