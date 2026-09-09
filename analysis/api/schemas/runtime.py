"""
Runtime response schemas.

RuntimeComparisonResultSchema and DriftEventSchema/DriftReportSchema mirror
analysis/intelligence/contracts/runtime_contract.py's RuntimeComparisonResult
/DriftEvent/DriftReport.to_dict(). SnapshotSummarySchema is metadata-only
(id + timestamp + count), per LOCKED DECISION 2's "Runtime remains metadata
only" / "do not expose payload contents" instruction -- it deliberately does
NOT include the observations list itself.
"""

from typing import List, Optional

from pydantic import BaseModel


class RuntimeComparisonResultSchema(BaseModel):
    finding_id: Optional[str] = None
    observation_id: Optional[str] = None
    outcome: str
    matched_algorithms: List[str]
    explanation: str
    model_version: str


class SnapshotSummarySchema(BaseModel):
    snapshot_id: str
    captured_at: str
    observation_count: int


class DriftEventSchema(BaseModel):
    id: str
    endpoint: str
    drift_type: str
    before_snapshot_id: Optional[str] = None
    after_snapshot_id: Optional[str] = None
    before_value: Optional[str] = None
    after_value: Optional[str] = None
    changed_fields: List[str]
    detected_at: str
    explanation: str
    model_version: str


class DriftReportSchema(BaseModel):
    endpoint_scope: List[str]
    before_snapshot_id: str
    after_snapshot_id: str
    events: List[DriftEventSchema]
    generated_at: str
    model_version: str
