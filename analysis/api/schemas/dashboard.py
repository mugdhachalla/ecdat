"""
Dashboard summary response schema.

Every field is a plain SQL COUNT/GROUP BY over already-persisted
RiskAssessment/PQCRecommendation classifications -- see
analysis/intelligence/persistence/queries.py:get_dashboard_summary() and
docs/api_specification.md's per-metric Metric -> Source -> Query -> Contract
-> API field table. This module performs no aggregation itself; it only
shapes get_dashboard_summary()'s return value for OpenAPI.
"""

from typing import Dict, List, Optional

from pydantic import BaseModel


class PriorityFindingSchema(BaseModel):
    finding_id: str
    algorithm: str
    file: str
    overall_risk_classification: Optional[str] = None
    quantum_urgency: Optional[str] = None


class DashboardSummarySchema(BaseModel):
    total_findings: int
    files_scanned: int
    repository_count: int

    critical_risk: int
    high_risk: int
    medium_risk: int
    low_risk: int
    not_yet_assessed: int

    quantum_vulnerable: int
    quantum_urgent: int
    classical_weaknesses: int
    pqc_migration_candidates: int

    algorithm_distribution: Dict[str, int]
    risk_distribution: Dict[str, int]
    confidence_distribution: Dict[str, int]

    priority_findings: List[PriorityFindingSchema]
