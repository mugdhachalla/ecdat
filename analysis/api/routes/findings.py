"""Finding routes: list, detail, evidence, risk, pqc, migration, runtime (Steps 7-12, 15-17)."""

import math
import sqlite3
from typing import List, Optional

from fastapi import APIRouter, Depends, Query

from analysis.api.dependencies import get_connection, get_snapshot_store
from analysis.api.errors import NotFoundError
from analysis.api.schemas.common import PaginatedResponse, PaginationMeta
from analysis.api.schemas.findings import (
    CryptoFindingSchema,
    EvidenceItemSchema,
    FindingDetailResponse,
    FindingListItemSchema,
)
from analysis.api.schemas.migration import MigrationGuidanceResponse, MigrationGuidanceSchema
from analysis.api.schemas.pqc import PQCRecommendationSchema
from analysis.api.schemas.risk import RiskAssessmentSchema
from analysis.api.schemas.runtime import RuntimeComparisonResultSchema
from analysis.api.services import finding_service
from analysis.intelligence.persistence.evidence import get_evidence_for_finding
from analysis.intelligence.persistence.findings import get_finding
from analysis.api.services.runtime_service import get_runtime_status_for_finding
from analysis.intelligence.runtime.snapshots.store import SnapshotStore

router = APIRouter(prefix="/findings", tags=["findings"])


def _finding_schema(finding) -> CryptoFindingSchema:
    return CryptoFindingSchema(**finding.to_dict())


@router.get("", response_model=PaginatedResponse[FindingListItemSchema])
def list_findings(
    conn: sqlite3.Connection = Depends(get_connection),
    repository_id: Optional[str] = None,
    algorithm: Optional[str] = None,
    overall_risk_classification: Optional[str] = Query(None, description="Filter by latest RiskAssessment.overall_risk_classification."),
    confidence_classification: Optional[str] = Query(None, description="Filter by latest RiskAssessment.confidence_classification."),
    quantum_vulnerability_status: Optional[str] = Query(None, description="Filter by latest PQCRecommendation.quantum_vulnerability_status."),
    evidence_source: Optional[str] = Query(None, description="Filter to findings with at least one evidence item from this source."),
    language: Optional[str] = Query(None, description="Filter by asset file extension (e.g. 'py', 'js', 'java')."),
    search: Optional[str] = Query(None, description="Case-insensitive substring match over file/algorithm/asset/variant."),
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    sort_by: str = Query("finding_id", description="One of: finding_id, algorithm, file, overall_risk_classification."),
    sort_dir: str = Query("asc", description="asc or desc."),
):
    result = finding_service.list_findings(
        conn,
        repository_id=repository_id,
        algorithm=algorithm,
        overall_risk_classification=overall_risk_classification,
        confidence_classification=confidence_classification,
        quantum_vulnerability_status=quantum_vulnerability_status,
        evidence_source=evidence_source,
        language=language,
        search=search,
        page=page,
        page_size=page_size,
        sort_by=sort_by,
        sort_dir=sort_dir,
    )

    items = [
        FindingListItemSchema(
            finding=_finding_schema(item["finding"]),
            latest_overall_risk_classification=item["latest_overall_risk_classification"],
            latest_risk_assessment_state=item["latest_risk_assessment_state"],
            latest_confidence_classification=item["latest_confidence_classification"],
            latest_confidence_score=item["latest_confidence_score"],
            latest_quantum_urgency=item["latest_quantum_urgency"],
            latest_recommended_action=item["latest_recommended_action"],
            latest_migration_priority=item["latest_migration_priority"],
            latest_quantum_vulnerability_status=item["latest_quantum_vulnerability_status"],
        )
        for item in result["items"]
    ]
    total_pages = math.ceil(result["total"] / result["page_size"]) if result["total"] else 0
    return PaginatedResponse(
        items=items,
        pagination=PaginationMeta(
            page=result["page"], page_size=result["page_size"], total=result["total"], total_pages=total_pages
        ),
    )


@router.get("/{finding_id}", response_model=FindingDetailResponse)
def get_finding_detail(
    finding_id: str,
    conn: sqlite3.Connection = Depends(get_connection),
    snapshot_store: SnapshotStore = Depends(get_snapshot_store),
):
    detail = finding_service.get_finding_detail(conn, finding_id, snapshot_store=snapshot_store)
    if detail is None:
        raise NotFoundError(f"Finding '{finding_id}' does not exist.")
    return FindingDetailResponse(
        finding=_finding_schema(detail["finding"]),
        evidence=[EvidenceItemSchema(**e.to_dict()) for e in detail["evidence"]],
        risk_assessment=RiskAssessmentSchema(**detail["risk_assessment"].to_dict()) if detail["risk_assessment"] else None,
        pqc_recommendation=PQCRecommendationSchema(**detail["pqc_recommendation"].to_dict()) if detail["pqc_recommendation"] else None,
        migration_guidance=MigrationGuidanceSchema(**detail["migration_guidance"].to_dict()) if detail["migration_guidance"] else None,
        runtime=RuntimeComparisonResultSchema(**detail["runtime"].to_dict()),
    )


@router.get("/{finding_id}/evidence", response_model=List[EvidenceItemSchema])
def get_finding_evidence(finding_id: str, conn: sqlite3.Connection = Depends(get_connection)):
    if get_finding(conn, finding_id) is None:
        raise NotFoundError(f"Finding '{finding_id}' does not exist.")
    # get_evidence_for_finding() already preserves insertion order (ORDER BY
    # the surrogate id) -- no re-sorting or set conversion here.
    return [EvidenceItemSchema(**e.to_dict()) for e in get_evidence_for_finding(conn, finding_id)]


@router.get("/{finding_id}/risk", response_model=Optional[RiskAssessmentSchema])
def get_finding_risk(finding_id: str, conn: sqlite3.Connection = Depends(get_connection)):
    bundle = finding_service.get_finding_bundle(conn, finding_id)
    if bundle is None:
        raise NotFoundError(f"Finding '{finding_id}' does not exist.")
    if bundle["risk_assessment"] is None:
        return None
    return RiskAssessmentSchema(**bundle["risk_assessment"].to_dict())


@router.get("/{finding_id}/risk/history", response_model=List[RiskAssessmentSchema])
def get_finding_risk_history(finding_id: str, conn: sqlite3.Connection = Depends(get_connection)):
    history = finding_service.get_risk_history(conn, finding_id)
    if history is None:
        raise NotFoundError(f"Finding '{finding_id}' does not exist.")
    return [RiskAssessmentSchema(**r.to_dict()) for r in history]


@router.get("/{finding_id}/pqc", response_model=Optional[PQCRecommendationSchema])
def get_finding_pqc(finding_id: str, conn: sqlite3.Connection = Depends(get_connection)):
    bundle = finding_service.get_finding_bundle(conn, finding_id)
    if bundle is None:
        raise NotFoundError(f"Finding '{finding_id}' does not exist.")
    if bundle["pqc_recommendation"] is None:
        return None
    return PQCRecommendationSchema(**bundle["pqc_recommendation"].to_dict())


@router.get("/{finding_id}/pqc/history", response_model=List[PQCRecommendationSchema])
def get_finding_pqc_history(finding_id: str, conn: sqlite3.Connection = Depends(get_connection)):
    history = finding_service.get_pqc_history(conn, finding_id)
    if history is None:
        raise NotFoundError(f"Finding '{finding_id}' does not exist.")
    return [PQCRecommendationSchema(**p.to_dict()) for p in history]


@router.get("/{finding_id}/migration", response_model=MigrationGuidanceResponse)
def get_finding_migration(
    finding_id: str,
    conn: sqlite3.Connection = Depends(get_connection),
    snapshot_store: SnapshotStore = Depends(get_snapshot_store),
):
    result = finding_service.compose_migration_guidance(conn, finding_id, snapshot_store=snapshot_store)
    if result is None:
        raise NotFoundError(f"Finding '{finding_id}' does not exist.")
    guidance = result["migration_guidance"]
    return MigrationGuidanceResponse(
        finding_id=finding_id,
        migration_guidance=MigrationGuidanceSchema(**guidance.to_dict()) if guidance else None,
        unavailable_reason=result["unavailable_reason"],
    )


@router.get("/{finding_id}/runtime", response_model=RuntimeComparisonResultSchema)
def get_finding_runtime(
    finding_id: str,
    conn: sqlite3.Connection = Depends(get_connection),
    snapshot_store: SnapshotStore = Depends(get_snapshot_store),
):
    finding = get_finding(conn, finding_id)
    if finding is None:
        raise NotFoundError(f"Finding '{finding_id}' does not exist.")
    result = get_runtime_status_for_finding(finding, snapshot_store=snapshot_store)
    return RuntimeComparisonResultSchema(**result.to_dict())
