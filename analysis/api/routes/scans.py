"""Scan orchestration route (Step 5)."""

import sqlite3
from pathlib import Path

from fastapi import APIRouter, Depends

from analysis.api.dependencies import get_connection
from analysis.api.errors import InvalidRequestError
from analysis.api.schemas.scans import ScanRequest, ScanResponse
from analysis.api.services import scan_service
from analysis.intelligence.contracts.risk_contract import RiskContext

router = APIRouter(prefix="/scans", tags=["scans"])


@router.post("", response_model=ScanResponse, status_code=201)
def create_scan(body: ScanRequest, conn: sqlite3.Connection = Depends(get_connection)):
    root = Path(body.repository_path)
    if not root.exists() or not root.is_dir():
        raise InvalidRequestError(
            f"repository_path '{body.repository_path}' does not exist or is not a directory."
        )

    repository_name = body.repository_name or root.resolve().name or "unnamed-repository"

    risk_context = None
    risk_context_provided = body.risk_context is not None
    if risk_context_provided:
        # RiskContext.__post_init__ validates ranges/enum values itself and
        # raises ValueError on anything invalid -- surfaced as 422 by
        # analysis/api/errors.py, never silently coerced.
        risk_context = RiskContext(**body.risk_context.model_dump())

    result = scan_service.run_scan(
        conn,
        repository_path=body.repository_path,
        repository_name=repository_name,
        risk_context=risk_context,
    )

    return ScanResponse(
        repository_id=result.repository_id,
        repository_name=repository_name,
        findings_count=result.findings_count,
        finding_ids=result.finding_ids,
        risk_context_provided=risk_context_provided,
        status="COMPLETED",
    )
