"""Dashboard summary route (Step 13)."""

import sqlite3
from typing import Optional

from fastapi import APIRouter, Depends

from analysis.api.dependencies import get_connection
from analysis.api.schemas.dashboard import DashboardSummarySchema
from analysis.api.services import dashboard_service

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/summary", response_model=DashboardSummarySchema)
def get_dashboard_summary(repository_id: Optional[str] = None, conn: sqlite3.Connection = Depends(get_connection)):
    return DashboardSummarySchema(**dashboard_service.get_summary(conn, repository_id=repository_id))
