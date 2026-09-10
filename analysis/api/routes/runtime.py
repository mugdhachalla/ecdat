"""Runtime routes: snapshots and drift (Steps 17, 19). Metadata only -- no payload contents exposed."""

import sqlite3
from typing import List

from fastapi import APIRouter, Depends

from analysis.api.dependencies import get_connection
from analysis.api.errors import NotFoundError
from analysis.api.schemas.runtime import DriftReportSchema, SnapshotSummarySchema
from analysis.api.services import runtime_service

router = APIRouter(prefix="/runtime", tags=["runtime"])


@router.get("/snapshots", response_model=List[SnapshotSummarySchema])
def list_snapshots(conn: sqlite3.Connection = Depends(get_connection)):
    return [SnapshotSummarySchema(**s) for s in runtime_service.list_snapshot_summaries(conn)]


@router.get("/snapshots/{snapshot_id}", response_model=SnapshotSummarySchema)
def get_snapshot(snapshot_id: str, conn: sqlite3.Connection = Depends(get_connection)):
    summary = runtime_service.get_snapshot_summary(conn, snapshot_id)
    if summary is None:
        raise NotFoundError(f"Snapshot '{snapshot_id}' does not exist.")
    return SnapshotSummarySchema(**summary)


@router.get("/drift", response_model=DriftReportSchema)
def get_drift(conn: sqlite3.Connection = Depends(get_connection)):
    report = runtime_service.get_latest_drift(conn)
    if report is None:
        raise NotFoundError("Fewer than two snapshots exist; drift cannot be computed yet.")
    return DriftReportSchema(**report.to_dict())
