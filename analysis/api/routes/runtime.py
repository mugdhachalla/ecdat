"""Runtime routes: snapshots and drift (Steps 17, 19). Metadata only -- no payload contents exposed."""

from typing import List

from fastapi import APIRouter, Depends

from analysis.api.dependencies import get_snapshot_store
from analysis.api.errors import NotFoundError
from analysis.api.schemas.runtime import DriftReportSchema, SnapshotSummarySchema
from analysis.api.services import runtime_service
from analysis.intelligence.runtime.snapshots.store import SnapshotStore

router = APIRouter(prefix="/runtime", tags=["runtime"])


@router.get("/snapshots", response_model=List[SnapshotSummarySchema])
def list_snapshots(snapshot_store: SnapshotStore = Depends(get_snapshot_store)):
    return [SnapshotSummarySchema(**s) for s in runtime_service.list_snapshot_summaries(snapshot_store)]


@router.get("/snapshots/{snapshot_id}", response_model=SnapshotSummarySchema)
def get_snapshot(snapshot_id: str, snapshot_store: SnapshotStore = Depends(get_snapshot_store)):
    summary = runtime_service.get_snapshot_summary(snapshot_id, snapshot_store)
    if summary is None:
        raise NotFoundError(f"Snapshot '{snapshot_id}' does not exist.")
    return SnapshotSummarySchema(**summary)


@router.get("/drift", response_model=DriftReportSchema)
def get_drift(snapshot_store: SnapshotStore = Depends(get_snapshot_store)):
    report = runtime_service.get_latest_drift(snapshot_store)
    if report is None:
        raise NotFoundError("Fewer than two snapshots exist; drift cannot be computed yet.")
    return DriftReportSchema(**report.to_dict())
