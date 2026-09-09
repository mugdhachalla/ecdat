"""Repository routes (Step 4)."""

import sqlite3

from fastapi import APIRouter, Depends

from analysis.api.dependencies import get_connection
from analysis.api.errors import NotFoundError
from analysis.api.schemas.repositories import (
    CreateRepositoryRequest,
    RepositoryOverviewSchema,
    RepositorySchema,
)
from analysis.api.services import repository_service

router = APIRouter(prefix="/repositories", tags=["repositories"])


@router.get("", response_model=list[RepositorySchema])
def list_repositories(conn: sqlite3.Connection = Depends(get_connection)):
    return [RepositorySchema(**r) for r in repository_service.list_all_repositories(conn)]


@router.get("/{repository_id}", response_model=RepositoryOverviewSchema)
def get_repository(repository_id: str, conn: sqlite3.Connection = Depends(get_connection)):
    overview = repository_service.get_repository_by_id(conn, repository_id)
    if overview is None:
        raise NotFoundError(f"Repository '{repository_id}' does not exist.")
    return RepositoryOverviewSchema(
        repository=RepositorySchema(**overview["repository"]),
        asset_count=overview["asset_count"],
        finding_count=overview["finding_count"],
    )


@router.post("", response_model=RepositorySchema, status_code=201)
def create_repository(body: CreateRepositoryRequest, conn: sqlite3.Connection = Depends(get_connection)):
    record = repository_service.create_repository(conn, body.name, body.path)
    return RepositorySchema(**record)
