"""
Repository response schemas.

Authoritative source: analysis/intelligence/persistence/repositories.py
(save_repository/get_repository/list_repositories), which itself defines a
persistence-only "repository" concept -- Discovery has no Repository object
of its own (see that module's docstring).
"""

from typing import Optional

from pydantic import BaseModel


class RepositorySchema(BaseModel):
    id: str
    name: str
    path: str
    created_at: str
    last_scanned_at: Optional[str] = None


class RepositoryOverviewSchema(BaseModel):
    repository: RepositorySchema
    asset_count: int
    finding_count: int


class CreateRepositoryRequest(BaseModel):
    name: str
    path: str
