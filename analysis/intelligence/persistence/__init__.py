"""
ECDAT Database and Persistence Layer.

A minimal SQLite persistence layer that stores the outputs of the existing
ECDAT intelligence pipeline (Discovery -> Evidence -> Confidence -> Risk ->
PQC) so the Dashboard and future Migration Guidance integration can consume
persistent data.

Architectural rule: INTELLIGENCE CALCULATES. DATABASE STORES. DASHBOARD READS.

This package contains no cryptographic detection, confidence calculation,
risk calculation, PQC mapping, or migration recommendation logic. It
consumes CryptoFinding, EvidenceItem, RiskAssessment, and PQCRecommendation
objects read-only and persists exactly what those engines produced.

See docs/database_persistence_specification.md for the full specification.
"""

from analysis.intelligence.persistence.database import (
    DEFAULT_DB_PATH,
    connect,
    create_database,
    transaction,
)
from analysis.intelligence.persistence.schema import create_schema
from analysis.intelligence.persistence.repositories import (
    get_repository,
    list_repositories,
    save_repository,
)
from analysis.intelligence.persistence.assets import (
    get_asset,
    get_assets_for_repository,
    save_asset,
)
from analysis.intelligence.persistence.findings import (
    get_finding,
    list_findings_for_asset,
    list_findings_for_repository,
    save_finding,
)
from analysis.intelligence.persistence.evidence import (
    get_evidence_for_finding,
    save_evidence_items,
)
from analysis.intelligence.persistence.risk import (
    get_latest_risk_assessment,
    list_risk_assessments_for_finding,
    save_risk_assessment,
)
from analysis.intelligence.persistence.pqc import (
    get_latest_pqc_recommendation,
    list_pqc_recommendations_for_finding,
    save_pqc_recommendation,
)
from analysis.intelligence.persistence.ingest import persist_analysis_result
from analysis.intelligence.persistence.queries import (
    get_finding_detail,
    get_repository_overview,
)

__all__ = [
    # Database / schema
    "DEFAULT_DB_PATH",
    "connect",
    "create_database",
    "create_schema",
    "transaction",
    # Repositories
    "save_repository",
    "get_repository",
    "list_repositories",
    # Assets
    "save_asset",
    "get_asset",
    "get_assets_for_repository",
    # Findings
    "save_finding",
    "get_finding",
    "list_findings_for_asset",
    "list_findings_for_repository",
    # Evidence
    "save_evidence_items",
    "get_evidence_for_finding",
    # Risk
    "save_risk_assessment",
    "get_latest_risk_assessment",
    "list_risk_assessments_for_finding",
    # PQC
    "save_pqc_recommendation",
    "get_latest_pqc_recommendation",
    "list_pqc_recommendations_for_finding",
    # Composed operations
    "persist_analysis_result",
    "get_finding_detail",
    "get_repository_overview",
]
