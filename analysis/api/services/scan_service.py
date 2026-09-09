"""
Scan orchestration service (Step 5/6).

No end-to-end orchestrator existed anywhere in ECDAT before this file (each
engine only had its own single-stage CLI main()) -- this is the "thinnest
orchestration layer necessary to compose the existing engines" the task
calls for. It calls each pipeline's already-existing public method in
sequence and hands the results to the existing persistence layer; it
contains no risk/confidence/PQC/migration decision logic of its own.

Flow: Discovery -> Evidence -> Confidence -> Risk -> PQC -> Persistence.
Migration Guidance is deliberately NOT run here (LOCKED DECISION 3: it is
computed on demand by finding_service, never persisted).
"""

from pathlib import Path
from typing import Any, List, Optional, Union

from analysis.discovery.repository_scanner import RepositoryScanner
from analysis.intelligence.confidence.pipeline import ConfidencePipeline
from analysis.intelligence.contracts.risk_contract import RiskContext
from analysis.intelligence.evidence.evidence_pipeline import EvidencePipeline
from analysis.intelligence.persistence.database import transaction
from analysis.intelligence.persistence.ids import compute_repository_id
from analysis.intelligence.persistence.ingest import persist_analysis_result
from analysis.intelligence.pqc.pipeline import PQCEngine
from analysis.intelligence.risk.pipeline import RiskEngine


class ScanResult:
    def __init__(self, repository_id: str, finding_ids: List[str]):
        self.repository_id = repository_id
        self.finding_ids = finding_ids

    @property
    def findings_count(self) -> int:
        return len(self.finding_ids)


def run_scan(
    conn: Any,
    repository_path: Union[str, Path],
    repository_name: str,
    risk_context: Optional[RiskContext] = None,
) -> ScanResult:
    """
    Run Discovery -> Evidence -> Confidence -> Risk -> PQC over
    `repository_path`, then persist every finding's complete result as one
    all-or-nothing transaction.

    `risk_context`: per LOCKED DECISION 1, None means "context genuinely
    unknown" and is passed straight through to RiskEngine -- never defaulted
    to LOW/INTERNAL/zero here or anywhere downstream.
    """
    root = Path(repository_path).resolve()

    findings = RepositoryScanner().scan_repository(root)

    evidence_results = EvidencePipeline().process_findings(findings, root)
    confidence_results = ConfidencePipeline().process_evidence_results(evidence_results)

    risk_engine = RiskEngine()
    risk_assessments = risk_engine.assess_batch(
        findings, confidence_results, default_context=risk_context
    )

    pqc_recommendations = PQCEngine().recommend_batch(findings, risk_assessments)

    finding_ids: List[str] = []
    # One outer transaction for the whole scan: persist_analysis_result's own
    # `with transaction(conn):` block composes into this one (see
    # analysis/intelligence/persistence/database.py's reentrant transaction()
    # docstring), so a failure partway through a scan leaves nothing committed
    # rather than a partially-persisted repository.
    with transaction(conn):
        for finding in findings:
            evidence_result = evidence_results.get(finding.id)
            evidence_items = evidence_result.evidence_items if evidence_result else ()
            finding_id = persist_analysis_result(
                conn,
                repository_name=repository_name,
                repository_path=str(root),
                finding=finding,
                evidence_items=evidence_items,
                risk_assessment=risk_assessments.get(finding.id),
                pqc_recommendation=pqc_recommendations.get(finding.id),
            )
            finding_ids.append(finding_id)

    return ScanResult(repository_id=compute_repository_id(str(root)), finding_ids=finding_ids)
