"""
PQCRecommendation persistence for ECDAT: maps PQCRecommendation <-> `recommendations` rows.

Authoritative contract: analysis/intelligence/contracts/pqc_contract.py
(PQCRecommendation), model version ECDAT_PQC_V1.

This module stores exactly what the PQC Engine produced. It performs NO
PQC decision logic of any kind -- no quantum vulnerability classification,
no ML-KEM/ML-DSA/SLH-DSA selection, no migration strategy logic exists
anywhere in this file. Every save inserts a new historical row
(append-only), mirroring risk.py: a finding may have many historical PQC
recommendations over time as the engine or upstream inputs evolve.
"""

from datetime import datetime, timezone
import sqlite3
from typing import Any, Dict, List, Optional

from analysis.intelligence.contracts.pqc_contract import PQCRecommendation
from analysis.intelligence.persistence.database import transaction
from analysis.intelligence.persistence.serialization import dumps_list, loads_list


def pqc_recommendation_to_record(recommendation: PQCRecommendation) -> Dict[str, Any]:
    """Map a PQCRecommendation to a persistence record. Copies values verbatim; decides nothing."""
    return {
        "finding_id": recommendation.finding_id,
        "model_version": recommendation.model_version,
        "input_algorithm": recommendation.input_algorithm,
        "input_variant": recommendation.input_variant,
        "input_operation": recommendation.input_operation,
        "quantum_vulnerability_status": recommendation.quantum_vulnerability_status,
        "recommended_action": recommendation.recommended_action,
        "primary_candidate": recommendation.primary_candidate,
        "alternate_candidates": dumps_list(recommendation.alternate_candidates),
        "migration_strategy": recommendation.migration_strategy,
        "migration_priority": recommendation.migration_priority,
        "risk_assessment_state": recommendation.risk_assessment_state,
        "confidence_score": recommendation.confidence_score,
        "confidence_classification": recommendation.confidence_classification,
        "requires_manual_review": 1 if recommendation.requires_manual_review else 0,
        "policy_references": dumps_list(recommendation.policy_references),
        "unknown_factors": dumps_list(recommendation.unknown_factors),
        "explanation": recommendation.explanation,
    }


def record_to_pqc_recommendation(record: Dict[str, Any]) -> PQCRecommendation:
    """Reconstruct a PQCRecommendation from a persisted record."""
    return PQCRecommendation(
        finding_id=record["finding_id"],
        input_algorithm=record["input_algorithm"],
        input_variant=record["input_variant"],
        input_operation=record["input_operation"],
        quantum_vulnerability_status=record["quantum_vulnerability_status"],
        recommended_action=record["recommended_action"],
        primary_candidate=record["primary_candidate"],
        migration_strategy=record["migration_strategy"],
        migration_priority=record["migration_priority"],
        risk_assessment_state=record["risk_assessment_state"],
        confidence_score=record["confidence_score"],
        confidence_classification=record["confidence_classification"],
        requires_manual_review=bool(record["requires_manual_review"]),
        explanation=record["explanation"],
        alternate_candidates=loads_list(record["alternate_candidates"]),
        policy_references=loads_list(record["policy_references"]),
        unknown_factors=loads_list(record["unknown_factors"]),
        model_version=record["model_version"],
    )


def save_pqc_recommendation(conn: sqlite3.Connection, recommendation: PQCRecommendation) -> int:
    """
    Insert a new historical PQCRecommendation row for its finding_id.

    Never updates or overwrites a prior row. Returns the new row's surrogate id.
    """
    record = pqc_recommendation_to_record(recommendation)
    now = datetime.now(timezone.utc).isoformat()

    with transaction(conn):
        cur = conn.execute(
            """
            INSERT INTO recommendations (
                finding_id, model_version, input_algorithm, input_variant, input_operation,
                quantum_vulnerability_status, recommended_action, primary_candidate,
                alternate_candidates, migration_strategy, migration_priority,
                risk_assessment_state, confidence_score, confidence_classification,
                requires_manual_review, policy_references, unknown_factors, explanation, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record["finding_id"], record["model_version"], record["input_algorithm"],
                record["input_variant"], record["input_operation"], record["quantum_vulnerability_status"],
                record["recommended_action"], record["primary_candidate"], record["alternate_candidates"],
                record["migration_strategy"], record["migration_priority"], record["risk_assessment_state"],
                record["confidence_score"], record["confidence_classification"], record["requires_manual_review"],
                record["policy_references"], record["unknown_factors"], record["explanation"], now,
            ),
        )
        return cur.lastrowid


def get_latest_pqc_recommendation(conn: sqlite3.Connection, finding_id: str) -> Optional[PQCRecommendation]:
    """Retrieve the most recently persisted PQCRecommendation for a finding, or None."""
    row = conn.execute(
        "SELECT * FROM recommendations WHERE finding_id = ? ORDER BY id DESC LIMIT 1",
        (finding_id,),
    ).fetchone()
    return record_to_pqc_recommendation(dict(row)) if row else None


def list_pqc_recommendations_for_finding(conn: sqlite3.Connection, finding_id: str) -> List[PQCRecommendation]:
    """List the full PQCRecommendation history for a finding, oldest first."""
    rows = conn.execute(
        "SELECT * FROM recommendations WHERE finding_id = ? ORDER BY id", (finding_id,)
    ).fetchall()
    return [record_to_pqc_recommendation(dict(r)) for r in rows]
