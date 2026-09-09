"""
RiskAssessment persistence for ECDAT: maps RiskAssessment <-> `risk_assessments` rows.

Authoritative contract: analysis/intelligence/contracts/risk_contract.py
(RiskAssessment, RiskFactors), model version ECDAT_RISK_V1.

This module stores exactly what the Risk Engine produced. It performs NO
risk calculation of any kind -- no severity, urgency, QER, contextual
priority, or overall risk logic exists anywhere in this file. Every save
inserts a new historical row (append-only): a finding may have many
historical risk assessments over time, per
docs/risk_model_specification.md Section 17 ("a simple insert per analysis
run is acceptable" -- overwriting would destroy useful model history).
"""

from datetime import datetime, timezone
import sqlite3
from typing import Any, Dict, List, Optional

from analysis.intelligence.contracts.risk_contract import RiskAssessment, RiskFactors
from analysis.intelligence.persistence.database import transaction
from analysis.intelligence.persistence.serialization import dumps_dict, dumps_list, loads_dict, loads_list


def risk_assessment_to_record(assessment: RiskAssessment) -> Dict[str, Any]:
    """Map a RiskAssessment to a persistence record. Copies values verbatim; computes nothing."""
    return {
        "finding_id": assessment.finding_id,
        "model_version": assessment.model_version,
        "cryptographic_severity": assessment.cryptographic_severity,
        "quantum_urgency": assessment.quantum_urgency,
        "quantum_exposure_ratio": assessment.quantum_exposure_ratio,
        "contextual_priority_score": assessment.contextual_priority_score,
        "contextual_priority_classification": assessment.contextual_priority_classification,
        "overall_risk_classification": assessment.overall_risk_classification,
        "confidence_score": assessment.confidence_score,
        "confidence_classification": assessment.confidence_classification,
        "assessment_state": assessment.assessment_state,
        "risk_factors": dumps_dict(assessment.risk_factors.to_dict()),
        "unknown_factors": dumps_list(assessment.unknown_factors),
        "explanation": assessment.explanation,
    }


def record_to_risk_assessment(record: Dict[str, Any]) -> RiskAssessment:
    """Reconstruct a RiskAssessment from a persisted record."""
    return RiskAssessment(
        finding_id=record["finding_id"],
        model_version=record["model_version"],
        cryptographic_severity=record["cryptographic_severity"],
        quantum_urgency=record["quantum_urgency"],
        quantum_exposure_ratio=record["quantum_exposure_ratio"],
        contextual_priority_score=record["contextual_priority_score"],
        contextual_priority_classification=record["contextual_priority_classification"],
        overall_risk_classification=record["overall_risk_classification"],
        confidence_score=record["confidence_score"],
        confidence_classification=record["confidence_classification"],
        assessment_state=record["assessment_state"],
        risk_factors=RiskFactors.from_dict(loads_dict(record["risk_factors"])),
        unknown_factors=loads_list(record["unknown_factors"]),
        explanation=record["explanation"],
    )


def save_risk_assessment(conn: sqlite3.Connection, assessment: RiskAssessment) -> int:
    """
    Insert a new historical RiskAssessment row for its finding_id.

    Never updates or overwrites a prior row -- this is intentional history,
    not a mutable "current state" record. Returns the new row's surrogate id.
    """
    record = risk_assessment_to_record(assessment)
    now = datetime.now(timezone.utc).isoformat()

    with transaction(conn):
        cur = conn.execute(
            """
            INSERT INTO risk_assessments (
                finding_id, model_version, cryptographic_severity, quantum_urgency,
                quantum_exposure_ratio, contextual_priority_score, contextual_priority_classification,
                overall_risk_classification, confidence_score, confidence_classification,
                assessment_state, risk_factors, unknown_factors, explanation, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record["finding_id"], record["model_version"], record["cryptographic_severity"],
                record["quantum_urgency"], record["quantum_exposure_ratio"], record["contextual_priority_score"],
                record["contextual_priority_classification"], record["overall_risk_classification"],
                record["confidence_score"], record["confidence_classification"], record["assessment_state"],
                record["risk_factors"], record["unknown_factors"], record["explanation"], now,
            ),
        )
        return cur.lastrowid


def get_latest_risk_assessment(conn: sqlite3.Connection, finding_id: str) -> Optional[RiskAssessment]:
    """Retrieve the most recently persisted RiskAssessment for a finding, or None."""
    row = conn.execute(
        "SELECT * FROM risk_assessments WHERE finding_id = ? ORDER BY id DESC LIMIT 1",
        (finding_id,),
    ).fetchone()
    return record_to_risk_assessment(dict(row)) if row else None


def list_risk_assessments_for_finding(conn: sqlite3.Connection, finding_id: str) -> List[RiskAssessment]:
    """List the full RiskAssessment history for a finding, oldest first."""
    rows = conn.execute(
        "SELECT * FROM risk_assessments WHERE finding_id = ? ORDER BY id", (finding_id,)
    ).fetchall()
    return [record_to_risk_assessment(dict(r)) for r in rows]
