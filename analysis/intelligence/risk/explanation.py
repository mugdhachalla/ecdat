"""
Deterministic Explanation Builder for ECDAT Risk Engine.

Authoritative source of truth: docs/risk_model_specification.md (Section 19)
Model Version: ECDAT_RISK_V1

Applies Single Responsibility Principle (SRP):
Responsible solely for generating auditable, deterministic, human-readable explanations
synthesizing the 9 required components without external dependencies or LLMs.
"""

from typing import Any, Sequence

from analysis.intelligence.contracts.evidence_contract import ConfidenceResult
from analysis.intelligence.contracts.risk_contract import RiskContext
from analysis.intelligence.risk.models import (
    EvaluatedContext,
    EvaluatedDecision,
    EvaluatedQuantum,
    EvaluatedSeverity,
)


class ExplanationBuilder:
    """
    Builds a deterministic 9-part structured explanation for a RiskAssessment.
    """

    def build_explanation(
        self,
        finding: Any,
        severity: EvaluatedSeverity,
        quantum: EvaluatedQuantum,
        contextual: EvaluatedContext,
        decision: EvaluatedDecision,
        confidence_result: ConfidenceResult,
        assessment_state: str,
        unknown_factors: Sequence[str],
        risk_context: RiskContext,
    ) -> str:
        """
        Assemble the 9 required audit explanation components into a human-readable narrative.

        1. Finding Summary
        2. Intrinsic Severity Justification
        3. Classical vs. Quantum Status
        4. Quantum Calculation Breakdown (Mosca / QER)
        5. Contextual Factor Breakdown (QU, BC, DS, EE)
        6. Contextual Priority Score
        7. Severity Floor & Matrix Mapping
        8. Evidential Confidence Status
        9. Unknown Disclosures & Assessment State
        """
        algo = getattr(finding, "algorithm", "UNKNOWN")
        op = getattr(finding, "operation", "UNKNOWN")
        file_path = getattr(finding, "file", "unknown_path")
        line = getattr(finding, "line", 0)

        # 1. Finding Summary
        part1 = f"[Finding Summary] Algorithm: {algo}, Operation: {op}, Location: {file_path}:{line}."

        # 2. Intrinsic Severity Justification
        if severity.policy_record is not None:
            part2 = (
                f"[Intrinsic Severity] Evaluated as {severity.severity_value} based on policy "
                f"reference '{severity.policy_record.policy_reference}'. {severity.policy_record.rationale}"
            )
        else:
            part2 = (
                f"[Intrinsic Severity] Evaluated as UNKNOWN. Algorithm '{algo}' is not recognized "
                "in the versioned policy registry."
            )

        # 3. Classical vs. Quantum Status
        if severity.policy_record is not None:
            c_stat = severity.policy_record.classical_status
            q_stat = severity.policy_record.quantum_status
            if severity.policy_record.is_quantum_vulnerable:
                part3 = (
                    f"[Security Status] Classical posture: '{c_stat}'. Quantum posture: '{q_stat}'. "
                    "Primitive is quantum-vulnerable to Shor's algorithm on a CRQC and subject to migration timelines."
                )
            else:
                part3 = (
                    f"[Security Status] Classical posture: '{c_stat}'. Quantum posture: '{q_stat}'. "
                    "Primitive is not quantum-vulnerable (maintains sufficient post-quantum / Grover margin)."
                )
        else:
            part3 = "[Security Status] Classical and quantum security posture are UNKNOWN."

        # 4. Quantum Calculation Breakdown
        if quantum.is_quantum_vulnerable:
            if quantum.quantum_exposure_ratio is not None:
                pl = risk_context.protection_lifetime
                mt = risk_context.migration_time
                qph = risk_context.quantum_planning_horizon
                part4 = (
                    f"[Quantum Calculation] Continuous Mosca Urgency: X={pl}y, Y={mt}y, Z={qph}y => "
                    f"QER = ({pl} + {mt}) / {qph} = {quantum.quantum_exposure_ratio:.4f}. "
                    f"Quantum Urgency Classification: {quantum.urgency_value}."
                )
            else:
                part4 = (
                    f"[Quantum Calculation] Quantum-vulnerable primitive with unquantified parameters "
                    f"({', '.join(quantum.missing_parameters)}). QER = None, Quantum Urgency = UNKNOWN."
                )
        else:
            part4 = (
                "[Quantum Calculation] Non-quantum-vulnerable primitive: QER = 0.00, "
                "Quantum Urgency = LOW."
            )

        # 5. Contextual Factor Breakdown
        rf = contextual.risk_factors
        part5 = (
            f"[Contextual Factors] Raw -> Normalized: "
            f"Quantum Urgency: {rf.quantum_urgency} ({rf.normalized_quantum_urgency}), "
            f"Business Criticality: {rf.business_criticality} ({rf.normalized_business_criticality}), "
            f"Data Sensitivity: {rf.data_sensitivity} ({rf.normalized_data_sensitivity}), "
            f"External Exposure: {rf.external_exposure} ({rf.normalized_external_exposure})."
        )

        # 6. Contextual Priority Score
        part6 = (
            f"[Contextual Priority] Score: {contextual.score:.4f}, "
            f"Classification: {contextual.classification_value}. {contextual.rationale}"
        )

        # 7. Severity Floor & Matrix Mapping
        part7 = (
            f"[Final Risk Decision] {decision.rationale} "
            f"Rule applied: {decision.matrix_rule}."
        )

        # 8. Evidential Confidence Status
        part8 = (
            f"[Evidential Confidence] Upstream Confidence Score: {confidence_result.confidence_score:.4f}, "
            f"Classification: {confidence_result.classification}. "
            f"Evidence sources: {', '.join(confidence_result.supporting_evidence)}."
        )

        # 9. Unknown Disclosures & Assessment State
        if unknown_factors:
            part9 = (
                f"[Assessment Assurance] State: {assessment_state}. Epistemic uncertainty detected; "
                f"missing/unquantified inputs: {', '.join(unknown_factors)}."
            )
        else:
            part9 = f"[Assessment Assurance] State: {assessment_state}. Complete context and evidential confidence confirmed."

        return " | ".join([part1, part2, part3, part4, part5, part6, part7, part8, part9])

