"""
Deterministic Migration Guidance Strategy for ECDAT Migration Guidance Engine.

Implements the core decision and policy-dispatch logic for ECDAT_MIGRATION_V1.
Strictly downstream of Discovery, Evidence, Confidence, Risk, PQC, and Runtime.

Invariants enforced:
1. PQCRecommendation is read-only.
2. Migration priority is passed through verbatim from PQCRecommendation.migration_priority.
3. Alternate candidates are copied verbatim from PQCRecommendation (sole policy exception: RSA KEY_GENERATION).
4. Confidence is orthogonal to recommended_target.
5. Classical and symmetric review do NOT invent replacement algorithms.
6. Deterministic 8-section explanation generated for every guidance result.
"""

from typing import Any, Dict, List, Optional, Sequence, Tuple

from analysis.intelligence.migration.base import MigrationGuidanceStrategy
from analysis.intelligence.migration.explanation import build_explanation
from analysis.intelligence.migration.models import (
    GuidanceType,
    MIGRATION_MODEL_VERSION,
    MigrationGuidance,
    MigrationPriority,
    MigrationStrategy,
    RuntimeStatus,
)
from analysis.intelligence.migration.policies.classical import build_classical_guidance
from analysis.intelligence.migration.policies.key_establishment import (
    build_key_establishment_guidance,
)
from analysis.intelligence.migration.policies.signature import build_signature_guidance
from analysis.intelligence.migration.policies.symmetric import build_symmetric_guidance
from analysis.intelligence.migration.runtime_adapter import adapt_runtime_status


class DeterministicMigrationStrategy(MigrationGuidanceStrategy):
    """
    Concrete implementation of MigrationGuidanceStrategy for ECDAT_MIGRATION_V1.
    """

    @property
    def strategy_name(self) -> str:
        return "DeterministicMigrationStrategy"

    @property
    def model_version(self) -> str:
        return MIGRATION_MODEL_VERSION

    def generate_guidance(
        self,
        finding: Any,
        confidence: Any,
        risk_assessment: Any,
        pqc_recommendation: Any,
        runtime_status: Optional[Any] = None,
    ) -> MigrationGuidance:
        """
        Produce deterministic migration guidance for a cryptographic finding.
        """
        # 1. Extract finding attributes
        finding_id = str(
            getattr(finding, "id", None)
            or getattr(pqc_recommendation, "finding_id", None)
            or getattr(risk_assessment, "finding_id", "")
        ).strip()
        if not finding_id:
            raise ValueError("MigrationGuidance requires a valid non-empty finding_id.")

        algorithm = str(
            getattr(finding, "algorithm", getattr(pqc_recommendation, "input_algorithm", ""))
        ).strip()
        variant = getattr(finding, "variant", getattr(pqc_recommendation, "input_variant", None))
        operation = str(
            getattr(finding, "operation", getattr(pqc_recommendation, "input_operation", ""))
        ).strip().upper()
        purpose = str(getattr(finding, "purpose", "UNKNOWN")).strip().upper()

        # Resolve location string
        file_path = str(getattr(finding, "file", "") or "").strip()
        line_no = getattr(finding, "line", None)
        if file_path and line_no:
            location = f"{file_path}:{line_no}"
        elif file_path:
            location = file_path
        elif line_no:
            location = f"line {line_no}"
        else:
            location = str(getattr(finding, "location", "") or "").strip()

        # 2. Extract PQC recommendation attributes (read-only)
        pqc_action = str(getattr(pqc_recommendation, "recommended_action", "")).strip()
        pqc_priority = str(
            getattr(pqc_recommendation, "migration_priority", MigrationPriority.NOT_APPLICABLE.value)
        ).strip().upper()
        pqc_candidates = tuple(getattr(pqc_recommendation, "alternate_candidates", ()))
        pqc_manual_review = bool(getattr(pqc_recommendation, "requires_manual_review", False))
        pqc_unknowns = tuple(getattr(pqc_recommendation, "unknown_factors", ()))

        # 3. Extract Confidence & Risk attributes (read-only)
        confidence_score = float(
            getattr(confidence, "confidence_score", getattr(pqc_recommendation, "confidence_score", 0.0))
        )
        confidence_classification = str(
            getattr(confidence, "classification", getattr(pqc_recommendation, "confidence_classification", "UNKNOWN"))
        ).strip().upper()
        risk_assessment_state = str(
            getattr(risk_assessment, "assessment_state", getattr(pqc_recommendation, "risk_assessment_state", "UNCERTAIN"))
        ).strip().upper()

        # 4. Adapt runtime status
        adapted_runtime = adapt_runtime_status(runtime_status)

        # 5. Policy dispatch
        algo_upper = algorithm.upper()
        op_upper = operation.upper()

        unknown_factors: List[str] = list(pqc_unknowns)
        manual_review_required = pqc_manual_review

        # Case: Unknown algorithm
        if algo_upper in ("UNKNOWN", "") or pqc_action == "UNKNOWN_ALGORITHM":
            guidance_data = {
                "guidance_type": GuidanceType.MANUAL_REVIEW.value,
                "recommended_target": None,
                "alternate_targets": (),
                "migration_strategy": MigrationStrategy.NOT_APPLICABLE.value,
                "recommended_actions": (
                    "Investigate source code and build configuration to identify the actual algorithm.",
                    "Update ECDAT discovery or normalization rules once identified.",
                ),
                "pre_migration_checks": (
                    "Confirm algorithm identity from developer documentation or implementation.",
                ),
                "compatibility_considerations": (
                    "Cannot evaluate compatibility without verified algorithm identity.",
                ),
                "validation_steps": (
                    "Perform ECDAT static rescan after resolving algorithm identity.",
                ),
                "policy_references": (),
            }
            manual_review_required = True
            if "input_algorithm" not in unknown_factors:
                unknown_factors.append("input_algorithm")

        # Case: Unknown operation
        elif op_upper in ("UNKNOWN", "") or pqc_action == "UNKNOWN_OPERATION":
            guidance_data = {
                "guidance_type": GuidanceType.MANUAL_REVIEW.value,
                "recommended_target": None,
                "alternate_targets": (),
                "migration_strategy": MigrationStrategy.NOT_APPLICABLE.value,
                "recommended_actions": (
                    "Inspect calling context to determine the specific cryptographic operation.",
                    "Assess whether the primitive performs signature, encryption, key agreement, or hashing.",
                ),
                "pre_migration_checks": (
                    "Verify API semantics and parameter usage at call site.",
                ),
                "compatibility_considerations": (
                    "Operation ambiguity prevents determining protocol compatibility requirements.",
                ),
                "validation_steps": (
                    "Perform ECDAT static rescan after resolving operation role.",
                ),
                "policy_references": (),
            }
            manual_review_required = True
            if "input_operation" not in unknown_factors:
                unknown_factors.append("input_operation")

        # Case: Unsupported combination
        elif pqc_action == "UNSUPPORTED_COMBINATION":
            guidance_data = {
                "guidance_type": GuidanceType.UNSUPPORTED.value,
                "recommended_target": None,
                "alternate_targets": (),
                "migration_strategy": MigrationStrategy.NOT_APPLICABLE.value,
                "recommended_actions": (
                    "Evaluate cryptographic architecture to eliminate unsupported primitive/operation pairing.",
                    "Refactor application to use standard cryptographic constructions.",
                ),
                "pre_migration_checks": (
                    "Review architectural design rationale for unsupported primitive combination.",
                ),
                "compatibility_considerations": (
                    "Non-standard pairings present interoperability and security vulnerabilities.",
                ),
                "validation_steps": (
                    "Refactor to standard primitive and verify with ECDAT static rescan.",
                ),
                "policy_references": (),
            }
            manual_review_required = True
            if "unsupported_combination" not in unknown_factors:
                unknown_factors.append("unsupported_combination")

        # Case: RSA KEY_GENERATION (ambiguous role policy decision)
        elif algo_upper == "RSA" and op_upper == "KEY_GENERATION":
            guidance_data = {
                "guidance_type": GuidanceType.MANUAL_REVIEW.value,
                "recommended_target": None,
                "alternate_targets": ("ML-KEM", "ML-DSA"),
                "migration_strategy": MigrationStrategy.NOT_APPLICABLE.value,
                "recommended_actions": (
                    "Inspect calling code to determine whether generated RSA keys are used for digital signatures or key transport/encryption.",
                    "Once the key usage is identified, evaluate against signature or key establishment migration guidance.",
                ),
                "pre_migration_checks": (
                    "Identify all downstream consumers of the generated key pair.",
                ),
                "compatibility_considerations": (
                    "Signature and key encapsulation migration paths have distinct wire format and protocol requirements.",
                ),
                "validation_steps": (
                    "Verify key usage in source code and re-scan with ECDAT.",
                ),
                "policy_references": (
                    "NIST IR 8547",
                    "FIPS 203 (ML-KEM)",
                    "FIPS 204 (ML-DSA)",
                ),
            }
            manual_review_required = True
            if "cryptographic_role" not in unknown_factors:
                unknown_factors.append("cryptographic_role")

        # Case: Classical remediation primitives (MD5, SHA1, DES, TripleDES)
        elif algo_upper in ("MD5", "SHA1", "DES", "TRIPLEDES") or pqc_action == "NOT_APPLICABLE_CLASSICAL_WEAKNESS_ONLY":
            guidance_data = build_classical_guidance(algorithm, operation, pqc_recommendation)

        # Case: Symmetric ciphers (AES)
        elif algo_upper == "AES" or pqc_action in ("NO_PQC_MIGRATION_REQUIRED", "SYMMETRIC_KEY_LENGTH_REVIEW"):
            guidance_data = build_symmetric_guidance(algorithm, variant, operation, pqc_recommendation)

        # Case: Digital signatures (RSA SIGN/VERIFY, ECDSA SIGN/VERIFY/KEY_GEN)
        elif (
            (algo_upper in ("RSA", "ECDSA") and op_upper in ("SIGN", "VERIFY"))
            or (algo_upper == "ECDSA" and op_upper == "KEY_GENERATION")
            or (pqc_action in ("MIGRATE_TO_PQC", "MIGRATE_TO_SIGNATURE_PQC") and getattr(pqc_recommendation, "primary_candidate", "") == "ML-DSA")
        ):
            guidance_data = build_signature_guidance(algorithm, operation, pqc_recommendation)

        # Case: Key agreement / asymmetric encryption (RSA ENCRYPT/DECRYPT, ECDH KEY_AGREEMENT/KEY_GEN)
        elif (
            (algo_upper in ("RSA", "ECDH") and op_upper in ("ENCRYPT", "DECRYPT", "KEY_AGREEMENT"))
            or (algo_upper == "ECDH" and op_upper == "KEY_GENERATION")
            or (pqc_action in ("MIGRATE_TO_PQC", "MIGRATE_TO_KEY_ESTABLISHMENT_PQC") and getattr(pqc_recommendation, "primary_candidate", "") == "ML-KEM")
        ):
            guidance_data = build_key_establishment_guidance(algorithm, operation, pqc_recommendation)

        # General fallback
        else:
            guidance_data = {
                "guidance_type": GuidanceType.MANUAL_REVIEW.value,
                "recommended_target": getattr(pqc_recommendation, "primary_candidate", None),
                "alternate_targets": tuple(pqc_candidates),
                "migration_strategy": getattr(pqc_recommendation, "migration_strategy", MigrationStrategy.NOT_APPLICABLE.value),
                "recommended_actions": (
                    "Review cryptographic finding and upstream intelligence.",
                ),
                "pre_migration_checks": (
                    "Confirm cryptographic role and parameters.",
                ),
                "compatibility_considerations": (
                    "Assess compatibility requirements.",
                ),
                "validation_steps": (
                    "Perform ECDAT rescan after review.",
                ),
                "policy_references": tuple(getattr(pqc_recommendation, "policy_references", ())),
            }
            manual_review_required = True

        # 6. Strict Migration Priority Pass-through (NEVER recalculated)
        migration_priority = pqc_priority

        # 7. Strict Alternate Candidates Pass-through (except RSA KEY_GENERATION policy decision)
        if not (algo_upper == "RSA" and op_upper == "KEY_GENERATION"):
            alternate_targets = tuple(pqc_candidates)
        else:
            alternate_targets = tuple(guidance_data.get("alternate_targets", ("ML-KEM", "ML-DSA")))

        recommended_target = guidance_data.get("recommended_target")

        # 8. Confidence Orthogonality: NEVER modify recommended_target
        actions = list(guidance_data.get("recommended_actions", ()))
        checks = list(guidance_data.get("pre_migration_checks", ()))
        compat = list(guidance_data.get("compatibility_considerations", ()))
        val_steps = list(guidance_data.get("validation_steps", ()))
        policy_refs = list(guidance_data.get("policy_references", ()))

        if confidence_classification in ("POSSIBLE", "UNKNOWN") or confidence_score < 0.6:
            manual_review_required = True
            checks.append("Verify cryptographic finding in source code before implementation due to uncertain evidential confidence.")
            if "evidential_confidence" not in unknown_factors:
                unknown_factors.append("evidential_confidence")

        # 9. Risk assessment state check
        if risk_assessment_state == "UNCERTAIN":
            manual_review_required = True
            if "risk_assessment_state" not in unknown_factors:
                unknown_factors.append("risk_assessment_state")

        # 10. Runtime context integration
        if adapted_runtime == RuntimeStatus.CORROBORATED.value:
            val_steps.append("Perform runtime handshake and traffic verification against live endpoints as part of completion criteria.")
        elif adapted_runtime == RuntimeStatus.SHADOW.value:
            checks.append("Investigate inactive, conditional, test, fallback, or unexercised code paths since cryptography was not observed during runtime window.")
        elif adapted_runtime == RuntimeStatus.RUNTIME_ONLY.value:
            manual_review_required = True
            guidance_data["guidance_type"] = GuidanceType.MANUAL_REVIEW.value
            guidance_data["migration_strategy"] = MigrationStrategy.NOT_APPLICABLE.value
            recommended_target = None
            if "static_code_mapping" not in unknown_factors:
                unknown_factors.append("static_code_mapping")
            actions.append("Investigate generated code, external dependencies, configuration, or unsupported static surfaces for the observed runtime cryptography.")
        elif adapted_runtime == RuntimeStatus.MISMATCH.value:
            manual_review_required = True
            if "runtime_discrepancy" not in unknown_factors:
                unknown_factors.append("runtime_discrepancy")
            actions.append("Investigate and resolve discrepancy between static code finding and runtime observation.")

        # Deduplicate and sort/freeze collections
        final_actions = tuple(dict.fromkeys(actions))
        final_checks = tuple(dict.fromkeys(checks))
        final_compat = tuple(dict.fromkeys(compat))
        final_val_steps = tuple(dict.fromkeys(val_steps))
        final_unknowns = tuple(sorted(set(unknown_factors)))
        final_policy_refs = tuple(dict.fromkeys(policy_refs))

        # 11. Explanation generation
        explanation = build_explanation(
            finding_id=finding_id,
            algorithm=algorithm,
            variant=variant,
            operation=operation,
            purpose=purpose,
            location=location,
            guidance_type=guidance_data["guidance_type"],
            recommended_target=recommended_target,
            alternate_targets=alternate_targets,
            migration_strategy=guidance_data["migration_strategy"],
            migration_priority=migration_priority,
            recommended_actions=final_actions,
            pre_migration_checks=final_checks,
            compatibility_considerations=final_compat,
            validation_steps=final_val_steps,
            runtime_status=adapted_runtime,
            manual_review_required=manual_review_required,
            confidence_score=confidence_score,
            confidence_classification=confidence_classification,
            risk_assessment_state=risk_assessment_state,
            unknown_factors=final_unknowns,
            policy_references=final_policy_refs,
        )

        # 12. Construct immutable MigrationGuidance
        return MigrationGuidance(
            finding_id=finding_id,
            model_version=MIGRATION_MODEL_VERSION,
            current_algorithm=algorithm,
            current_variant=variant,
            current_operation=operation,
            current_purpose=purpose,
            current_location=location,
            guidance_type=guidance_data["guidance_type"],
            recommended_target=recommended_target,
            alternate_targets=alternate_targets,
            migration_strategy=guidance_data["migration_strategy"],
            migration_priority=migration_priority,
            recommended_actions=final_actions,
            pre_migration_checks=final_checks,
            compatibility_considerations=final_compat,
            validation_steps=final_val_steps,
            runtime_status=adapted_runtime,
            manual_review_required=manual_review_required,
            confidence_score=confidence_score,
            confidence_classification=confidence_classification,
            risk_assessment_state=risk_assessment_state,
            unknown_factors=final_unknowns,
            policy_references=final_policy_refs,
            explanation=explanation,
        )
