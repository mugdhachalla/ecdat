"""
Deterministic Explanation Builder for ECDAT Migration Guidance Engine.

Constructs structured, human-readable explanations conforming strictly to the
8-section template specified in ECDAT_MIGRATION_V1.

Advisory disclaimer is appended verbatim:
"ECDAT provides advisory migration guidance only and does not perform cryptographic
implementation, key generation, signing, encryption, source modification, or production
configuration changes."
"""

from typing import Optional, Sequence

ADVISORY_DISCLAIMER: str = (
    "ECDAT provides advisory migration guidance only and does not perform "
    "cryptographic implementation, key generation, signing, encryption, "
    "source modification, or production configuration changes."
)


def build_explanation(
    finding_id: str,
    algorithm: str,
    variant: Optional[str],
    operation: str,
    purpose: str,
    location: str,
    guidance_type: str,
    recommended_target: Optional[str],
    alternate_targets: Sequence[str],
    migration_strategy: str,
    migration_priority: str,
    recommended_actions: Sequence[str],
    pre_migration_checks: Sequence[str],
    compatibility_considerations: Sequence[str],
    validation_steps: Sequence[str],
    runtime_status: str,
    manual_review_required: bool,
    confidence_score: float,
    confidence_classification: str,
    risk_assessment_state: str,
    unknown_factors: Sequence[str],
    policy_references: Sequence[str],
) -> str:
    """
    Construct a deterministic 8-section explanation for MigrationGuidance.
    """
    sections = []

    # Section 1: Finding Summary
    var_str = f" (variant: {variant})" if variant else ""
    loc_str = f" at {location}" if location else ""
    sections.append(
        f"1. Finding Summary:\n"
        f"Finding {finding_id} identifies {algorithm}{var_str} performing {operation} "
        f"for {purpose}{loc_str}."
    )

    # Section 2: Current Cryptographic Role
    if algorithm.upper() == "RSA" and operation.upper() == "KEY_GENERATION":
        role_desc = (
            "Cryptographic role is ambiguous. Key generation alone does not determine "
            "whether the generated RSA key pair is utilized for digital signatures "
            "or key transport/encryption."
        )
    elif operation.upper() in ("SIGN", "VERIFY"):
        role_desc = f"{algorithm} is utilized for digital signature authentication and integrity verification."
    elif operation.upper() in ("ENCRYPT", "DECRYPT"):
        role_desc = f"{algorithm} is utilized for data encryption/decryption or key encapsulation."
    elif operation.upper() == "KEY_AGREEMENT":
        role_desc = f"{algorithm} is utilized for shared secret establishment over an insecure channel."
    elif operation.upper() == "KEY_GENERATION":
        role_desc = f"{algorithm} is utilized for asymmetric key pair generation."
    elif operation.upper() == "HASH":
        role_desc = f"{algorithm} is utilized for cryptographic hashing and digest computation."
    else:
        role_desc = f"{algorithm} is utilized for {operation} operations."
    sections.append(f"2. Current Cryptographic Role:\n{role_desc}")

    # Section 3: Risk and Migration Priority Context
    sections.append(
        f"3. Risk and Migration Priority Context:\n"
        f"Migration priority is {migration_priority}, passed through directly from upstream "
        f"PQC and risk intelligence. Assessment assurance state is {risk_assessment_state}. "
        f"Evidential confidence is {confidence_classification} (score: {confidence_score:.4f})."
    )

    # Section 4: Recommended Target
    if recommended_target:
        target_desc = f"Primary recommended target is {recommended_target} (strategy: {migration_strategy})."
        if alternate_targets:
            target_desc += f" Alternate candidates surfaced: {', '.join(alternate_targets)}."
    elif alternate_targets:
        target_desc = (
            f"No single primary target is assigned due to role ambiguity. "
            f"Evaluated alternate candidates: {', '.join(alternate_targets)}."
        )
    else:
        target_desc = (
            f"No automatic target is assigned for guidance type {guidance_type}. "
            f"The appropriate modern replacement or configuration must be selected based on application context."
        )
    sections.append(f"4. Recommended Target:\n{target_desc}")

    # Section 5: Reason for Guidance
    if guidance_type == "DIRECT_PQC_MIGRATION":
        reason = (
            f"{algorithm} is quantum-vulnerable under Shor's algorithm for signature operations. "
            f"Direct migration to a NIST FIPS 204 standardized post-quantum algorithm is advised."
        )
    elif guidance_type == "HYBRID_TRANSITION":
        reason = (
            f"{algorithm} is quantum-vulnerable for key establishment. A hybrid transition combining "
            f"classical mechanisms with post-quantum key encapsulation (FIPS 203) provides backward "
            f"compatibility while defending against 'Harvest Now, Decrypt Later' threats."
        )
    elif guidance_type == "SYMMETRIC_KEY_REVIEW":
        reason = (
            f"{algorithm} symmetric key length is below 256 bits or unspecified. Grover's algorithm "
            f"effectively halves symmetric security margins. Review is required to determine whether "
            f"an upgrade to a 256-bit key length is warranted."
        )
    elif guidance_type == "CLASSICAL_REMEDIATION":
        reason = (
            f"{algorithm} has known classical cryptographic weaknesses (e.g. collision or key-size vulnerabilities). "
            f"Remediation is required independently of quantum threats."
        )
    elif guidance_type == "NO_ACTION":
        reason = (
            f"{algorithm} provides adequate security under current post-quantum guidelines (e.g. 128-bit quantum security margin). "
            f"No migration action is required at this time."
        )
    elif guidance_type == "UNSUPPORTED":
        reason = f"The combination of {algorithm} with operation {operation} is unsupported or structurally incompatible."
    else:
        reason = "Manual assessment is required due to ambiguous, unknown, or incomplete cryptographic attributes."
    sections.append(f"5. Reason for Guidance:\n{reason}")

    # Section 6: Required Engineering Actions
    action_items = list(recommended_actions)
    if pre_migration_checks:
        action_items.extend([f"[Pre-check] {c}" for c in pre_migration_checks])
    if runtime_status == "SHADOW":
        action_items.append(
            "[Runtime] The cryptography was not observed during the available runtime observation window. "
            "Investigate inactive, conditional, test, fallback, or unexercised code paths before implementation."
        )
    elif runtime_status == "RUNTIME_ONLY":
        action_items.append(
            "[Runtime] Observed only at runtime with no static source code finding. "
            "Investigate generated code, external dependencies, configuration, or unsupported static surfaces."
        )
    elif runtime_status == "MISMATCH":
        action_items.append(
            "[Runtime] Static finding and runtime observation exhibit a configuration discrepancy. "
            "Investigate and resolve discrepancy before proceeding with migration."
        )

    actions_text = "\n".join(f"- {a}" for a in action_items) if action_items else "- No immediate engineering actions required."
    sections.append(f"6. Required Engineering Actions:\n{actions_text}")

    # Section 7: Validation and Completion Criteria
    val_items = list(validation_steps)
    if runtime_status == "CORROBORATED":
        val_items.append(
            "[Runtime Validation] Finding is confirmed active at runtime. "
            "Perform runtime handshake and traffic verification against live endpoints as part of completion criteria."
        )
    val_text = "\n".join(f"- {v}" for v in val_items) if val_items else "- Confirm static finding status upon subsequent scans."
    sections.append(f"7. Validation and Completion Criteria:\n{val_text}")

    # Section 8: Unknowns and Manual Review
    unknown_parts = []
    if manual_review_required:
        unknown_parts.append("Manual review is required before migration implementation.")
    else:
        unknown_parts.append("No manual review is strictly required based on current intelligence.")

    if confidence_classification in ("POSSIBLE", "UNKNOWN") or confidence_score < 0.6:
        unknown_parts.append(
            f"Evidential confidence is {confidence_classification} (score: {confidence_score:.4f}). "
            f"The finding should be manually verified in source code before initiating implementation."
        )

    if unknown_factors:
        unknown_parts.append(f"Unresolved factors: {', '.join(unknown_factors)}.")

    if policy_references:
        unknown_parts.append(f"Policy references: {', '.join(policy_references)}.")

    sections.append(f"8. Unknowns and Manual Review:\n{' '.join(unknown_parts)}")

    # Final Advisory Disclaimer
    sections.append(ADVISORY_DISCLAIMER)

    return "\n\n".join(sections)

