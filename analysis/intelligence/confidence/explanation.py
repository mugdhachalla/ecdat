"""
Deterministic Explanation Generator for ECDAT Confidence Engine.

Generates human-readable, auditable justifications for confidence determinations.
Strictly deterministic: does NOT use LLMs or generative AI.
"""

from typing import Sequence


def generate_explanation(
    finding_id: str,
    sources: Sequence[str],
    belief: float,
    plausibility: float,
    uncertainty: float,
    conflict: float,
    conflicted: bool,
    classification: str,
) -> str:
    """
    Generate an auditable, deterministic explanation for the confidence assessment.
    """
    parts = []

    # 1. Source evidence description
    if not sources:
        return (
            "No empirical evidence items were provided for this finding. "
            f"Belief is {belief:.2f}, plausibility is {plausibility:.2f}, leaving {uncertainty:.2f} "
            f"unresolved uncertainty. Classification: {classification}."
        )

    src_list_str = ", ".join(sources)
    num_sources = len(sources)

    if "SOURCE_CODE" in sources and num_sources > 1:
        parts.append(
            f"Static source code evidence is corroborated by independent observations from: {src_list_str}."
        )
    elif "SOURCE_CODE" in sources:
        parts.append("Direct static source code analysis identified cryptographic usage.")
    else:
        parts.append(f"Evidence collected from: {src_list_str}.")

    # 2. Evidential metrics
    parts.append(
        f"Evidential belief is {belief:.2f} and plausibility is {plausibility:.2f}, "
        f"leaving {uncertainty:.2f} unresolved evidential uncertainty."
    )

    # 3. Conflict summary
    if conflicted:
        parts.append(
            f"Significant evidence conflict (K = {conflict:.2f}) was detected between observations. "
            "Conservative conflict demotion policy was applied."
        )
    elif conflict > 0.05:
        parts.append(f"Minor evidential conflict (K = {conflict:.2f}) was noted.")
    else:
        parts.append("No significant evidence conflict was detected.")

    # 4. Final classification
    parts.append(f"Classification: {classification}.")

    return " ".join(parts)

