"""
Classification Logic for ECDAT Confidence Engine.

Converts numerical evidence scores into qualitative classifications:
CONFIRMED, PROBABLE, POSSIBLE, UNKNOWN.
Applies conservative conflict demotion policy.
"""

from analysis.intelligence.contracts.evidence_contract import ConfidenceClassification
from analysis.intelligence.confidence.configuration import ConfidenceConfig


# ECDAT Conservative conflict demotion mapping
_CONFLICT_DEMOTION = {
    ConfidenceClassification.CONFIRMED.value: ConfidenceClassification.PROBABLE.value,
    ConfidenceClassification.PROBABLE.value: ConfidenceClassification.POSSIBLE.value,
    ConfidenceClassification.POSSIBLE.value: ConfidenceClassification.POSSIBLE.value,
    ConfidenceClassification.UNKNOWN.value: ConfidenceClassification.UNKNOWN.value,
}


def classify_score(
    score: float,
    conflicted: bool = False,
    config: ConfidenceConfig = None,
) -> str:
    """
    Map an evidence confidence score into a qualitative ConfidenceClassification.
    
    Args:
        score: Numerical confidence score between 0.0 and 1.0 (equals Belief(H)).
        conflicted: Flag indicating whether significant evidence conflict exists.
        config: Configuration containing classification thresholds.
        
    Returns:
        Classification string: CONFIRMED, PROBABLE, POSSIBLE, or UNKNOWN.
        
    NOTE on Conflict Demotion:
        The rule (CONFIRMED -> PROBABLE, PROBABLE -> POSSIBLE) under high conflict
        is an explicit ECDAT application safety policy to prevent overstating certainty
        in the presence of severe evidence disagreement. It is an application policy,
        not a theorem of Dempster-Shafer theory.
    """
    cfg = config or ConfidenceConfig.default()
    thresholds = cfg.classification_thresholds

    if score >= thresholds.get("CONFIRMED", 0.80):
        classification = ConfidenceClassification.CONFIRMED.value
    elif score >= thresholds.get("PROBABLE", 0.60):
        classification = ConfidenceClassification.PROBABLE.value
    elif score >= thresholds.get("POSSIBLE", 0.30):
        classification = ConfidenceClassification.POSSIBLE.value
    else:
        classification = ConfidenceClassification.UNKNOWN.value

    # Apply conservative conflict demotion if significant disagreement exists
    if conflicted:
        classification = _CONFLICT_DEMOTION.get(classification, classification)

    return classification

