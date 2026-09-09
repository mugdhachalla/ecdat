"""
Runtime Adapter for ECDAT Migration Guidance Engine.

Provides a read-only, deterministic boundary adapter converting upstream Runtime
observability information (e.g. RuntimeComparisonResult, status strings, or enums)
into canonical Migration RuntimeStatus enum values.

Authoritative source of truth for upstream Runtime outcomes:
- analysis/intelligence/contracts/runtime_contract.py (ComparisonOutcome)

Canonical upstream Runtime outcomes:
- CORROBORATED
- STATIC_ONLY_UNVERIFIED
- RUNTIME_ONLY_UNMAPPED
- NO_RUNTIME_COVERAGE
- OUT_OF_RUNTIME_SCOPE
"""

from enum import Enum
from typing import Any, Optional

from analysis.intelligence.migration.models import (
    ALLOWED_RUNTIME_STATUSES,
    RuntimeStatus,
)

# Canonical mapping from upstream ComparisonOutcome values to Migration RuntimeStatus
_OUTCOME_TO_STATUS = {
    "CORROBORATED": RuntimeStatus.CORROBORATED.value,
    "STATIC_ONLY_UNVERIFIED": RuntimeStatus.SHADOW.value,
    "RUNTIME_ONLY_UNMAPPED": RuntimeStatus.RUNTIME_ONLY.value,
    "NO_RUNTIME_COVERAGE": RuntimeStatus.NOT_AVAILABLE.value,
    "OUT_OF_RUNTIME_SCOPE": RuntimeStatus.NOT_AVAILABLE.value,
}


def adapt_runtime_status(runtime_input: Optional[Any] = None) -> str:
    """
    Deterministically adapt an upstream runtime context to a canonical RuntimeStatus string.

    Args:
        runtime_input: Optional runtime information, which may be:
            - None (maps to NOT_AVAILABLE)
            - A RuntimeComparisonResult or duck-typed object with an `outcome` attribute
            - An object with a `runtime_status` attribute
            - A RuntimeStatus enum member
            - A canonical string matching an upstream ComparisonOutcome or RuntimeStatus

    Returns:
        A canonical RuntimeStatus string value (one of ALLOWED_RUNTIME_STATUSES).
    """
    if runtime_input is None:
        return RuntimeStatus.NOT_AVAILABLE.value

    if isinstance(runtime_input, str) and not runtime_input.strip():
        return RuntimeStatus.NOT_AVAILABLE.value

    # 1. Check if the object is already a RuntimeStatus enum
    if isinstance(runtime_input, RuntimeStatus):
        return runtime_input.value

    # 2. Check for duck-typed objects with `.outcome` (e.g. RuntimeComparisonResult)
    outcome_attr = getattr(runtime_input, "outcome", None)
    if outcome_attr is not None:
        val = str(outcome_attr.value if isinstance(outcome_attr, Enum) else outcome_attr).strip().upper()
        if val in _OUTCOME_TO_STATUS:
            return _OUTCOME_TO_STATUS[val]
        if val in ALLOWED_RUNTIME_STATUSES:
            return val
        return RuntimeStatus.UNKNOWN.value

    # 3. Check for duck-typed objects with `.runtime_status`
    rs_attr = getattr(runtime_input, "runtime_status", None)
    if rs_attr is not None:
        val = str(rs_attr.value if isinstance(rs_attr, Enum) else rs_attr).strip().upper()
        if val in _OUTCOME_TO_STATUS:
            return _OUTCOME_TO_STATUS[val]
        if val in ALLOWED_RUNTIME_STATUSES:
            return val
        return RuntimeStatus.UNKNOWN.value

    # 4. Handle string inputs or other Enum types
    raw_val = str(
        runtime_input.value if isinstance(runtime_input, Enum) else runtime_input
    ).strip().upper()

    # Direct match in upstream outcome map
    if raw_val in _OUTCOME_TO_STATUS:
        return _OUTCOME_TO_STATUS[raw_val]

    # Direct match in Migration RuntimeStatus set (including MISMATCH, UNKNOWN, etc.)
    if raw_val in ALLOWED_RUNTIME_STATUSES:
        return raw_val

    # Unknown fallback
    return RuntimeStatus.UNKNOWN.value
