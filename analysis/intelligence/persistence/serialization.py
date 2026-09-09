"""
Deterministic JSON helpers for structured contract fields stored as SQLite
TEXT columns (e.g. PQCRecommendation.alternate_candidates, RiskAssessment.risk_factors).

Never uses pickle or repr(). Order-sensitive sequences (tuples such as
alternate_candidates, policy_references, unknown_factors, evidence_sources)
are serialized preserving their original order -- never sorted, since order
is semantically meaningful (e.g. primary-then-alternate candidate lists).
Dict-shaped fields (risk_factors) are serialized with sort_keys=True to give
a canonical, reproducible text form, since key order carries no meaning there.
"""

import json
from typing import Any, Dict, Sequence, Tuple


def dumps_list(value: Sequence[str]) -> str:
    """Serialize an ordered string sequence to JSON, preserving order."""
    return json.dumps(list(value))


def loads_list(text: str) -> Tuple[str, ...]:
    """Deserialize a JSON array back to a tuple of strings."""
    if not text:
        return ()
    return tuple(json.loads(text))


def dumps_dict(value: Dict[str, Any]) -> str:
    """Serialize a dict-shaped field to JSON with a canonical (sorted-key) form."""
    return json.dumps(value, sort_keys=True)


def loads_dict(text: str) -> Dict[str, Any]:
    """Deserialize a JSON object back to a dict."""
    if not text:
        return {}
    return json.loads(text)
