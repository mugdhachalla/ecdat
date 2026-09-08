"""
Shared Contract for Runtime Observation, Shadow Detection, and Drift Detection.

Authoritative model version: ECDAT_RUNTIME_V1
Frozen specification: docs/runtime_model_specification.md

Must NOT contain observation/comparison/drift logic, decrypted payloads or
private key material, or embedded CryptoFinding objects (finding_id only).
"""

from dataclasses import dataclass
from enum import Enum
import hashlib
import json
from typing import Any, Dict, Optional, Sequence, Set, Tuple


RUNTIME_MODEL_VERSION: str = "ECDAT_RUNTIME_V1"


# ==============================================================================
# Enums
# ==============================================================================

class TLSObservationField(str, Enum):
    """Individual pieces of TLS handshake metadata an observer may report on."""
    TLS_VERSION = "TLS_VERSION"
    CIPHER_SUITE = "CIPHER_SUITE"
    CERTIFICATE = "CERTIFICATE"
    KEY_TYPE = "KEY_TYPE"
    SIGNATURE_ALGORITHM = "SIGNATURE_ALGORITHM"


ALLOWED_TLS_OBSERVATION_FIELDS: Set[str] = frozenset(f.value for f in TLSObservationField)

# Sentinel for "the whole handshake failed", distinct from a single missing field.
UNAVAILABLE_ALL: str = "ALL"


class KeyType(str, Enum):
    """Public key family observed in a certificate, when determinable."""
    RSA = "RSA"
    EC = "EC"
    DSA = "DSA"
    UNKNOWN = "UNKNOWN"


ALLOWED_KEY_TYPES: Set[str] = frozenset(k.value for k in KeyType)


class ComparisonOutcome(str, Enum):
    """
    Static-vs-runtime verdict for one finding. Five outcomes, not three:
    NO_RUNTIME_COVERAGE (no observations exist at all) and
    OUT_OF_RUNTIME_SCOPE (this observer type could never see this algorithm)
    are kept separate from STATIC_ONLY_UNVERIFIED (the real shadow-candidate
    state) so "we have no evidence" is never reported as "it's unused".
    """
    CORROBORATED = "CORROBORATED"
    STATIC_ONLY_UNVERIFIED = "STATIC_ONLY_UNVERIFIED"
    RUNTIME_ONLY_UNMAPPED = "RUNTIME_ONLY_UNMAPPED"
    NO_RUNTIME_COVERAGE = "NO_RUNTIME_COVERAGE"
    OUT_OF_RUNTIME_SCOPE = "OUT_OF_RUNTIME_SCOPE"


ALLOWED_COMPARISON_OUTCOMES: Set[str] = frozenset(o.value for o in ComparisonOutcome)
SHADOW_CANDIDATE_OUTCOME: str = ComparisonOutcome.STATIC_ONLY_UNVERIFIED.value


class DriftType(str, Enum):
    """
    Category of change between two snapshots of the same endpoint.
    ENDPOINT_APPEARED/DISAPPEARED are uncertain states, not "added"/"removed"
    claims -- a missing endpoint may simply have been unreachable this scan.
    """
    ALGORITHM_CHANGED = "ALGORITHM_CHANGED"
    KEY_TYPE_CHANGED = "KEY_TYPE_CHANGED"
    CERTIFICATE_CHANGED = "CERTIFICATE_CHANGED"
    TLS_VERSION_CHANGED = "TLS_VERSION_CHANGED"
    CIPHER_SUITE_CHANGED = "CIPHER_SUITE_CHANGED"
    ENDPOINT_APPEARED = "ENDPOINT_APPEARED"
    ENDPOINT_DISAPPEARED = "ENDPOINT_DISAPPEARED"


ALLOWED_DRIFT_TYPES: Set[str] = frozenset(t.value for t in DriftType)


# ==============================================================================
# Deterministic ID helpers (sha256 prefix, same discipline as id_generator.py;
# timestamps are excluded so re-observing an unchanged endpoint is idempotent)
# ==============================================================================

def _short_digest(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:12]


def compute_observation_id(
    endpoint: str, tls_version: Optional[str], cipher_suite: Optional[str], certificate_fingerprint: Optional[str]
) -> str:
    """Deterministic id for a RuntimeObservation, independent of observed_at."""
    raw_key = f"{endpoint.strip()}:{tls_version or ''}:{cipher_suite or ''}:{certificate_fingerprint or ''}"
    return f"runtime_{_short_digest(raw_key)}"


def compute_snapshot_id(observation_ids: Sequence[str]) -> str:
    """Deterministic id for a RuntimeSnapshot from its sorted observation ids."""
    return f"snap_{_short_digest('|'.join(sorted(observation_ids)))}"


def compute_drift_event_id(
    endpoint: str, drift_type: str, before_snapshot_id: Optional[str], after_snapshot_id: Optional[str]
) -> str:
    """Deterministic id for a DriftEvent."""
    raw_key = f"{endpoint.strip()}:{drift_type}:{before_snapshot_id or ''}:{after_snapshot_id or ''}"
    return f"drift_{_short_digest(raw_key)}"


# ==============================================================================
# RuntimeObservation / RuntimeSnapshot
# ==============================================================================

@dataclass(frozen=True)
class RuntimeObservation:
    """One TLS handshake's worth of metadata observed against one endpoint. Metadata only."""

    id: str
    endpoint: str
    tls_version: Optional[str]
    cipher_suite: Optional[str]
    certificate_subject: Optional[str]
    certificate_issuer: Optional[str]
    certificate_fingerprint: Optional[str]
    certificate_not_before: Optional[str]
    certificate_not_after: Optional[str]
    key_type: Optional[str]
    key_size: Optional[int]
    signature_algorithm: Optional[str]
    derived_algorithms: Tuple[str, ...] = ()
    # Fields the observer genuinely could not determine -- never guessed.
    unavailable_fields: Tuple[str, ...] = ()
    observed_at: str = ""
    observer_name: str = ""

    def __post_init__(self):
        if not self.id or not str(self.id).strip():
            raise ValueError("RuntimeObservation.id must be a non-empty string.")
        object.__setattr__(self, "id", str(self.id).strip())

        if not self.endpoint or not str(self.endpoint).strip():
            raise ValueError("RuntimeObservation.endpoint must be a non-empty string.")
        object.__setattr__(self, "endpoint", str(self.endpoint).strip())

        if not self.observed_at or not str(self.observed_at).strip():
            raise ValueError("RuntimeObservation.observed_at must be a non-empty ISO-8601 string.")

        if not self.observer_name or not str(self.observer_name).strip():
            raise ValueError("RuntimeObservation.observer_name must be a non-empty string.")

        if self.key_type is not None:
            kt_val = str(self.key_type).strip().upper()
            if kt_val not in ALLOWED_KEY_TYPES:
                raise ValueError(f"Invalid key_type '{self.key_type}'. Must be one of: {sorted(ALLOWED_KEY_TYPES)}")
            object.__setattr__(self, "key_type", kt_val)

        if self.key_size is not None:
            try:
                ks = int(self.key_size)
            except (ValueError, TypeError):
                raise TypeError("RuntimeObservation.key_size must be an int or None.")
            if ks <= 0:
                raise ValueError(f"RuntimeObservation.key_size must be positive, got {ks}")
            object.__setattr__(self, "key_size", ks)

        if not isinstance(self.derived_algorithms, tuple):
            object.__setattr__(self, "derived_algorithms", tuple(self.derived_algorithms))

        if not isinstance(self.unavailable_fields, tuple):
            object.__setattr__(self, "unavailable_fields", tuple(self.unavailable_fields))

        allowed_unavailable = ALLOWED_TLS_OBSERVATION_FIELDS | {UNAVAILABLE_ALL}
        for uf in self.unavailable_fields:
            if uf not in allowed_unavailable:
                raise ValueError(f"Invalid unavailable_fields entry '{uf}'. Must be one of: {sorted(allowed_unavailable)}")

    def verify_id(self) -> bool:
        """Recompute the deterministic id from this observation's own fields and compare."""
        expected = compute_observation_id(
            self.endpoint, self.tls_version, self.cipher_suite, self.certificate_fingerprint
        )
        return expected == self.id

    @classmethod
    def create(
        cls,
        endpoint: str,
        tls_version: Optional[str],
        cipher_suite: Optional[str],
        cert_fields: Dict[str, Any],
        derived_algorithms: Sequence[str],
        unavailable_fields: Sequence[str],
        observed_at: str,
        observer_name: str,
    ) -> "RuntimeObservation":
        """Factory computing the deterministic id; cert_fields is a ParsedCertificate.to_dict()."""
        fingerprint = cert_fields.get("fingerprint")
        obs_id = compute_observation_id(endpoint, tls_version, cipher_suite, fingerprint)
        return cls(
            id=obs_id,
            endpoint=endpoint,
            tls_version=tls_version,
            cipher_suite=cipher_suite,
            certificate_subject=cert_fields.get("subject"),
            certificate_issuer=cert_fields.get("issuer"),
            certificate_fingerprint=fingerprint,
            certificate_not_before=cert_fields.get("not_before"),
            certificate_not_after=cert_fields.get("not_after"),
            key_type=cert_fields.get("key_type"),
            key_size=cert_fields.get("key_size"),
            signature_algorithm=cert_fields.get("signature_algorithm"),
            derived_algorithms=tuple(derived_algorithms),
            unavailable_fields=tuple(unavailable_fields),
            observed_at=observed_at,
            observer_name=observer_name,
        )

    def to_dict(self) -> Dict[str, Any]:
        """Serialize to a JSON-friendly dictionary."""
        return {
            "id": self.id,
            "endpoint": self.endpoint,
            "tls_version": self.tls_version,
            "cipher_suite": self.cipher_suite,
            "certificate_subject": self.certificate_subject,
            "certificate_issuer": self.certificate_issuer,
            "certificate_fingerprint": self.certificate_fingerprint,
            "certificate_not_before": self.certificate_not_before,
            "certificate_not_after": self.certificate_not_after,
            "key_type": self.key_type,
            "key_size": self.key_size,
            "signature_algorithm": self.signature_algorithm,
            "derived_algorithms": list(self.derived_algorithms),
            "unavailable_fields": list(self.unavailable_fields),
            "observed_at": self.observed_at,
            "observer_name": self.observer_name,
        }

    def to_json(self, indent: Optional[int] = None) -> str:
        """Serialize to a JSON string."""
        return json.dumps(self.to_dict(), indent=indent)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RuntimeObservation":
        """Construct from a dictionary."""
        return cls(
            id=data["id"],
            endpoint=data["endpoint"],
            tls_version=data.get("tls_version"),
            cipher_suite=data.get("cipher_suite"),
            certificate_subject=data.get("certificate_subject"),
            certificate_issuer=data.get("certificate_issuer"),
            certificate_fingerprint=data.get("certificate_fingerprint"),
            certificate_not_before=data.get("certificate_not_before"),
            certificate_not_after=data.get("certificate_not_after"),
            key_type=data.get("key_type"),
            key_size=data.get("key_size"),
            signature_algorithm=data.get("signature_algorithm"),
            derived_algorithms=tuple(data.get("derived_algorithms", ())),
            unavailable_fields=tuple(data.get("unavailable_fields", ())),
            observed_at=data.get("observed_at", ""),
            observer_name=data.get("observer_name", ""),
        )

    @classmethod
    def from_json(cls, json_str: str) -> "RuntimeObservation":
        """Construct from a JSON string."""
        return cls.from_dict(json.loads(json_str))


@dataclass(frozen=True)
class RuntimeSnapshot:
    """A bundle of RuntimeObservations captured together at one point in time."""

    snapshot_id: str
    captured_at: str
    observations: Tuple[RuntimeObservation, ...] = ()
    model_version: str = RUNTIME_MODEL_VERSION

    def __post_init__(self):
        if not self.snapshot_id or not str(self.snapshot_id).strip():
            raise ValueError("RuntimeSnapshot.snapshot_id must be a non-empty string.")
        object.__setattr__(self, "snapshot_id", str(self.snapshot_id).strip())

        if not self.captured_at or not str(self.captured_at).strip():
            raise ValueError("RuntimeSnapshot.captured_at must be a non-empty ISO-8601 string.")

        if not isinstance(self.observations, tuple):
            object.__setattr__(self, "observations", tuple(self.observations))

        for idx, obs in enumerate(self.observations):
            if not isinstance(obs, RuntimeObservation):
                raise TypeError(f"RuntimeSnapshot.observations[{idx}] must be a RuntimeObservation, got {type(obs).__name__}")

    @classmethod
    def create(cls, observations: Sequence[RuntimeObservation], captured_at: str) -> "RuntimeSnapshot":
        """Factory computing the deterministic snapshot_id from observation ids."""
        obs_tuple = tuple(observations)
        return cls(snapshot_id=compute_snapshot_id([o.id for o in obs_tuple]), captured_at=captured_at, observations=obs_tuple)

    def observations_by_endpoint(self) -> Dict[str, Tuple[RuntimeObservation, ...]]:
        """Group this snapshot's observations by endpoint."""
        grouped: Dict[str, Tuple[RuntimeObservation, ...]] = {}
        for obs in self.observations:
            grouped[obs.endpoint] = grouped.get(obs.endpoint, ()) + (obs,)
        return grouped

    def to_dict(self) -> Dict[str, Any]:
        """Serialize to a JSON-friendly dictionary."""
        return {
            "snapshot_id": self.snapshot_id,
            "captured_at": self.captured_at,
            "observations": [o.to_dict() for o in self.observations],
            "model_version": self.model_version,
        }

    def to_json(self, indent: Optional[int] = 2) -> str:
        """Serialize to a JSON string."""
        return json.dumps(self.to_dict(), indent=indent)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RuntimeSnapshot":
        """Construct from a dictionary."""
        observations = tuple(RuntimeObservation.from_dict(o) for o in data.get("observations", []))
        return cls(
            snapshot_id=data["snapshot_id"],
            captured_at=data["captured_at"],
            observations=observations,
            model_version=data.get("model_version", RUNTIME_MODEL_VERSION),
        )

    @classmethod
    def from_json(cls, json_str: str) -> "RuntimeSnapshot":
        """Construct from a JSON string."""
        return cls.from_dict(json.loads(json_str))


# ==============================================================================
# RuntimeComparisonResult / ComparisonReport
# ==============================================================================

@dataclass(frozen=True)
class RuntimeComparisonResult:
    """Static-vs-runtime verdict for one finding or one unmatched observation. References by id only."""

    finding_id: Optional[str]
    observation_id: Optional[str]
    outcome: str
    explanation: str
    matched_algorithms: Tuple[str, ...] = ()
    model_version: str = RUNTIME_MODEL_VERSION

    def __post_init__(self):
        if self.finding_id is not None and not str(self.finding_id).strip():
            raise ValueError("RuntimeComparisonResult.finding_id must be non-empty or None.")
        if self.observation_id is not None and not str(self.observation_id).strip():
            raise ValueError("RuntimeComparisonResult.observation_id must be non-empty or None.")
        if self.finding_id is None and self.observation_id is None:
            raise ValueError("RuntimeComparisonResult must reference at least one of finding_id or observation_id.")

        outcome_val = str(self.outcome).strip().upper()
        if outcome_val not in ALLOWED_COMPARISON_OUTCOMES:
            raise ValueError(f"Invalid outcome '{self.outcome}'. Must be one of: {sorted(ALLOWED_COMPARISON_OUTCOMES)}")
        object.__setattr__(self, "outcome", outcome_val)

        if not self.explanation or not str(self.explanation).strip():
            raise ValueError("RuntimeComparisonResult.explanation must be a non-empty string.")

        if not isinstance(self.matched_algorithms, tuple):
            object.__setattr__(self, "matched_algorithms", tuple(self.matched_algorithms))

    def to_dict(self) -> Dict[str, Any]:
        """Serialize to a JSON-friendly dictionary."""
        return {
            "finding_id": self.finding_id,
            "observation_id": self.observation_id,
            "outcome": self.outcome,
            "matched_algorithms": list(self.matched_algorithms),
            "explanation": self.explanation,
            "model_version": self.model_version,
        }

    def to_json(self, indent: Optional[int] = None) -> str:
        """Serialize to a JSON string."""
        return json.dumps(self.to_dict(), indent=indent)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RuntimeComparisonResult":
        """Construct from a dictionary."""
        return cls(
            finding_id=data.get("finding_id"),
            observation_id=data.get("observation_id"),
            outcome=data["outcome"],
            explanation=data["explanation"],
            matched_algorithms=tuple(data.get("matched_algorithms", ())),
            model_version=data.get("model_version", RUNTIME_MODEL_VERSION),
        )

    @classmethod
    def from_json(cls, json_str: str) -> "RuntimeComparisonResult":
        """Construct from a JSON string."""
        return cls.from_dict(json.loads(json_str))


@dataclass(frozen=True)
class ComparisonReport:
    """Full set of RuntimeComparisonResults produced for one repository evaluation."""

    repository: str
    snapshot_id: Optional[str]
    results: Tuple[RuntimeComparisonResult, ...]
    generated_at: str
    model_version: str = RUNTIME_MODEL_VERSION

    def __post_init__(self):
        if not self.repository or not str(self.repository).strip():
            raise ValueError("ComparisonReport.repository must be a non-empty string.")

        if not self.generated_at or not str(self.generated_at).strip():
            raise ValueError("ComparisonReport.generated_at must be a non-empty ISO-8601 string.")

        if not isinstance(self.results, tuple):
            object.__setattr__(self, "results", tuple(self.results))

        for idx, r in enumerate(self.results):
            if not isinstance(r, RuntimeComparisonResult):
                raise TypeError(f"ComparisonReport.results[{idx}] must be a RuntimeComparisonResult, got {type(r).__name__}")

    def outcomes_by_type(self) -> Dict[str, Tuple[RuntimeComparisonResult, ...]]:
        """Group this report's results by their outcome value."""
        grouped: Dict[str, Tuple[RuntimeComparisonResult, ...]] = {o: () for o in ALLOWED_COMPARISON_OUTCOMES}
        for r in self.results:
            grouped[r.outcome] = grouped[r.outcome] + (r,)
        return grouped

    def to_dict(self) -> Dict[str, Any]:
        """Serialize to a JSON-friendly dictionary."""
        return {
            "repository": self.repository,
            "snapshot_id": self.snapshot_id,
            "results": [r.to_dict() for r in self.results],
            "generated_at": self.generated_at,
            "model_version": self.model_version,
        }

    def to_json(self, indent: Optional[int] = 2) -> str:
        """Serialize to a JSON string."""
        return json.dumps(self.to_dict(), indent=indent)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ComparisonReport":
        """Construct from a dictionary."""
        results = tuple(RuntimeComparisonResult.from_dict(r) for r in data.get("results", []))
        return cls(
            repository=data["repository"],
            snapshot_id=data.get("snapshot_id"),
            results=results,
            generated_at=data["generated_at"],
            model_version=data.get("model_version", RUNTIME_MODEL_VERSION),
        )

    @classmethod
    def from_json(cls, json_str: str) -> "ComparisonReport":
        """Construct from a JSON string."""
        return cls.from_dict(json.loads(json_str))


# ==============================================================================
# DriftEvent / DriftReport
# ==============================================================================

@dataclass(frozen=True)
class DriftEvent:
    """A single detected change between two RuntimeSnapshots for one endpoint."""

    id: str
    endpoint: str
    drift_type: str
    before_snapshot_id: Optional[str]
    after_snapshot_id: Optional[str]
    before_value: Optional[str]
    after_value: Optional[str]
    explanation: str
    changed_fields: Tuple[str, ...] = ()
    detected_at: str = ""
    model_version: str = RUNTIME_MODEL_VERSION

    def __post_init__(self):
        if not self.id or not str(self.id).strip():
            raise ValueError("DriftEvent.id must be a non-empty string.")
        object.__setattr__(self, "id", str(self.id).strip())

        if not self.endpoint or not str(self.endpoint).strip():
            raise ValueError("DriftEvent.endpoint must be a non-empty string.")
        object.__setattr__(self, "endpoint", str(self.endpoint).strip())

        drift_val = str(self.drift_type).strip().upper()
        if drift_val not in ALLOWED_DRIFT_TYPES:
            raise ValueError(f"Invalid drift_type '{self.drift_type}'. Must be one of: {sorted(ALLOWED_DRIFT_TYPES)}")
        object.__setattr__(self, "drift_type", drift_val)

        if self.before_snapshot_id is None and self.after_snapshot_id is None:
            raise ValueError("DriftEvent must reference at least one of before_snapshot_id or after_snapshot_id.")

        if not self.explanation or not str(self.explanation).strip():
            raise ValueError("DriftEvent.explanation must be a non-empty string.")

        if not self.detected_at or not str(self.detected_at).strip():
            raise ValueError("DriftEvent.detected_at must be a non-empty ISO-8601 string.")

        if not isinstance(self.changed_fields, tuple):
            object.__setattr__(self, "changed_fields", tuple(self.changed_fields))

        for cf in self.changed_fields:
            if cf not in ALLOWED_TLS_OBSERVATION_FIELDS:
                raise ValueError(f"Invalid changed_fields entry '{cf}'. Must be one of: {sorted(ALLOWED_TLS_OBSERVATION_FIELDS)}")

    @classmethod
    def create(
        cls,
        endpoint: str,
        drift_type: str,
        before_snapshot_id: Optional[str],
        after_snapshot_id: Optional[str],
        before_value: Optional[str],
        after_value: Optional[str],
        changed_fields: Sequence[str],
        detected_at: str,
        explanation: str,
    ) -> "DriftEvent":
        """Factory computing the deterministic id internally."""
        event_id = compute_drift_event_id(endpoint, drift_type, before_snapshot_id, after_snapshot_id)
        return cls(
            id=event_id,
            endpoint=endpoint,
            drift_type=drift_type,
            before_snapshot_id=before_snapshot_id,
            after_snapshot_id=after_snapshot_id,
            before_value=before_value,
            after_value=after_value,
            changed_fields=tuple(changed_fields),
            detected_at=detected_at,
            explanation=explanation,
        )

    def to_dict(self) -> Dict[str, Any]:
        """Serialize to a JSON-friendly dictionary."""
        return {
            "id": self.id,
            "endpoint": self.endpoint,
            "drift_type": self.drift_type,
            "before_snapshot_id": self.before_snapshot_id,
            "after_snapshot_id": self.after_snapshot_id,
            "before_value": self.before_value,
            "after_value": self.after_value,
            "changed_fields": list(self.changed_fields),
            "detected_at": self.detected_at,
            "explanation": self.explanation,
            "model_version": self.model_version,
        }

    def to_json(self, indent: Optional[int] = None) -> str:
        """Serialize to a JSON string."""
        return json.dumps(self.to_dict(), indent=indent)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DriftEvent":
        """Construct from a dictionary."""
        return cls(
            id=data["id"],
            endpoint=data["endpoint"],
            drift_type=data["drift_type"],
            before_snapshot_id=data.get("before_snapshot_id"),
            after_snapshot_id=data.get("after_snapshot_id"),
            before_value=data.get("before_value"),
            after_value=data.get("after_value"),
            changed_fields=tuple(data.get("changed_fields", ())),
            detected_at=data.get("detected_at", ""),
            explanation=data["explanation"],
            model_version=data.get("model_version", RUNTIME_MODEL_VERSION),
        )

    @classmethod
    def from_json(cls, json_str: str) -> "DriftEvent":
        """Construct from a JSON string."""
        return cls.from_dict(json.loads(json_str))


@dataclass(frozen=True)
class DriftReport:
    """Full set of DriftEvents produced by comparing two RuntimeSnapshots."""

    endpoint_scope: Tuple[str, ...]
    before_snapshot_id: str
    after_snapshot_id: str
    events: Tuple[DriftEvent, ...]
    generated_at: str
    model_version: str = RUNTIME_MODEL_VERSION

    def __post_init__(self):
        if not isinstance(self.endpoint_scope, tuple):
            object.__setattr__(self, "endpoint_scope", tuple(self.endpoint_scope))

        if not self.before_snapshot_id or not str(self.before_snapshot_id).strip():
            raise ValueError("DriftReport.before_snapshot_id must be a non-empty string.")
        if not self.after_snapshot_id or not str(self.after_snapshot_id).strip():
            raise ValueError("DriftReport.after_snapshot_id must be a non-empty string.")

        if not isinstance(self.events, tuple):
            object.__setattr__(self, "events", tuple(self.events))

        for idx, e in enumerate(self.events):
            if not isinstance(e, DriftEvent):
                raise TypeError(f"DriftReport.events[{idx}] must be a DriftEvent, got {type(e).__name__}")

        if not self.generated_at or not str(self.generated_at).strip():
            raise ValueError("DriftReport.generated_at must be a non-empty ISO-8601 string.")

    @property
    def has_drift(self) -> bool:
        """True if at least one DriftEvent was detected."""
        return len(self.events) > 0

    def to_dict(self) -> Dict[str, Any]:
        """Serialize to a JSON-friendly dictionary."""
        return {
            "endpoint_scope": list(self.endpoint_scope),
            "before_snapshot_id": self.before_snapshot_id,
            "after_snapshot_id": self.after_snapshot_id,
            "events": [e.to_dict() for e in self.events],
            "generated_at": self.generated_at,
            "model_version": self.model_version,
        }

    def to_json(self, indent: Optional[int] = 2) -> str:
        """Serialize to a JSON string."""
        return json.dumps(self.to_dict(), indent=indent)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DriftReport":
        """Construct from a dictionary."""
        events = tuple(DriftEvent.from_dict(e) for e in data.get("events", []))
        return cls(
            endpoint_scope=tuple(data.get("endpoint_scope", ())),
            before_snapshot_id=data["before_snapshot_id"],
            after_snapshot_id=data["after_snapshot_id"],
            events=events,
            generated_at=data["generated_at"],
            model_version=data.get("model_version", RUNTIME_MODEL_VERSION),
        )

    @classmethod
    def from_json(cls, json_str: str) -> "DriftReport":
        """Construct from a JSON string."""
        return cls.from_dict(json.loads(json_str))
