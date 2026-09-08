"""
Default DriftStrategy: compares two RuntimeSnapshots endpoint-by-endpoint.

An endpoint missing from one snapshot is reported as APPEARED/DISAPPEARED,
never phrased as "added"/"removed" -- it may simply have been unreachable
during that scan (same absence-is-not-negative-evidence principle as the
Comparison Engine's shadow detection).
"""

from datetime import datetime, timezone
from typing import Optional

from analysis.intelligence.contracts.runtime_contract import (
    DriftEvent,
    DriftReport,
    DriftType,
    RuntimeObservation,
    RuntimeSnapshot,
    TLSObservationField,
)
from analysis.intelligence.runtime.base import DriftStrategy


def _default_iso_clock() -> str:
    return datetime.now(timezone.utc).isoformat()


class DriftEngine(DriftStrategy):
    """Field-by-field comparison of the two snapshots' observations, grouped by endpoint."""

    def __init__(self, clock=_default_iso_clock):
        self._clock = clock

    def diff(self, before: RuntimeSnapshot, after: RuntimeSnapshot) -> DriftReport:
        before_by_endpoint = before.observations_by_endpoint()
        after_by_endpoint = after.observations_by_endpoint()
        all_endpoints = sorted(set(before_by_endpoint) | set(after_by_endpoint))

        events = []
        for endpoint in all_endpoints:
            b_tuple = before_by_endpoint.get(endpoint)
            a_tuple = after_by_endpoint.get(endpoint)

            if b_tuple and not a_tuple:
                events.append(self._make_event(
                    endpoint, DriftType.ENDPOINT_DISAPPEARED, before.snapshot_id, after.snapshot_id,
                    before_value=endpoint, after_value=None, changed_fields=(),
                    explanation=f"{endpoint} was observed previously but was not reachable in this scan; "
                                f"this does not necessarily mean it was decommissioned.",
                ))
                continue

            if a_tuple and not b_tuple:
                events.append(self._make_event(
                    endpoint, DriftType.ENDPOINT_APPEARED, before.snapshot_id, after.snapshot_id,
                    before_value=None, after_value=endpoint, changed_fields=(),
                    explanation=f"{endpoint} was not reachable in the earlier scan but is now.",
                ))
                continue

            events.extend(self._diff_observations(endpoint, b_tuple[0], a_tuple[0], before.snapshot_id, after.snapshot_id))

        return DriftReport(
            endpoint_scope=tuple(all_endpoints),
            before_snapshot_id=before.snapshot_id,
            after_snapshot_id=after.snapshot_id,
            events=tuple(events),
            generated_at=self._clock(),
        )

    def _diff_observations(
        self, endpoint: str, b_obs: RuntimeObservation, a_obs: RuntimeObservation, before_id: str, after_id: str
    ):
        if b_obs.tls_version != a_obs.tls_version:
            yield self._make_event(
                endpoint, DriftType.TLS_VERSION_CHANGED, before_id, after_id,
                b_obs.tls_version, a_obs.tls_version, (TLSObservationField.TLS_VERSION.value,),
                f"TLS version changed from {b_obs.tls_version} to {a_obs.tls_version}.",
            )

        if b_obs.cipher_suite != a_obs.cipher_suite:
            yield self._make_event(
                endpoint, DriftType.CIPHER_SUITE_CHANGED, before_id, after_id,
                b_obs.cipher_suite, a_obs.cipher_suite, (TLSObservationField.CIPHER_SUITE.value,),
                f"Cipher suite changed from {b_obs.cipher_suite} to {a_obs.cipher_suite}.",
            )

        if set(b_obs.derived_algorithms) != set(a_obs.derived_algorithms):
            yield self._make_event(
                endpoint, DriftType.ALGORITHM_CHANGED, before_id, after_id,
                ",".join(sorted(b_obs.derived_algorithms)) or None,
                ",".join(sorted(a_obs.derived_algorithms)) or None,
                (TLSObservationField.CIPHER_SUITE.value,),
                f"Observed algorithms changed from {b_obs.derived_algorithms} to {a_obs.derived_algorithms}.",
            )

        if b_obs.key_type != a_obs.key_type:
            yield self._make_event(
                endpoint, DriftType.KEY_TYPE_CHANGED, before_id, after_id,
                b_obs.key_type, a_obs.key_type, (TLSObservationField.KEY_TYPE.value,),
                f"Certificate key type changed from {b_obs.key_type} to {a_obs.key_type}.",
            )

        if b_obs.certificate_fingerprint != a_obs.certificate_fingerprint:
            yield self._make_event(
                endpoint, DriftType.CERTIFICATE_CHANGED, before_id, after_id,
                b_obs.certificate_fingerprint, a_obs.certificate_fingerprint,
                (TLSObservationField.CERTIFICATE.value,),
                f"Certificate fingerprint changed from {b_obs.certificate_fingerprint} to {a_obs.certificate_fingerprint}.",
            )

    def _make_event(self, endpoint, drift_type, before_id, after_id, before_value, after_value, changed_fields, explanation):
        return DriftEvent.create(
            endpoint=endpoint,
            drift_type=drift_type.value,
            before_snapshot_id=before_id,
            after_snapshot_id=after_id,
            before_value=before_value,
            after_value=after_value,
            changed_fields=changed_fields,
            detected_at=self._clock(),
            explanation=explanation,
        )
