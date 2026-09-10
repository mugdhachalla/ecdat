"""
RuntimeSnapshot/RuntimeObservation persistence for ECDAT: maps
RuntimeSnapshot <-> `runtime_snapshots` rows and RuntimeObservation <->
`runtime_observations` rows.

Authoritative contract: analysis/intelligence/contracts/runtime_contract.py
(RuntimeSnapshot, RuntimeObservation), model version ECDAT_RUNTIME_V1.

This module stores exactly what the Runtime Observer produced. It performs
NO observation, comparison, corroboration, or drift logic of any kind --
that remains the job of StdlibSSLTLSObserver, ComparisonEngine, and
DriftEngine respectively. Upserted (not append-only): a snapshot/observation
is keyed by the contract's own deterministic id (a content hash excluding
timestamp -- see runtime_contract.py's compute_snapshot_id/
compute_observation_id), so re-observing an unchanged TLS/certificate state
naturally re-upserts the same row instead of accumulating duplicates, while
a genuinely different observation gets a genuinely different id and a new
row -- mirroring findings.py's upsert-by-deterministic-id convention rather
than risk.py/pqc.py's append-only-history convention, since a runtime
observation (unlike a risk/PQC judgment) has no "historical reasoning" to
preserve across identical re-observations.
"""

import sqlite3
from typing import List, Optional

from analysis.intelligence.contracts.runtime_contract import RuntimeObservation, RuntimeSnapshot
from analysis.intelligence.persistence.database import transaction
from analysis.intelligence.persistence.serialization import dumps_list, loads_list


def save_runtime_snapshot(conn: sqlite3.Connection, snapshot: RuntimeSnapshot) -> str:
    """
    Persist a RuntimeSnapshot and all of its RuntimeObservations as one
    transaction. Upserts by the snapshot's/each observation's own
    deterministic id -- verbatim values only, nothing computed here.

    Returns the persisted snapshot_id.
    """
    with transaction(conn):
        conn.execute(
            """
            INSERT INTO runtime_snapshots (id, captured_at, model_version)
            VALUES (?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET captured_at = excluded.captured_at
            """,
            (snapshot.snapshot_id, snapshot.captured_at, snapshot.model_version),
        )

        for obs in snapshot.observations:
            conn.execute(
                """
                INSERT INTO runtime_observations (
                    id, snapshot_id, endpoint, tls_version, cipher_suite,
                    certificate_subject, certificate_issuer, certificate_fingerprint,
                    certificate_not_before, certificate_not_after,
                    key_type, key_size, signature_algorithm,
                    derived_algorithms, unavailable_fields, observed_at, observer_name
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    snapshot_id = excluded.snapshot_id,
                    observed_at = excluded.observed_at
                """,
                (
                    obs.id, snapshot.snapshot_id, obs.endpoint, obs.tls_version, obs.cipher_suite,
                    obs.certificate_subject, obs.certificate_issuer, obs.certificate_fingerprint,
                    obs.certificate_not_before, obs.certificate_not_after,
                    obs.key_type, obs.key_size, obs.signature_algorithm,
                    dumps_list(obs.derived_algorithms), dumps_list(obs.unavailable_fields),
                    obs.observed_at, obs.observer_name,
                ),
            )

    return snapshot.snapshot_id


def _row_to_observation(row: dict) -> RuntimeObservation:
    return RuntimeObservation(
        id=row["id"],
        endpoint=row["endpoint"],
        tls_version=row["tls_version"],
        cipher_suite=row["cipher_suite"],
        certificate_subject=row["certificate_subject"],
        certificate_issuer=row["certificate_issuer"],
        certificate_fingerprint=row["certificate_fingerprint"],
        certificate_not_before=row["certificate_not_before"],
        certificate_not_after=row["certificate_not_after"],
        key_type=row["key_type"],
        key_size=row["key_size"],
        signature_algorithm=row["signature_algorithm"],
        derived_algorithms=loads_list(row["derived_algorithms"]),
        unavailable_fields=loads_list(row["unavailable_fields"]),
        observed_at=row["observed_at"],
        observer_name=row["observer_name"],
    )


def get_runtime_snapshot(conn: sqlite3.Connection, snapshot_id: str) -> Optional[RuntimeSnapshot]:
    """Retrieve and reconstruct one RuntimeSnapshot (with its observations) by id, or None."""
    row = conn.execute("SELECT * FROM runtime_snapshots WHERE id = ?", (snapshot_id,)).fetchone()
    if row is None:
        return None
    obs_rows = conn.execute(
        "SELECT * FROM runtime_observations WHERE snapshot_id = ? ORDER BY id", (snapshot_id,)
    ).fetchall()
    return RuntimeSnapshot(
        snapshot_id=row["id"],
        captured_at=row["captured_at"],
        observations=tuple(_row_to_observation(dict(r)) for r in obs_rows),
        model_version=row["model_version"],
    )


def list_runtime_snapshots(conn: sqlite3.Connection) -> List[RuntimeSnapshot]:
    """List every persisted RuntimeSnapshot, oldest-captured first (matches SnapshotStore's chronological convention)."""
    rows = conn.execute("SELECT id FROM runtime_snapshots ORDER BY captured_at").fetchall()
    return [get_runtime_snapshot(conn, r["id"]) for r in rows]


def get_latest_runtime_snapshot(conn: sqlite3.Connection) -> Optional[RuntimeSnapshot]:
    """The most recently captured RuntimeSnapshot, or None if none exist yet."""
    row = conn.execute("SELECT id FROM runtime_snapshots ORDER BY captured_at DESC LIMIT 1").fetchone()
    return get_runtime_snapshot(conn, row["id"]) if row else None


def get_latest_two_runtime_snapshots(conn: sqlite3.Connection):
    """The two most recently captured snapshots as (earlier, later), or None if fewer than two exist."""
    rows = conn.execute("SELECT id FROM runtime_snapshots ORDER BY captured_at DESC LIMIT 2").fetchall()
    if len(rows) < 2:
        return None
    later = get_runtime_snapshot(conn, rows[0]["id"])
    earlier = get_runtime_snapshot(conn, rows[1]["id"])
    return earlier, later
