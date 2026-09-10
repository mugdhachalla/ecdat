"""
Runtime Pipeline for ECDAT Intelligence Layer.

High-level coordinator that observes endpoints, compares static findings
against runtime observations, and detects drift between snapshots --
delegating to replaceable RuntimeObserverStrategy / ComparisonStrategy /
DriftStrategy implementations (Dependency Inversion, same as RiskEngine
and ConfidencePipeline).
"""

import os
from pathlib import Path
import sys
from typing import Optional, Sequence, Union

# Ensure repository root is on sys.path for direct execution
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from analysis.discovery.repository_scanner import RepositoryScanner
from analysis.intelligence.contracts.runtime_contract import ComparisonReport, DriftReport, RuntimeObservation, RuntimeSnapshot
from analysis.intelligence.runtime.base import ComparisonStrategy, DriftStrategy, RuntimeObserverStrategy
from analysis.intelligence.runtime.comparison.engine import ComparisonEngine
from analysis.intelligence.runtime.drift.engine import DriftEngine
from analysis.intelligence.runtime.observers.cert_parser import best_available_parser
from analysis.intelligence.runtime.observers.tls_observer import StdlibSSLTLSObserver, default_iso_clock
from analysis.intelligence.runtime.snapshots.store import SnapshotStore


class RuntimePipeline:
    """Coordinates TLS observation, static-vs-runtime comparison, and drift detection."""

    def __init__(
        self,
        observer: Optional[RuntimeObserverStrategy] = None,
        comparison: Optional[ComparisonStrategy] = None,
        drift: Optional[DriftStrategy] = None,
        snapshot_store: Optional[SnapshotStore] = None,
        clock=default_iso_clock,
    ):
        # best_available_parser() only chooses between the two existing
        # parser strategies (cert_parser.py) -- it adds no new parsing logic.
        # StdlibSSLTLSObserver's own bare-constructor default is untouched,
        # so tests that construct it directly (test_tls_observer.py,
        # test_docker_integration.py) keep exercising stdlib-only behavior.
        self.observer: RuntimeObserverStrategy = observer or StdlibSSLTLSObserver(
            cert_parser=best_available_parser(), clock=clock
        )
        self.comparison: ComparisonStrategy = comparison or ComparisonEngine(clock=clock)
        self.drift: DriftStrategy = drift or DriftEngine(clock=clock)
        self.snapshot_store: SnapshotStore = snapshot_store or SnapshotStore()
        self._clock = clock

    def observe_endpoints(self, endpoints: Sequence[str], timeout: float = 5.0) -> RuntimeSnapshot:
        """Observe each endpoint (one bad endpoint does not abort the rest) and bundle into one snapshot."""
        observations = [self.observer.observe(ep, timeout=timeout) for ep in endpoints]
        return RuntimeSnapshot.create(observations, captured_at=self._clock())

    def compare_repository(
        self,
        repo_path: Union[Path, str],
        observations: Sequence[RuntimeObservation],
        snapshot_id: Optional[str] = None,
    ) -> ComparisonReport:
        """Run Discovery (read-only) on repo_path, then compare its findings against observations."""
        root = Path(repo_path).resolve()
        findings = RepositoryScanner().scan_repository(root)
        return self.comparison.compare(findings, observations, repository=str(repo_path), snapshot_id=snapshot_id)

    def detect_drift(self, before: RuntimeSnapshot, after: RuntimeSnapshot) -> DriftReport:
        """Diff two snapshots of the same endpoint(s) captured at different times."""
        return self.drift.diff(before, after)


def main():
    """CLI entrypoint: observe / compare / drift subcommands, JSON to stdout."""
    if len(sys.argv) < 2:
        print(f"Usage: python3 {sys.argv[0]} <observe|compare|drift> [args...]", file=sys.stderr)
        sys.exit(1)

    command = sys.argv[1]
    pipeline = RuntimePipeline()

    try:
        if command == "observe":
            endpoints = sys.argv[2:]
            if not endpoints:
                print(f"Usage: python3 {sys.argv[0]} observe <endpoint> [endpoint...]", file=sys.stderr)
                sys.exit(1)
            snapshot = pipeline.observe_endpoints(endpoints)

            # Persistence is deliberately kept out of RuntimePipeline/observe_endpoints()
            # itself (observation stays a pure computation, same separation the
            # class already had) -- this CLI boundary is the explicit, minimal
            # persistence path so the snapshot becomes real application state
            # instead of only stdout. Uses the exact same database the API/
            # dashboard reads from (analysis/intelligence/persistence/database.py's
            # own default, honoring ECDAT_DB_PATH exactly like the API layer does).
            from analysis.intelligence.persistence.database import DEFAULT_DB_PATH, create_database
            from analysis.intelligence.persistence.runtime import save_runtime_snapshot

            db_path = os.environ.get("ECDAT_DB_PATH", DEFAULT_DB_PATH)
            conn = create_database(db_path)
            try:
                save_runtime_snapshot(conn, snapshot)
            finally:
                conn.close()

            print(snapshot.to_json())

        elif command == "compare":
            if len(sys.argv) < 4:
                print(f"Usage: python3 {sys.argv[0]} compare <repository_path> <snapshot.json>", file=sys.stderr)
                sys.exit(1)
            repo_path, snapshot_path = sys.argv[2], sys.argv[3]
            snapshot = pipeline.snapshot_store.load(snapshot_path)
            report = pipeline.compare_repository(repo_path, snapshot.observations, snapshot_id=snapshot.snapshot_id)
            print(report.to_json())

        elif command == "drift":
            if len(sys.argv) < 4:
                print(f"Usage: python3 {sys.argv[0]} drift <before_snapshot.json> <after_snapshot.json>", file=sys.stderr)
                sys.exit(1)
            before = pipeline.snapshot_store.load(sys.argv[2])
            after = pipeline.snapshot_store.load(sys.argv[3])
            print(pipeline.detect_drift(before, after).to_json())

        else:
            print(f"Unknown command: {command}", file=sys.stderr)
            sys.exit(1)

        sys.exit(0)
    except Exception as e:
        print(f"Error executing runtime pipeline: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
