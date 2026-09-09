import { Card, CardBody, SectionHeader, SectionLink, LoadingState, EmptyState } from "../../components/primitives";
import { useRuntimeSnapshots } from "../../hooks/useRuntimeSnapshots";
import { formatNumber } from "../../utils/format";

/**
 * DashboardSummarySchema has no runtime field (the backend's dashboard
 * aggregation does not compute one -- see docs/api_specification.md
 * Section 3's endpoint list). This card is composed client-side from a
 * second, real backend call (GET /api/v1/runtime/snapshots) rather than
 * fabricating a "Runtime Coverage" number that doesn't exist anywhere on
 * the backend. It shows only what that endpoint actually returns:
 * snapshot count and the most recent capture time -- both untouched.
 */
export function RuntimeCoverageCard() {
  const { status, data: snapshots, error } = useRuntimeSnapshots();

  return (
    <Card>
      <CardBody>
        <SectionHeader
          title="Runtime Coverage"
          description="Captured TLS observation snapshots (SnapshotStore)"
          right={<SectionLink to="/runtime">View Runtime</SectionLink>}
        />
        {status === "loading" && <LoadingState rows={2} />}
        {status === "error" && (
          <p className="text-sm text-ink-muted">Runtime snapshot data unavailable ({error?.message ?? "unknown error"}).</p>
        )}
        {status === "success" && snapshots.length === 0 && (
          <EmptyState title="No runtime snapshots captured yet" description="Runtime observation has not been run against any endpoint yet." />
        )}
        {status === "success" && snapshots.length > 0 && (
          <div className="flex items-baseline gap-6">
            <div>
              <div className="text-2xl font-semibold tabular-nums text-ink-primary">{formatNumber(snapshots.length)}</div>
              <div className="mt-0.5 text-xs text-ink-secondary">Snapshots captured</div>
            </div>
            <div>
              <div className="text-sm font-mono text-ink-primary">
                {snapshots[snapshots.length - 1].captured_at}
              </div>
              <div className="mt-0.5 text-xs text-ink-secondary">Most recent capture</div>
            </div>
          </div>
        )}
      </CardBody>
    </Card>
  );
}
