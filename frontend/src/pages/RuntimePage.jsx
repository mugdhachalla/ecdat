import { AppShell } from "../components/layout/AppShell";
import { PageHeader, LoadingState, ErrorState, EmptyState } from "../components/primitives";
import { useRuntimeSnapshots } from "../hooks/useRuntimeSnapshots";
import { useFindings } from "../hooks/useFindings";
import { useFindingsRuntimeStatuses } from "../hooks/useFindingsRuntimeStatuses";
import { RuntimeOverview } from "../sections/runtime/RuntimeOverview";
import { LatestSnapshotCard } from "../sections/runtime/LatestSnapshotCard";
import { StaticVsRuntimeTable } from "../sections/runtime/StaticVsRuntimeTable";

// Bounds the per-finding runtime fan-out (see useFindingsRuntimeStatuses) --
// a demo-scale repository set fits comfortably; a real fleet-scale
// deployment needs a backend bulk endpoint, not a larger frontend constant.
const RUNTIME_FINDINGS_PAGE_SIZE = 30;

export function RuntimePage() {
  const snapshotsReq = useRuntimeSnapshots();
  const findingsReq = useFindings({ page: 1, page_size: RUNTIME_FINDINGS_PAGE_SIZE, sort_by: "finding_id", sort_dir: "asc" });

  const findingIds = findingsReq.status === "success" ? findingsReq.data.items.map((i) => i.finding.id) : [];
  const runtimeStatusesReq = useFindingsRuntimeStatuses(findingIds);

  const loading = snapshotsReq.status === "loading" || findingsReq.status === "loading" || (findingIds.length > 0 && runtimeStatusesReq.status === "loading");
  const failed = snapshotsReq.status === "error" || findingsReq.status === "error" || runtimeStatusesReq.status === "error";
  const error = snapshotsReq.error ?? findingsReq.error ?? runtimeStatusesReq.error;

  return (
    <AppShell title="Runtime">
      <PageHeader
        eyebrow="Runtime Intelligence"
        title="Is runtime behavior confirming static discovery?"
        description="Static Discovery → Runtime Observation → Comparison → Runtime Status. Every status below is the real ComparisonEngine's own outcome."
      />

      {loading && <LoadingState label="Loading runtime intelligence…" rows={6} />}
      {!loading && failed && <ErrorState error={error} onRetry={() => { snapshotsReq.reload(); findingsReq.reload(); }} />}

      {!loading && !failed && findingsReq.data.items.length === 0 && (
        <EmptyState title="No findings yet" description="Scan a repository first — there is nothing to compare against runtime." />
      )}

      {!loading && !failed && findingsReq.data.items.length > 0 && (
        <div className="space-y-6">
          <RuntimeOverview snapshotCount={snapshotsReq.data?.length ?? 0} runtimeStatuses={runtimeStatusesReq.data ?? []} />
          <LatestSnapshotCard snapshots={snapshotsReq.data ?? []} />
          <StaticVsRuntimeTable
            findings={findingsReq.data.items}
            runtimeStatuses={runtimeStatusesReq.data ?? []}
            totalFindingsCount={findingsReq.data.pagination.total}
          />
        </div>
      )}
    </AppShell>
  );
}
