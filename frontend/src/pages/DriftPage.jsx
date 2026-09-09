import { AppShell } from "../components/layout/AppShell";
import { PageHeader, LoadingState, ErrorState, EmptyState, Card, CardBody, SectionHeader, DetailField, DetailGrid } from "../components/primitives";
import { useRuntimeDrift } from "../hooks/useRuntimeDrift";
import { DriftChangeCard } from "../components/charts/DriftChangeCard";

/**
 * "Did anything drift?" -- GET /api/v1/runtime/drift, comparing the two
 * most recently captured snapshots via the real DriftEngine. See
 * docs/api_specification.md's Runtime section; no second drift engine and
 * no risk classification exists on this page.
 */
export function DriftPage() {
  const { status, data: report, error, reload } = useRuntimeDrift();

  return (
    <AppShell title="Drift">
      <PageHeader
        eyebrow="Runtime Intelligence"
        title="Did anything drift?"
        description="GET /api/v1/runtime/drift — the real DriftEngine's comparison of the two most recently captured snapshots."
      />

      {status === "loading" && <LoadingState label="Loading drift report…" rows={5} />}
      {status === "error" && <ErrorState error={error} onRetry={reload} />}

      {status === "success" && report === null && (
        <EmptyState
          title="Not enough snapshots yet"
          description="Drift detection compares the two most recently captured runtime snapshots. Capture at least two snapshots to see a drift report here."
        />
      )}

      {status === "success" && report !== null && (
        <div className="space-y-6">
          <Card>
            <CardBody>
              <SectionHeader index={1} title="Comparison Scope" description="Which two snapshots this drift report compares" />
              <DetailGrid columns={3}>
                <DetailField label="Before Snapshot" value={report.before_snapshot_id} mono />
                <DetailField label="After Snapshot" value={report.after_snapshot_id} mono />
                <DetailField label="Generated At" value={report.generated_at} mono />
              </DetailGrid>
              {report.endpoint_scope.length > 0 && (
                <p className="mt-3 text-xs text-ink-muted">
                  Endpoint scope: <span className="font-mono text-ink-secondary">{report.endpoint_scope.join(", ")}</span>
                </p>
              )}
            </CardBody>
          </Card>

          <Card>
            <CardBody>
              <SectionHeader
                index={2}
                title="Drift Events"
                description={report.events.length === 0 ? "No changes detected between these two snapshots" : "Before → Change → After"}
              />
              {report.events.length === 0 ? (
                <EmptyState title="No drift detected" description="The environment did not change between these two snapshots." />
              ) : (
                <div className="space-y-3">
                  {report.events.map((event) => (
                    <DriftChangeCard key={event.id} event={event} />
                  ))}
                </div>
              )}
            </CardBody>
          </Card>
        </div>
      )}
    </AppShell>
  );
}
