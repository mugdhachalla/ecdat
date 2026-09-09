import { AppShell } from "../components/layout/AppShell";
import { PageHeader, LoadingState, ErrorState, EmptyState, Card, CardBody } from "../components/primitives";
import { useDashboardSummary } from "../hooks/useDashboardSummary";
import { useInventoryFindings } from "../hooks/useInventoryFindings";
import { useRepositoriesOverview } from "../hooks/useRepositoriesOverview";
import { InventorySummary } from "../sections/inventory/InventorySummary";
import { AlgorithmInventoryTable } from "../sections/inventory/AlgorithmInventoryTable";
import { RepositoriesAssetsTable } from "../sections/inventory/RepositoriesAssetsTable";

/**
 * Inventory answers "what cryptography exists in the environment?" --
 * distinct from Findings, which answers "what does ECDAT believe about
 * individual cryptographic usage?" (see navigation.js). Built from three
 * real backend calls: dashboard summary, one bounded findings page, and
 * per-repository overviews -- no new backend endpoint required, no
 * client-side reclassification of any value.
 */
export function InventoryPage() {
  const summaryReq = useDashboardSummary();
  const findingsReq = useInventoryFindings();
  const reposReq = useRepositoriesOverview();

  const status =
    summaryReq.status === "error" || findingsReq.status === "error" || reposReq.status === "error"
      ? "error"
      : summaryReq.status === "loading" || findingsReq.status === "loading" || reposReq.status === "loading"
        ? "loading"
        : "success";

  const error = summaryReq.error ?? findingsReq.error ?? reposReq.error;
  const reload = () => {
    summaryReq.reload();
    findingsReq.reload();
    reposReq.reload();
  };

  return (
    <AppShell title="Inventory">
      <PageHeader
        eyebrow="Cryptographic Inventory"
        title="What cryptography exists?"
        description="Aggregated from GET /api/v1/dashboard/summary, GET /api/v1/findings, and GET /api/v1/repositories — no value here is computed by the frontend."
      />

      {status === "loading" && <LoadingState label="Loading inventory…" rows={6} />}
      {status === "error" && <ErrorState error={error} onRetry={reload} />}

      {status === "success" && summaryReq.data.total_findings === 0 && (
        <EmptyState title="No inventory yet" description="No repository has been scanned yet." />
      )}

      {status === "success" && summaryReq.data.total_findings > 0 && (
        <div className="space-y-6">
          <InventorySummary summary={summaryReq.data} />
          <AlgorithmInventoryTable findingsPage={findingsReq.data} />
          <RepositoriesAssetsTable overviews={reposReq.data} />

          <Card>
            <CardBody>
              <p className="text-xs text-ink-muted">
                <span className="font-medium text-ink-secondary">Not shown:</span> library/dependency and certificate inventories. The
                backend records DEPENDENCY and CERTIFICATE evidence per finding (see the Evidence section of Finding Detail), but exposes
                no bulk, cross-finding endpoint for them yet — building one here would mean fetching every finding's evidence
                individually, which this page avoids rather than fanning out an unbounded number of requests. This is a documented
                backend gap, not a missing frontend feature.
              </p>
            </CardBody>
          </Card>
        </div>
      )}
    </AppShell>
  );
}
