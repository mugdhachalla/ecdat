import { AppShell } from "../components/layout/AppShell";
import { PageHeader, LoadingState, ErrorState, EmptyState } from "../components/primitives";
import { useDashboardSummary } from "../hooks/useDashboardSummary";
import { HeadlineMetrics } from "../sections/dashboard/HeadlineMetrics";
import { RiskDistributionCard } from "../sections/dashboard/RiskDistributionCard";
import { ConfidenceDistributionCard } from "../sections/dashboard/ConfidenceDistributionCard";
import { AlgorithmDistributionCard } from "../sections/dashboard/AlgorithmDistributionCard";
import { PqcActionsCard } from "../sections/dashboard/PqcActionsCard";
import { RuntimeCoverageCard } from "../sections/dashboard/RuntimeCoverageCard";
import { PriorityFindingsCard } from "../sections/dashboard/PriorityFindingsCard";
import { NeedsAttentionBanner } from "../sections/dashboard/NeedsAttentionBanner";

export function DashboardPage() {
  const { status, data: summary, error, reload } = useDashboardSummary();

  return (
    <AppShell title="Dashboard">
      <PageHeader
        eyebrow="ECDAT Dashboard"
        title="Cryptographic Intelligence Overview"
        description="Aggregated from GET /api/v1/dashboard/summary — every number below is computed by the backend, never the browser."
      />

      {status === "loading" && <LoadingState label="Loading dashboard summary…" rows={6} />}
      {status === "error" && <ErrorState error={error} onRetry={reload} />}

      {status === "success" && summary.total_findings === 0 && (
        <EmptyState
          title="No findings yet"
          description="No repository has been scanned yet. Run a scan via POST /api/v1/scans to populate the dashboard."
        />
      )}

      {status === "success" && summary.total_findings > 0 && (
        <div className="space-y-6">
          <NeedsAttentionBanner summary={summary} />
          <HeadlineMetrics summary={summary} />

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
            <RiskDistributionCard summary={summary} />
            <ConfidenceDistributionCard summary={summary} />
            <AlgorithmDistributionCard summary={summary} />
          </div>

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <PqcActionsCard summary={summary} />
            <RuntimeCoverageCard />
          </div>

          <PriorityFindingsCard summary={summary} />
        </div>
      )}
    </AppShell>
  );
}
