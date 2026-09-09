import { MetricCard } from "../../components/primitives";

/** Reuses DashboardSummarySchema (already fetched for the dashboard) -- no new backend call needed for this row. */
export function InventorySummary({ summary }) {
  const algorithmCount = Object.keys(summary.algorithm_distribution ?? {}).length;

  return (
    <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-5">
      <MetricCard label="Repositories" value={summary.repository_count} />
      <MetricCard label="Assets (Files)" value={summary.files_scanned} />
      <MetricCard label="Findings" value={summary.total_findings} />
      <MetricCard label="Distinct Algorithms" value={algorithmCount} />
      <MetricCard
        label="Quantum Vulnerable"
        value={summary.quantum_vulnerable}
        accent={summary.quantum_vulnerable > 0 ? "critical" : "neutral"}
      />
    </div>
  );
}
