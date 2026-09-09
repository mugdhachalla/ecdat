import { MetricCard } from "../../components/primitives";

/**
 * Top-line dashboard metrics. Every value is copied directly from
 * DashboardSummarySchema (GET /api/v1/dashboard/summary); the only
 * arithmetic performed here is summing `critical_risk + high_risk` for one
 * combined display card -- both addends are already-authoritative counts
 * the backend computed, this does not reclassify or re-derive risk.
 */
export function HeadlineMetrics({ summary }) {
  const highOrCritical = summary.critical_risk + summary.high_risk;

  return (
    <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
      <MetricCard label="Total Findings" value={summary.total_findings} caption={`${summary.files_scanned} files scanned`} />
      <MetricCard
        label="Quantum Vulnerable"
        value={summary.quantum_vulnerable}
        caption={`${summary.classical_weaknesses} classical-only weaknesses`}
        accent={summary.quantum_vulnerable > 0 ? "critical" : "neutral"}
      />
      <MetricCard
        label="High / Critical Risk"
        value={highOrCritical}
        caption={`${summary.critical_risk} critical · ${summary.high_risk} high`}
        accent={summary.critical_risk > 0 ? "critical" : highOrCritical > 0 ? "high" : "neutral"}
      />
      <MetricCard
        label="Migration Required"
        value={summary.pqc_migration_candidates}
        caption="PQC migration candidates"
        accent={summary.pqc_migration_candidates > 0 ? "accent" : "neutral"}
      />
    </div>
  );
}
