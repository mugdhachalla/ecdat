import { Link } from "react-router-dom";

/**
 * A compact "what requires attention" strip for the top of the Dashboard.
 * Every number here is copied straight from DashboardSummarySchema (already
 * fetched for the rest of the page) -- no new backend call, no new
 * aggregation, no invented threshold. It only decides *whether to show a
 * line*, never a value: each line's number is the backend's own count.
 */
export function NeedsAttentionBanner({ summary }) {
  const items = [
    summary.critical_risk > 0 && {
      to: "/findings?risk=CRITICAL",
      label: `${summary.critical_risk} CRITICAL risk finding${summary.critical_risk === 1 ? "" : "s"}`,
      tone: "text-severity-critical",
    },
    summary.quantum_vulnerable > 0 && {
      to: "/pqc",
      label: `${summary.quantum_vulnerable} quantum-vulnerable finding${summary.quantum_vulnerable === 1 ? "" : "s"}`,
      tone: "text-severity-high",
    },
    summary.pqc_migration_candidates > 0 && {
      to: "/pqc",
      label: `${summary.pqc_migration_candidates} PQC migration candidate${summary.pqc_migration_candidates === 1 ? "" : "s"}`,
      tone: "text-accent",
    },
    summary.not_yet_assessed > 0 && {
      to: "/findings",
      label: `${summary.not_yet_assessed} finding${summary.not_yet_assessed === 1 ? "" : "s"} not yet risk-assessed`,
      tone: "text-ink-secondary",
    },
  ].filter(Boolean);

  if (items.length === 0) {
    return (
      <div className="rounded-lg border border-confidence-confirmed/30 bg-confidence-confirmed/5 px-4 py-3 text-sm text-confidence-confirmed">
        No CRITICAL-risk findings, no PQC migration candidates, and every finding has been risk-assessed.
      </div>
    );
  }

  return (
    <div className="flex flex-wrap items-center gap-x-6 gap-y-2 rounded-lg border border-border bg-surface-raised px-4 py-3">
      <span className="text-xs font-semibold uppercase tracking-widest text-ink-muted">Needs Attention</span>
      {items.map((item) => (
        <Link key={item.label} to={item.to} className={`text-sm font-medium hover:underline ${item.tone}`}>
          {item.label}
        </Link>
      ))}
    </div>
  );
}
