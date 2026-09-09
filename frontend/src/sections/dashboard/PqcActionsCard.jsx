import { Card, CardBody, SectionHeader, SectionLink } from "../../components/primitives";
import { formatNumber } from "../../utils/format";

function Stat({ label, value, tone }) {
  return (
    <div>
      <div className={`text-2xl font-semibold tabular-nums ${tone}`}>{formatNumber(value)}</div>
      <div className="mt-0.5 text-xs text-ink-secondary">{label}</div>
    </div>
  );
}

/**
 * PQC-relevant counts straight from DashboardSummarySchema. The backend's
 * dashboard aggregation does not currently break these down by
 * PQCRecommendedAction (see docs/frontend_api_gaps.md) -- only the four
 * pre-aggregated counts below exist at this endpoint, so that is exactly
 * what is shown, with no finer breakdown fabricated on the frontend.
 */
export function PqcActionsCard({ summary }) {
  return (
    <Card>
      <CardBody>
        <SectionHeader
          title="PQC Migration Signal"
          description="Quantum-vulnerability counts from the latest PQCRecommendation per finding"
          right={<SectionLink to="/pqc">View PQC Migration</SectionLink>}
        />
        <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
          <Stat label="Quantum Vulnerable" value={summary.quantum_vulnerable} tone="text-severity-critical" />
          <Stat label="Quantum Urgent" value={summary.quantum_urgent} tone="text-severity-high" />
          <Stat label="Classical Weaknesses" value={summary.classical_weaknesses} tone="text-severity-high" />
          <Stat label="Migration Candidates" value={summary.pqc_migration_candidates} tone="text-accent" />
        </div>
      </CardBody>
    </Card>
  );
}
