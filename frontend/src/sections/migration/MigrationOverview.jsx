import { MetricCard } from "../../components/primitives";

/**
 * Overview tallies computed purely by counting the `migration_priority` /
 * `manual_review_required` values each real MigrationGuidance already
 * carries (see hooks usage in pages/Migration.jsx) -- nothing here is
 * recalculated, only counted.
 */
export function MigrationOverview({ migrationResults, totalFindingsCount }) {
  const withGuidance = migrationResults.filter((r) => r.migration);
  const manualReview = withGuidance.filter((r) => r.migration.manual_review_required).length;
  const critical = withGuidance.filter((r) => r.migration.migration_priority === "CRITICAL").length;
  const high = withGuidance.filter((r) => r.migration.migration_priority === "HIGH").length;

  return (
    <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
      <MetricCard label="Findings In Scope" value={totalFindingsCount} />
      <MetricCard
        label="Manual Review Required"
        value={manualReview}
        caption={`of ${withGuidance.length} findings shown`}
        accent={manualReview > 0 ? "high" : "neutral"}
      />
      <MetricCard
        label="Critical Migration Priority"
        value={critical}
        caption={`of ${withGuidance.length} findings shown`}
        accent={critical > 0 ? "critical" : "neutral"}
      />
      <MetricCard
        label="High Migration Priority"
        value={high}
        caption={`of ${withGuidance.length} findings shown`}
        accent={high > 0 ? "high" : "neutral"}
      />
    </div>
  );
}
