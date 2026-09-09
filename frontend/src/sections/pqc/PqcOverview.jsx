import { MetricCard } from "../../components/primitives";

/**
 * Overview tallies computed purely by counting the `migration_priority` /
 * `requires_manual_review` values each real PQCRecommendation already
 * carries (see hooks usage in pages/PQC.jsx) -- no priority is assigned or
 * reinterpreted here, only counted. Labeled "of N findings shown" rather
 * than a fleet-wide total, matching sections/runtime/RuntimeOverview.jsx's
 * convention, since this page is bounded to one page of findings.
 */
export function PqcOverview({ pqcResults, totalFindingsCount }) {
  const withRecommendation = pqcResults.filter((r) => r.pqc);
  const manualReview = withRecommendation.filter((r) => r.pqc.requires_manual_review).length;
  const critical = withRecommendation.filter((r) => r.pqc.migration_priority === "CRITICAL").length;
  const high = withRecommendation.filter((r) => r.pqc.migration_priority === "HIGH").length;

  return (
    <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
      <MetricCard label="Quantum-Vulnerable Findings" value={totalFindingsCount} />
      <MetricCard
        label="Manual Review Required"
        value={manualReview}
        caption={`of ${withRecommendation.length} findings shown`}
        accent={manualReview > 0 ? "high" : "neutral"}
      />
      <MetricCard
        label="Critical Migration Priority"
        value={critical}
        caption={`of ${withRecommendation.length} findings shown`}
        accent={critical > 0 ? "critical" : "neutral"}
      />
      <MetricCard
        label="High Migration Priority"
        value={high}
        caption={`of ${withRecommendation.length} findings shown`}
        accent={high > 0 ? "high" : "neutral"}
      />
    </div>
  );
}
