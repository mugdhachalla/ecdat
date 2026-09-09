import { MetricCard } from "../../components/primitives";

const CORROBORATING_OUTCOMES = new Set(["CORROBORATED"]);
const SHADOW_OUTCOMES = new Set(["STATIC_ONLY_UNVERIFIED"]);

/**
 * Overview tallies are computed purely by counting the `outcome` value
 * ComparisonEngine already returned for each finding in `runtimeStatuses`
 * (see hooks/useFindingsRuntimeStatuses.js) -- no comparison logic runs
 * here. Labeled "of N findings shown" rather than a fleet-wide total,
 * because no repository-wide runtime endpoint exists to make a true total
 * possible (documented limitation, not an omission).
 */
export function RuntimeOverview({ snapshotCount, runtimeStatuses }) {
  const corroborated = runtimeStatuses.filter((r) => CORROBORATING_OUTCOMES.has(r.runtime.outcome)).length;
  const shadow = runtimeStatuses.filter((r) => SHADOW_OUTCOMES.has(r.runtime.outcome)).length;
  const noCoverage = runtimeStatuses.filter((r) => r.runtime.outcome === "NO_RUNTIME_COVERAGE").length;

  return (
    <div>
      <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
        <MetricCard label="Snapshots Captured" value={snapshotCount} />
        <MetricCard label="Corroborated" value={corroborated} caption={`of ${runtimeStatuses.length} findings shown`} accent="accent" />
        <MetricCard label="Shadow" value={shadow} caption={`of ${runtimeStatuses.length} findings shown`} accent={shadow > 0 ? "high" : "neutral"} />
        <MetricCard label="No Runtime Coverage" value={noCoverage} caption={`of ${runtimeStatuses.length} findings shown`} />
      </div>
      <p className="mt-3 text-xs text-ink-faint">
        Runtime evidence corroborates or qualifies static findings — it does not prove absence of usage. Shadow and No Coverage findings
        may still be actively used through paths this runtime observation did not exercise.
      </p>
    </div>
  );
}
