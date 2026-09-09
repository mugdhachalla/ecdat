import { Card, CardBody, SectionHeader, RuntimeStatusBadge } from "../../components/primitives";
import { RUNTIME_OUTCOME_GUIDANCE } from "../../utils/semantics";

/**
 * Section 7: Runtime. `runtime` is a RuntimeComparisonResult -- the exact
 * outcome the real ComparisonEngine produced for this finding against the
 * most recent snapshot (see docs/api_specification.md Section 7). This
 * component never invents MISMATCH or any outcome the backend did not
 * return, and never guesses when no runtime data exists -- it renders the
 * engine's own explanation, plus (Phase 2) a general interpretive note so
 * SHADOW/CORROBORATED/NO_RUNTIME_COVERAGE are never read as "unused",
 * "confirmed 100%", or "something is broken" respectively.
 */
export function RuntimeSection({ runtime }) {
  const isUnavailable = runtime.outcome === "NO_RUNTIME_COVERAGE" || runtime.outcome === "OUT_OF_RUNTIME_SCOPE";
  const isCorroborated = runtime.outcome === "CORROBORATED";
  const guidance = RUNTIME_OUTCOME_GUIDANCE[runtime.outcome];

  return (
    <Card id="finding-section-7">
      <CardBody>
        <SectionHeader
          index={7}
          title="Runtime"
          description="Static-vs-runtime comparison against the most recent captured snapshot"
          right={<RuntimeStatusBadge value={runtime.outcome} />}
        />

        {isCorroborated ? (
          <div className="rounded-md border border-confidence-confirmed/30 bg-confidence-confirmed/5 p-4">
            <p className="text-sm font-medium text-confidence-confirmed">Static discovery + runtime observation = independent corroboration</p>
            <p className="mt-1 text-sm text-ink-secondary">{runtime.explanation}</p>
          </div>
        ) : (
          <p className="text-sm text-ink-secondary">
            {isUnavailable && <span className="text-ink-muted">Runtime coverage is not available for this finding. </span>}
            {runtime.explanation}
          </p>
        )}

        {runtime.matched_algorithms.length > 0 && (
          <p className="mt-2 text-xs text-ink-muted">
            Matched algorithms: <span className="font-mono text-ink-secondary">{runtime.matched_algorithms.join(", ")}</span>
          </p>
        )}

        {guidance && !isCorroborated && <p className="mt-3 text-xs text-ink-faint">{guidance}</p>}
      </CardBody>
    </Card>
  );
}
