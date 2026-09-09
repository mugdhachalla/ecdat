import { Card, CardBody, SectionHeader, RuntimeStatusBadge } from "../../components/primitives";

/**
 * Section 7: Runtime. `runtime` is a RuntimeComparisonResult -- the exact
 * outcome the real ComparisonEngine produced for this finding against the
 * most recent snapshot (see docs/api_specification.md Section 7). This
 * component never invents MISMATCH or any outcome the backend did not
 * return, and never guesses when no runtime data exists -- it renders
 * whatever the engine's own NO_RUNTIME_COVERAGE/OUT_OF_RUNTIME_SCOPE
 * explanation says.
 */
export function RuntimeSection({ runtime }) {
  const isUnavailable = runtime.outcome === "NO_RUNTIME_COVERAGE" || runtime.outcome === "OUT_OF_RUNTIME_SCOPE";

  return (
    <Card>
      <CardBody>
        <SectionHeader
          index={7}
          title="Runtime"
          description="Static-vs-runtime comparison against the most recent captured snapshot"
          right={<RuntimeStatusBadge value={runtime.outcome} />}
        />

        {isUnavailable ? (
          <p className="text-sm text-ink-muted">
            Runtime coverage is not available for this finding right now. {runtime.explanation}
          </p>
        ) : (
          <>
            <p className="text-sm text-ink-secondary">{runtime.explanation}</p>
            {runtime.matched_algorithms.length > 0 && (
              <p className="mt-2 text-xs text-ink-muted">
                Matched algorithms:{" "}
                <span className="font-mono text-ink-secondary">{runtime.matched_algorithms.join(", ")}</span>
              </p>
            )}
          </>
        )}
      </CardBody>
    </Card>
  );
}
