import { Card, CardBody, SectionHeader, StatusBadge, Badge } from "../../components/primitives";

/**
 * Section 8: Unknown / Uncertain -- a consolidated summary of every
 * uncertainty signal already present elsewhere on this page (RiskAssessment
 * .assessment_state/.unknown_factors, PQCRecommendation.unknown_factors/
 * .requires_manual_review, MigrationGuidance.unknown_factors/
 * .manual_review_required). Nothing here is computed: it is a read-only
 * rollup that exists purely so uncertainty is never buried at the bottom
 * of a long page. ECDAT is evidence-driven -- this section exists so that
 * is never quietly true only in the fine print.
 */
export function UncertaintySection({ risk, pqc, migration }) {
  const unknownFactors = [
    ...(risk?.unknown_factors ?? []).map((f) => ({ source: "Risk", factor: f })),
    ...(pqc?.unknown_factors ?? []).map((f) => ({ source: "PQC", factor: f })),
    ...(migration?.unknown_factors ?? []).map((f) => ({ source: "Migration", factor: f })),
  ];

  const flags = [
    risk?.assessment_state === "UNCERTAIN" && "Risk assessment state is UNCERTAIN",
    pqc?.requires_manual_review && "PQC recommendation requires manual review",
    migration?.manual_review_required && "Migration guidance requires manual review",
  ].filter(Boolean);

  const isFullyResolved = unknownFactors.length === 0 && flags.length === 0 && risk && pqc;

  return (
    <Card id="finding-section-8">
      <CardBody>
        <SectionHeader
          index={8}
          title="Unknown / Uncertain"
          description="Every uncertainty signal ECDAT has flagged for this finding, in one place"
        />

        {isFullyResolved ? (
          <div className="flex items-center gap-2 text-sm text-ink-secondary">
            <StatusBadge value="ASSESSED" />
            <span>No unknown factors and no manual-review flags are present for this finding's current assessment.</span>
          </div>
        ) : (
          <div className="space-y-4">
            {flags.length > 0 && (
              <ul className="space-y-1.5">
                {flags.map((flag) => (
                  <li key={flag} className="flex items-center gap-2 text-sm text-ink-primary">
                    <Badge tone="severity-medium">FLAG</Badge>
                    {flag}
                  </li>
                ))}
              </ul>
            )}

            {unknownFactors.length > 0 && (
              <div>
                <div className="text-xs font-semibold uppercase tracking-wider text-ink-muted">Unknown Factors</div>
                <ul className="mt-1.5 flex flex-wrap gap-1.5">
                  {unknownFactors.map(({ source, factor }, i) => (
                    <li
                      key={`${source}-${factor}-${i}`}
                      className="rounded bg-severity-medium/10 px-2 py-0.5 font-mono text-xs text-severity-medium ring-1 ring-inset ring-severity-medium/30"
                    >
                      {source}: {factor}
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {(!risk || !pqc) && (
              <p className="text-sm text-ink-muted">
                {!risk && "This finding has not been risk-assessed yet. "}
                {!pqc && "No PQC recommendation exists for this finding yet."}
              </p>
            )}
          </div>
        )}
      </CardBody>
    </Card>
  );
}
