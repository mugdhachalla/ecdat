import { Card, CardBody, SectionHeader, ConfidenceBadge, ProgressIndicator } from "../../components/primitives";
import { formatBeliefScore } from "../../utils/format";

/**
 * Section 3: Confidence. Sourced from RiskAssessment.confidence_score /
 * .confidence_classification -- the only two Confidence fields the backend
 * actually returns for a finding. ConfidenceResult.explanation and
 * .supporting_evidence are produced by the Confidence Engine but are not
 * persisted anywhere (docs/frontend_backend_contract.md Section 4, and
 * confirmed as an open item in the Phase 0.5 audit) -- there is no backend
 * field to render them from, so this section says so explicitly rather
 * than fabricating text or silently omitting the gap.
 */
export function ConfidenceSection({ risk }) {
  return (
    <Card id="finding-section-3">
      <CardBody>
        <SectionHeader index={3} title="Confidence" description="Dempster-Shafer evidential Belief in this finding, not a calibrated probability" />

        {!risk ? (
          <p className="text-sm text-ink-muted">No confidence assessment available yet — this finding has not been risk-assessed.</p>
        ) : (
          <>
            <div className="flex flex-wrap items-center gap-4">
              <ConfidenceBadge classification={risk.confidence_classification} score={risk.confidence_score} showScore={false} />
              <div className="min-w-[220px] flex-1">
                <ProgressIndicator
                  value={risk.confidence_score}
                  tone="confidence-confirmed"
                  label="Belief score"
                  valueLabel={`${formatBeliefScore(risk.confidence_score)} (Belief)`}
                />
              </div>
            </div>

            <p className="mt-4 text-xs text-ink-muted">
              The classification (<span className="font-medium text-ink-secondary">{risk.confidence_classification}</span>) is the
              qualitative category the Confidence Engine assigned. The score above is a Belief(H) value in [0, 1] from Dempster-Shafer
              evidence theory — it is not a calibrated statistical probability. See the Evidence section above for the observations
              underlying this score.
            </p>
            <p className="mt-2 text-xs text-ink-faint">
              A per-finding confidence explanation and supporting-evidence list are produced internally by the Confidence Engine but are
              not currently persisted by the backend, so they cannot be shown here (known limitation, not a frontend omission).
            </p>
          </>
        )}
      </CardBody>
    </Card>
  );
}
