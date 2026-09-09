import {
  AlgorithmBadge,
  ConfidenceBadge,
  SeverityBadge,
  QuantumStatusBadge,
  StatusBadge,
  Badge,
} from "../../components/primitives";
import { formatLocation, enumLabel } from "../../utils/format";

/**
 * The "complete chain at a glance" hero. Every value below is read
 * straight from the FindingDetailResponse this page already fetched --
 * nothing here is computed. If risk/pqc are not yet available for this
 * finding, the corresponding hero segment is omitted rather than
 * showing a fabricated placeholder value.
 */
export function FindingHero({ detail }) {
  const { finding, risk_assessment: risk, pqc_recommendation: pqc, migration_guidance: migration } = detail;
  const manualReviewRequired = Boolean(pqc?.requires_manual_review || migration?.manual_review_required);

  return (
    <div className="rounded-lg border border-border bg-surface-raised p-6 shadow-panel">
      {manualReviewRequired && (
        <div className="mb-4 flex items-center gap-2 rounded-md border border-severity-medium/40 bg-severity-medium/10 px-3 py-2 text-sm font-medium text-severity-medium">
          <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-severity-medium" aria-hidden="true" />
          Manual review required before acting on this finding's recommendation.
        </div>
      )}
      <div className="flex flex-wrap items-start justify-between gap-6">
        <div>
          <div className="flex items-center gap-2">
            <AlgorithmBadge algorithm={finding.algorithm} variant={finding.variant} className="text-sm" />
            <span className="text-sm text-ink-secondary">{finding.operation}</span>
          </div>
          <div className="mt-2 font-mono text-sm text-ink-muted">{formatLocation(finding.file, finding.line)}</div>
          <div className="mt-1 text-xs text-ink-faint">Finding ID: {finding.id}</div>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {risk ? (
            <ConfidenceBadge classification={risk.confidence_classification} score={risk.confidence_score} />
          ) : (
            <Badge tone="unknown">NOT YET ASSESSED</Badge>
          )}
          {risk && <SeverityBadge value={risk.overall_risk_classification} />}
          {risk && risk.assessment_state === "UNCERTAIN" && <StatusBadge value="UNCERTAIN" />}
          {pqc && <QuantumStatusBadge value={pqc.quantum_vulnerability_status} />}
        </div>
      </div>

      {pqc && pqc.primary_candidate && (
        <div className="mt-5 flex flex-wrap items-center gap-2 border-t border-border-subtle pt-4 text-sm">
          <span className="font-mono text-ink-secondary">
            {finding.algorithm} {finding.operation}
          </span>
          <span className="text-ink-faint">→</span>
          <span className="rounded bg-accent-soft px-2 py-0.5 font-medium text-accent">{enumLabel(pqc.recommended_action)}</span>
          <span className="text-ink-faint">→</span>
          <span className="font-mono font-semibold text-ink-primary">{pqc.primary_candidate}</span>
          <span className="text-ink-faint">→</span>
          <span className="text-ink-secondary">{enumLabel(pqc.migration_strategy)}</span>
          {pqc.migration_priority !== "NOT_APPLICABLE" && (
            <span className="ml-auto flex items-center gap-2">
              <span className="text-xs font-semibold uppercase tracking-wider text-severity-high">Migration Required</span>
              <SeverityBadge value={pqc.migration_priority} />
            </span>
          )}
        </div>
      )}
    </div>
  );
}
