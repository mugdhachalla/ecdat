import {
  Card,
  CardBody,
  DetailField,
  DetailGrid,
  SeverityBadge,
  StatusBadge,
  ConfidenceBadge,
  Badge,
  FindingLink,
  EmptyState,
} from "../../components/primitives";
import { enumLabel } from "../../utils/format";

function GuidanceGroup({ eyebrow, question, items }) {
  if (!items || items.length === 0) return null;
  return (
    <div>
      <div className="text-[10px] font-semibold uppercase tracking-widest text-accent">{eyebrow}</div>
      <h4 className="mt-0.5 text-xs font-medium text-ink-secondary">{question}</h4>
      <ul className="mt-2 space-y-1.5">
        {items.map((item, i) => (
          <li key={i} className="flex gap-2 text-sm text-ink-primary">
            <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-ink-faint" aria-hidden="true" />
            {item}
          </li>
        ))}
      </ul>
    </div>
  );
}

/**
 * One finding's full MigrationGuidance (ECDAT_MIGRATION_V1), verbatim.
 * `currentRisk` is the finding's latest_overall_risk_classification from
 * the Findings list response (docs/api_specification.md Section 10) --
 * MigrationGuidance itself carries risk_assessment_state (ASSESSED/
 * UNCERTAIN) but not the risk classification, so this is the one field on
 * this card sourced from a different, already-real backend response rather
 * than from the guidance object itself.
 *
 * The five groups below (Understand/Migrate/Prepare/Validate/Verify) are a
 * relabeling of MigrationGuidance's existing checklist fields into a more
 * actionable reading order -- the same grouping already used on Finding
 * Detail's Migration section -- not a new field or a new decision.
 */
export function MigrationGuidanceCard({ finding, currentRisk, migration, unavailableReason }) {
  if (!migration) {
    return (
      <Card>
        <CardBody>
          <div className="mb-4 flex items-center justify-between gap-4">
            <FindingLink findingId={finding.id} algorithm={finding.algorithm} variant={finding.variant} file={finding.file} line={finding.line} />
          </div>
          <EmptyState
            title="Migration guidance not available"
            description={unavailableReason ?? "Migration guidance requires an upstream risk assessment and PQC recommendation."}
          />
        </CardBody>
      </Card>
    );
  }

  return (
    <Card>
      <CardBody>
        <div className="mb-4 flex flex-wrap items-start justify-between gap-4">
          <FindingLink findingId={finding.id} algorithm={finding.algorithm} variant={finding.variant} file={finding.file} line={finding.line} />
          {migration.manual_review_required && <Badge tone="severity-medium">MANUAL REVIEW REQUIRED</Badge>}
        </div>

        {/* UNDERSTAND: what is currently happening. */}
        <div className="mb-5 rounded-md bg-surface p-3">
          <div className="text-[10px] font-semibold uppercase tracking-widest text-accent">Understand</div>
          <p className="mt-1 text-sm text-ink-secondary">{migration.explanation}</p>
        </div>

        <DetailGrid columns={4}>
          <DetailField label="Operation" value={migration.current_operation} />
          <DetailField label="Current Risk" value={currentRisk ? <SeverityBadge value={currentRisk} /> : null} />
          <DetailField label="Guidance Type" value={enumLabel(migration.guidance_type)} />
          <DetailField label="Recommended Target" value={migration.recommended_target} mono />
          <DetailField
            label="Migration Priority"
            value={migration.migration_priority !== "NOT_APPLICABLE" ? <SeverityBadge value={migration.migration_priority} /> : "Not applicable"}
          />
          <DetailField label="Migration Strategy" value={enumLabel(migration.migration_strategy)} />
          <DetailField
            label="Confidence"
            value={<ConfidenceBadge classification={migration.confidence_classification} score={migration.confidence_score} />}
          />
          <DetailField label="Risk Assessment State" value={<StatusBadge value={migration.risk_assessment_state} />} />
        </DetailGrid>

        {migration.alternate_targets.length > 0 && (
          <p className="mt-3 text-sm text-ink-secondary">
            <span className="text-ink-muted">Alternate targets: </span>
            <span className="font-mono">{migration.alternate_targets.join(", ")}</span>
          </p>
        )}

        <div className="mt-6 grid grid-cols-1 gap-6 border-t border-border-subtle pt-5 sm:grid-cols-2">
          <GuidanceGroup eyebrow="Migrate" question="What should change?" items={migration.recommended_actions} />
          <GuidanceGroup eyebrow="Prepare" question="What should be investigated first?" items={migration.pre_migration_checks} />
          <GuidanceGroup eyebrow="Validate" question="How should the change be validated?" items={migration.validation_steps} />
          <GuidanceGroup eyebrow="Verify" question="What should be confirmed for compatibility?" items={migration.compatibility_considerations} />
        </div>

        {migration.unknown_factors.length > 0 && (
          <div className="mt-5 rounded-md border border-severity-medium/30 bg-severity-medium/5 p-3">
            <div className="text-xs font-semibold uppercase tracking-wider text-severity-medium">Unknown Factors</div>
            <ul className="mt-1.5 flex flex-wrap gap-1.5">
              {migration.unknown_factors.map((factor) => (
                <li key={factor} className="rounded bg-surface-overlay px-2 py-0.5 font-mono text-xs text-ink-secondary">
                  {factor}
                </li>
              ))}
            </ul>
          </div>
        )}
      </CardBody>
    </Card>
  );
}
