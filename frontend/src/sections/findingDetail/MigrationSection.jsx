import {
  Card,
  CardBody,
  SectionHeader,
  DetailField,
  DetailGrid,
  SeverityBadge,
  RuntimeStatusBadge,
  Badge,
  EmptyState,
} from "../../components/primitives";
import { enumLabel } from "../../utils/format";

function ChecklistGroup({ eyebrow, question, items }) {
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
 * Section 6: Migration Guidance. Every field is MigrationGuidance, verbatim
 * (ECDAT_MIGRATION_V1, generated on demand by the real MigrationPipeline --
 * see docs/api_specification.md Section 8). `migration_priority` here is
 * never recomputed; it is required to equal PQCRecommendation.migration_priority
 * exactly, and this component does not re-derive it.
 *
 * Phase 2: the five checklist arrays are grouped into UNDERSTAND / MIGRATE /
 * PREPARE / VALIDATE / VERIFY -- a relabeling of the existing fields into a
 * more actionable reading order, not a new field or a new decision. No
 * readiness score is computed; each group either has items or is omitted.
 */
export function MigrationSection({ migration, unavailableReason }) {
  if (!migration) {
    return (
      <Card id="finding-section-6">
        <CardBody>
          <SectionHeader index={6} title="Migration Guidance" description="Actionable migration path, generated on demand" />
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
        <SectionHeader
          index={6}
          title="Migration Guidance"
          description="What is happening now, and what to do about it"
          right={migration.manual_review_required && <Badge tone="severity-medium">MANUAL REVIEW REQUIRED</Badge>}
        />

        {/* UNDERSTAND: what is currently happening. */}
        <div className="mb-5 rounded-md bg-surface p-3">
          <div className="text-[10px] font-semibold uppercase tracking-widest text-accent">Understand</div>
          <p className="mt-1 text-sm text-ink-secondary">{migration.explanation}</p>
        </div>

        <DetailGrid columns={4}>
          <DetailField label="Guidance Type" value={enumLabel(migration.guidance_type)} />
          <DetailField label="Recommended Target" value={migration.recommended_target} mono />
          <DetailField
            label="Migration Priority"
            value={migration.migration_priority !== "NOT_APPLICABLE" ? <SeverityBadge value={migration.migration_priority} /> : "Not applicable"}
          />
          <DetailField label="Runtime Status" value={<RuntimeStatusBadge value={migration.runtime_status} />} />
        </DetailGrid>

        {migration.alternate_targets.length > 0 && (
          <p className="mt-3 text-sm text-ink-secondary">
            <span className="text-ink-muted">Alternate targets: </span>
            <span className="font-mono">{migration.alternate_targets.join(", ")}</span>
          </p>
        )}

        <div className="mt-6 grid grid-cols-1 gap-6 border-t border-border-subtle pt-5 sm:grid-cols-2">
          <ChecklistGroup eyebrow="Migrate" question="What should change?" items={migration.recommended_actions} />
          <ChecklistGroup eyebrow="Prepare" question="What should engineering investigate first?" items={migration.pre_migration_checks} />
          <ChecklistGroup eyebrow="Validate" question="What should be tested?" items={migration.validation_steps} />
          <ChecklistGroup eyebrow="Verify" question="What should be confirmed for compatibility?" items={migration.compatibility_considerations} />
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
