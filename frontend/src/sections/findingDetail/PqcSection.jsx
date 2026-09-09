import {
  Card,
  CardBody,
  SectionHeader,
  DetailField,
  DetailGrid,
  QuantumStatusBadge,
  SeverityBadge,
  Badge,
} from "../../components/primitives";
import { enumLabel } from "../../utils/format";

/** Section 5: PQC Decision. Every field is PQCRecommendation, verbatim (ECDAT_PQC_V1). Never mapped/derived on the frontend. */
export function PqcSection({ pqc }) {
  if (!pqc) {
    return (
      <Card id="finding-section-5">
        <CardBody>
          <SectionHeader index={5} title="PQC Decision" description="Post-quantum migration recommendation" />
          <p className="text-sm text-ink-muted">No PQC recommendation available yet for this finding.</p>
        </CardBody>
      </Card>
    );
  }

  return (
    <Card>
      <CardBody>
        <SectionHeader
          index={5}
          title="PQC Decision"
          description="ECDAT_PQC_V1 recommendation"
          right={pqc.requires_manual_review && <Badge tone="severity-medium">MANUAL REVIEW REQUIRED</Badge>}
        />

        <div className="mb-5 flex flex-wrap items-center gap-2 rounded-md bg-surface p-3 text-sm">
          <span className="font-mono text-ink-secondary">
            {pqc.input_algorithm} {pqc.input_operation}
          </span>
          <span className="text-ink-faint">→</span>
          <span className="font-medium text-accent">{enumLabel(pqc.recommended_action)}</span>
          {pqc.primary_candidate && (
            <>
              <span className="text-ink-faint">→</span>
              <span className="font-mono font-semibold text-ink-primary">{pqc.primary_candidate}</span>
            </>
          )}
          {pqc.migration_strategy !== "NOT_APPLICABLE" && (
            <>
              <span className="text-ink-faint">→</span>
              <span className="text-ink-secondary">{enumLabel(pqc.migration_strategy)}</span>
            </>
          )}
        </div>

        <DetailGrid columns={3}>
          <DetailField label="Quantum Vulnerability" value={<QuantumStatusBadge value={pqc.quantum_vulnerability_status} />} />
          <DetailField label="Recommended Action" value={enumLabel(pqc.recommended_action)} />
          <DetailField
            label="Migration Priority"
            value={pqc.migration_priority !== "NOT_APPLICABLE" ? <SeverityBadge value={pqc.migration_priority} /> : "Not applicable"}
          />
          <DetailField label="Primary Candidate" value={pqc.primary_candidate} mono />
          <DetailField
            label="Alternate Candidates"
            value={pqc.alternate_candidates.length > 0 ? pqc.alternate_candidates.join(", ") : null}
            mono
          />
          <DetailField label="Migration Strategy" value={enumLabel(pqc.migration_strategy)} />
        </DetailGrid>

        {pqc.policy_references.length > 0 && (
          <div className="mt-5">
            <div className="text-xs font-semibold uppercase tracking-wider text-ink-muted">Policy References</div>
            <div className="mt-1.5 flex flex-wrap gap-1.5">
              {pqc.policy_references.map((ref) => (
                <span key={ref} className="rounded bg-surface-overlay px-2 py-0.5 font-mono text-xs text-ink-secondary">
                  {ref}
                </span>
              ))}
            </div>
          </div>
        )}

        {pqc.unknown_factors.length > 0 && (
          <div className="mt-5 rounded-md border border-severity-medium/30 bg-severity-medium/5 p-3">
            <div className="text-xs font-semibold uppercase tracking-wider text-severity-medium">Unknown Factors</div>
            <ul className="mt-1.5 flex flex-wrap gap-1.5">
              {pqc.unknown_factors.map((factor) => (
                <li key={factor} className="rounded bg-surface-overlay px-2 py-0.5 font-mono text-xs text-ink-secondary">
                  {factor}
                </li>
              ))}
            </ul>
          </div>
        )}

        <p className="mt-5 text-sm text-ink-secondary">{pqc.explanation}</p>
      </CardBody>
    </Card>
  );
}
