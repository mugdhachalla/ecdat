import { Card, CardBody, SectionHeader, DetailField, DetailGrid, SeverityBadge, StatusBadge, ProgressIndicator } from "../../components/primitives";
import { formatNumber, enumLabel } from "../../utils/format";

/**
 * Section 4: Risk. Every field below is RiskAssessment/RiskFactors,
 * verbatim (analysis/intelligence/contracts/risk_contract.py).
 *
 * Note on scope: RiskContext's own input fields (protection_lifetime,
 * migration_time, quantum_planning_horizon) are consumed by the Risk
 * Engine to compute quantum_exposure_ratio/quantum_urgency but are never
 * echoed back into RiskAssessment or RiskFactors -- the backend contract
 * genuinely has no field for them on a persisted finding, so they cannot
 * be shown here (a real API gap, not a frontend omission; see
 * docs/frontend_api_gaps.md).
 */
export function RiskSection({ risk }) {
  if (!risk) {
    return (
      <Card id="finding-section-4">
        <CardBody>
          <SectionHeader index={4} title="Risk" description="ECDAT_RISK_V1 assessment" />
          <p className="text-sm text-ink-muted">This finding has not been risk-assessed yet.</p>
        </CardBody>
      </Card>
    );
  }

  const factors = risk.risk_factors ?? {};

  return (
    <Card>
      <CardBody>
        <SectionHeader
          index={4}
          title="Risk"
          description="ECDAT_RISK_V1 assessment"
          right={<StatusBadge value={risk.assessment_state} />}
        />

        <DetailGrid columns={4}>
          <DetailField label="Cryptographic Severity" value={<SeverityBadge value={risk.cryptographic_severity} />} />
          <DetailField label="Quantum Urgency" value={<SeverityBadge value={risk.quantum_urgency} />} />
          <DetailField
            label="Quantum Exposure Ratio (QER)"
            value={risk.quantum_exposure_ratio !== null ? formatNumber(risk.quantum_exposure_ratio) : null}
            mono
          />
          <DetailField label="Overall Risk" value={<SeverityBadge value={risk.overall_risk_classification} />} />
        </DetailGrid>

        <div className="mt-5">
          <ProgressIndicator
            value={risk.contextual_priority_score}
            tone="severity-medium"
            label={`Contextual Priority — ${enumLabel(risk.contextual_priority_classification)}`}
            valueLabel={formatNumber(risk.contextual_priority_score)}
          />
        </div>

        <div className="mt-6 border-t border-border-subtle pt-5">
          <h3 className="mb-3 text-xs font-semibold uppercase tracking-wider text-ink-muted">Contextual Risk Factors</h3>
          <DetailGrid columns={3}>
            <DetailField label="Business Criticality" value={factors.business_criticality} />
            <DetailField label="Data Sensitivity" value={factors.data_sensitivity} />
            <DetailField label="External Exposure" value={factors.external_exposure} />
          </DetailGrid>
          <p className="mt-3 text-xs text-ink-faint">
            Protection lifetime, migration time, and quantum planning horizon are RiskContext inputs consumed at assessment time; the
            backend does not currently echo them back on a persisted RiskAssessment, so they cannot be displayed per-finding.
          </p>
        </div>

        {risk.unknown_factors.length > 0 && (
          <div className="mt-5 rounded-md border border-severity-medium/30 bg-severity-medium/5 p-3">
            <div className="text-xs font-semibold uppercase tracking-wider text-severity-medium">Unknown Factors</div>
            <ul className="mt-1.5 flex flex-wrap gap-1.5">
              {risk.unknown_factors.map((factor) => (
                <li key={factor} className="rounded bg-surface-overlay px-2 py-0.5 font-mono text-xs text-ink-secondary">
                  {factor}
                </li>
              ))}
            </ul>
          </div>
        )}

        <p className="mt-5 text-sm text-ink-secondary">{risk.explanation}</p>
      </CardBody>
    </Card>
  );
}
