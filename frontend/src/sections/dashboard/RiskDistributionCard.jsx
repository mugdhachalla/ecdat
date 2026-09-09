import { Card, CardBody, SectionHeader, SectionLink } from "../../components/primitives";
import { DistributionBarList } from "../../components/charts/DistributionBarList";
import { enumLabel, formatNumber } from "../../utils/format";

const RISK_TONE = { LOW: "severity-low", MEDIUM: "severity-medium", HIGH: "severity-high", CRITICAL: "severity-critical" };

export function RiskDistributionCard({ summary }) {
  return (
    <Card>
      <CardBody>
        <SectionHeader
          title="Risk Distribution"
          description="Latest RiskAssessment.overall_risk_classification per finding"
          right={<SectionLink to="/findings">View Findings</SectionLink>}
        />
        <DistributionBarList data={summary.risk_distribution} toneFor={(label) => RISK_TONE[label] ?? "unknown"} labelFor={enumLabel} />
        {summary.not_yet_assessed > 0 && (
          <p className="mt-3 text-xs text-ink-muted">
            {formatNumber(summary.not_yet_assessed)} finding{summary.not_yet_assessed === 1 ? "" : "s"} not yet risk-assessed —
            excluded from the buckets above, not counted as LOW.
          </p>
        )}
      </CardBody>
    </Card>
  );
}
