import { Card, CardBody, SectionHeader, SectionLink } from "../../components/primitives";
import { DistributionBarList } from "../../components/charts/DistributionBarList";
import { enumLabel } from "../../utils/format";

const CONFIDENCE_TONE = {
  CONFIRMED: "confidence-confirmed",
  PROBABLE: "confidence-probable",
  POSSIBLE: "confidence-possible",
  UNKNOWN: "unknown",
};

export function ConfidenceDistributionCard({ summary }) {
  return (
    <Card>
      <CardBody>
        <SectionHeader
          title="Confidence Distribution"
          description="Evidential Belief classification, not a calibrated probability"
          right={<SectionLink to="/findings">View Findings</SectionLink>}
        />
        <DistributionBarList
          data={summary.confidence_distribution}
          toneFor={(label) => CONFIDENCE_TONE[label] ?? "unknown"}
          labelFor={enumLabel}
        />
      </CardBody>
    </Card>
  );
}
