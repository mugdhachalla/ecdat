import { Badge } from "./Badge";
import { enumLabel } from "../../utils/format";

// EvidenceSource (evidence_contract.py): SOURCE_CODE, CONFIGURATION,
// DEPENDENCY, CERTIFICATE, RUNTIME. Tone is purely decorative categorization
// (which "lane" of evidence this is), not a strength/confidence judgment.
const SOURCE_TONES = {
  SOURCE_CODE: "accent",
  CONFIGURATION: "confidence-probable",
  DEPENDENCY: "confidence-possible",
  CERTIFICATE: "severity-medium",
  RUNTIME: "confidence-confirmed",
};

export function EvidenceSourceBadge({ source, className }) {
  return (
    <Badge tone={SOURCE_TONES[source] ?? "neutral"} className={className}>
      {enumLabel(source)}
    </Badge>
  );
}
