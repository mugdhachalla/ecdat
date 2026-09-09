import { Badge } from "./Badge";
import { SEVERITY_TONES, lookupTone } from "../../utils/semantics";

/**
 * Renders any severity-shaped enum value verbatim: CryptographicSeverity,
 * QuantumUrgency, ContextualPriority, or OverallRisk -- all share the same
 * LOW/MEDIUM/HIGH/CRITICAL(/UNKNOWN) vocabulary. `value` must come directly
 * from a RiskAssessment field; this component never computes it.
 */
export function SeverityBadge({ value, className }) {
  const { tone, label } = lookupTone(SEVERITY_TONES, value);
  return (
    <Badge tone={tone} className={className}>
      {label.toUpperCase()}
    </Badge>
  );
}
