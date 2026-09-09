import { Badge } from "./Badge";
import { ASSESSMENT_STATE_TONES, lookupTone } from "../../utils/semantics";

/**
 * Renders RiskAssessmentState / risk_assessment_state (ASSESSED/UNCERTAIN)
 * verbatim. UNCERTAIN is never downgraded to a quiet/neutral tone -- it is
 * a genuine "this conclusion is not fully supported yet" signal.
 */
export function StatusBadge({ value, className }) {
  const { tone, label } = lookupTone(ASSESSMENT_STATE_TONES, value);
  return (
    <Badge tone={tone} className={className}>
      {label.toUpperCase()}
    </Badge>
  );
}
