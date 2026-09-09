import { Badge } from "./Badge";
import { CONFIDENCE_TONES, lookupTone } from "../../utils/semantics";
import { formatBeliefScore } from "../../utils/format";

/**
 * Renders ConfidenceClassification (CONFIRMED/PROBABLE/POSSIBLE/UNKNOWN)
 * verbatim. Optionally shows the numeric Belief score alongside it, always
 * visually secondary to the classification -- the score is not a
 * calibrated probability and must never be presented as the headline value
 * (docs/frontend_backend_contract.md Section 4).
 */
export function ConfidenceBadge({ classification, score, showScore = true, className }) {
  const { tone, label } = lookupTone(CONFIDENCE_TONES, classification);
  return (
    <Badge tone={tone} className={className}>
      {label.toUpperCase()}
      {showScore && score !== undefined && score !== null && (
        <span className="text-ink-muted font-normal">· {formatBeliefScore(score)}</span>
      )}
    </Badge>
  );
}
