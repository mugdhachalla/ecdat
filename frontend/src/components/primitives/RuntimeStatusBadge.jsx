import { Badge } from "./Badge";
import { RUNTIME_TONES, lookupTone } from "../../utils/semantics";

/**
 * Renders any Runtime status value verbatim -- either a raw ComparisonOutcome
 * (CORROBORATED, STATIC_ONLY_UNVERIFIED, NO_RUNTIME_COVERAGE,
 * OUT_OF_RUNTIME_SCOPE, RUNTIME_ONLY_UNMAPPED) from
 * RuntimeComparisonResult.outcome, or Migration's own RuntimeStatus
 * (CORROBORATED, SHADOW, RUNTIME_ONLY, MISMATCH, NOT_AVAILABLE, UNKNOWN)
 * from MigrationGuidance.runtime_status. This component never invents a
 * MISMATCH or any other value the backend did not supply.
 */
export function RuntimeStatusBadge({ value, className }) {
  const { tone, label } = lookupTone(RUNTIME_TONES, value);
  return (
    <Badge tone={tone} className={className}>
      {label.toUpperCase()}
    </Badge>
  );
}
