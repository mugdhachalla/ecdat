import { Badge } from "./Badge";
import { QUANTUM_STATUS_TONES, lookupTone } from "../../utils/semantics";

/** Renders PQCRecommendation.quantum_vulnerability_status verbatim -- QUANTUM_VULNERABLE / NOT_QUANTUM_VULNERABLE / CLASSICAL_WEAKNESS_ONLY / UNKNOWN. */
export function QuantumStatusBadge({ value, className }) {
  const { tone, label } = lookupTone(QUANTUM_STATUS_TONES, value);
  return (
    <Badge tone={tone} className={className}>
      {label.toUpperCase()}
    </Badge>
  );
}
