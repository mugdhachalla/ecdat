/**
 * Pure display-formatting helpers. Nothing here interprets, classifies, or
 * derives an intelligence value -- nothing here decides whether an
 * algorithm is quantum-vulnerable, whether a risk is high, or what a
 * confidence score "means". It only turns already-authoritative backend
 * values into readable text.
 */

/** "QUANTUM_VULNERABLE" -> "Quantum Vulnerable". Formatting only -- the enum value itself is never altered for badge/color logic. */
export function enumLabel(value) {
  if (value === null || value === undefined || value === "") return "Unknown";
  return String(value)
    .split("_")
    .map((word) => word.charAt(0) + word.slice(1).toLowerCase())
    .join(" ");
}

/**
 * A ConfidenceResult/RiskAssessment confidence_score is a Dempster-Shafer
 * Belief(H) value in [0,1], not a calibrated probability -- see
 * docs/frontend_backend_contract.md Section 4. Formatted as a percentage
 * for compact display, but callers must pair this with the qualitative
 * `classification` field and must never present it as "X% likely".
 */
export function formatBeliefScore(score) {
  if (score === null || score === undefined) return "—";
  return `${Math.round(score * 100)}%`;
}

export function formatNumber(value) {
  if (value === null || value === undefined) return "—";
  return new Intl.NumberFormat("en-US").format(value);
}

/** file/line -> "auth/auth.py:42". Never fabricates a location the backend didn't supply. */
export function formatLocation(file, line) {
  if (!file) return "—";
  return line ? `${file}:${line}` : file;
}

export function isPresent(value) {
  return value !== null && value !== undefined && value !== "";
}
