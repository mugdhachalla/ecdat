/**
 * Visual-tone lookup tables, keyed by the exact enum strings the backend
 * contracts define (analysis/intelligence/contracts/*, analysis/intelligence
 * /migration/models.py). These maps assign a *display color/tone* to a
 * value the backend already produced -- they never decide *which* value
 * applies to a finding. Adding a tone here for a value that does not exist
 * in the backend's own enum is a bug; every key below is copied verbatim
 * from the contract source, not invented.
 *
 * Every tone also carries a short `label` used instead of raw enum text in
 * places that want a friendlier phrase -- but the underlying value driving
 * color/icon selection is always the untouched backend string.
 */

// CryptographicSeverity / OverallRisk (LOW, MEDIUM, HIGH, CRITICAL) plus the
// UNKNOWN sentinel severity/urgency can carry (risk_contract.py).
export const SEVERITY_TONES = {
  LOW: { tone: "severity-low", label: "Low" },
  MEDIUM: { tone: "severity-medium", label: "Medium" },
  HIGH: { tone: "severity-high", label: "High" },
  CRITICAL: { tone: "severity-critical", label: "Critical" },
  UNKNOWN: { tone: "unknown", label: "Unknown" },
};

// ConfidenceClassification (evidence_contract.py).
export const CONFIDENCE_TONES = {
  CONFIRMED: { tone: "confidence-confirmed", label: "Confirmed" },
  PROBABLE: { tone: "confidence-probable", label: "Probable" },
  POSSIBLE: { tone: "confidence-possible", label: "Possible" },
  UNKNOWN: { tone: "unknown", label: "Unknown" },
};

// RiskAssessmentState (risk_contract.py) / risk_assessment_state echoed by
// PQCRecommendation and MigrationGuidance.
export const ASSESSMENT_STATE_TONES = {
  ASSESSED: { tone: "confidence-confirmed", label: "Assessed" },
  UNCERTAIN: { tone: "severity-medium", label: "Uncertain" },
};

// Union of ComparisonOutcome (runtime_contract.py) and Migration's own
// RuntimeStatus (migration/models.py) -- Finding Detail surfaces both
// vocabularies (raw `runtime.outcome` and `migration_guidance.runtime_status`)
// as two distinct fields, never merged into one.
export const RUNTIME_TONES = {
  CORROBORATED: { tone: "confidence-confirmed", label: "Corroborated" },
  SHADOW: { tone: "severity-medium", label: "Shadow" },
  RUNTIME_ONLY: { tone: "severity-medium", label: "Runtime Only" },
  MISMATCH: { tone: "severity-critical", label: "Mismatch" },
  NOT_AVAILABLE: { tone: "unknown", label: "Not Available" },
  NO_RUNTIME_COVERAGE: { tone: "unknown", label: "No Runtime Coverage" },
  STATIC_ONLY_UNVERIFIED: { tone: "severity-medium", label: "Static Only (Unverified)" },
  RUNTIME_ONLY_UNMAPPED: { tone: "severity-medium", label: "Runtime Only (Unmapped)" },
  OUT_OF_RUNTIME_SCOPE: { tone: "unknown", label: "Out of Runtime Scope" },
  UNKNOWN: { tone: "unknown", label: "Unknown" },
};

// QuantumVulnerabilityStatus (pqc_contract.py).
export const QUANTUM_STATUS_TONES = {
  QUANTUM_VULNERABLE: { tone: "severity-critical", label: "Quantum Vulnerable" },
  NOT_QUANTUM_VULNERABLE: { tone: "confidence-confirmed", label: "Not Quantum Vulnerable" },
  CLASSICAL_WEAKNESS_ONLY: { tone: "severity-high", label: "Classical Weakness Only" },
  UNKNOWN: { tone: "unknown", label: "Unknown" },
};

export function lookupTone(map, value) {
  if (value === null || value === undefined) return { tone: "unknown", label: "Unknown" };
  return map[value] ?? { tone: "unknown", label: String(value) };
}
