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

// Interpretive copy for each raw ComparisonOutcome, written once here so
// every screen that shows a runtime outcome (Runtime screen, Finding
// Detail) explains it the same way. This is product copy, not intelligence
// logic -- it never changes which outcome value is shown, only how the
// existing value is explained to a reader.
export const RUNTIME_OUTCOME_GUIDANCE = {
  CORROBORATED:
    "Static discovery and an independent runtime observation agree: this cryptographic usage is confirmed active, not just present in source.",
  STATIC_ONLY_UNVERIFIED:
    "Static discovery found this usage, but runtime observation did not corroborate it. This does not mean the code is dead — investigate inactive paths, fallback logic, test-only code, or conditional execution that this scan's runtime coverage did not exercise.",
  NO_RUNTIME_COVERAGE:
    "No runtime observation exists for this finding. This is a coverage gap, not a security finding — runtime observation has not been run against the relevant endpoint yet, or does not apply here.",
  OUT_OF_RUNTIME_SCOPE:
    "This kind of cryptographic usage (by algorithm/operation) is not something a TLS-handshake observer could ever detect at runtime, regardless of coverage.",
  RUNTIME_ONLY_UNMAPPED:
    "An algorithm was observed live at runtime with no corresponding static finding in scope. This is reported at the observation level, not tied to one specific finding_id.",
  MISMATCH:
    "Static discovery and runtime observation disagree. (Note: the current backend does not yet derive this state automatically for any finding — see docs/api_specification.md Section 7.)",
};

export function lookupTone(map, value) {
  if (value === null || value === undefined) return { tone: "unknown", label: "Unknown" };
  return map[value] ?? { tone: "unknown", label: String(value) };
}
