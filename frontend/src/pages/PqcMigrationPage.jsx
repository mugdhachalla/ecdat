import { FindingsListPage } from "./FindingsListPage";

/**
 * PQC Migration is not a separate backend concept -- there is no bulk "PQC
 * migration queue" endpoint (docs/frontend_api_gaps.md). This view reuses
 * the real Findings screen, scoped to a real, already-supported server-side
 * filter (quantum_vulnerability_status=QUANTUM_VULNERABLE -- see
 * docs/api_specification.md Section 10) rather than a frontend-computed
 * aggregation. Every row and its recommended action/priority still comes
 * straight from the backend's latest PQCRecommendation for that finding.
 */
export function PqcMigrationPage() {
  return (
    <FindingsListPage
      eyebrow="Post-Quantum Migration"
      title="PQC Migration"
      description="Findings filtered to quantum_vulnerability_status = QUANTUM_VULNERABLE — the same data as Findings, scoped to what PQC flagged for migration."
      presetFilters={{ quantum_vulnerability_status: "QUANTUM_VULNERABLE" }}
    />
  );
}
