import { AppShell } from "../components/layout/AppShell";
import { PageHeader, LoadingState, ErrorState, EmptyState } from "../components/primitives";
import { useFindings } from "../hooks/useFindings";
import { useApiRequest } from "../hooks/useApiRequest";
import { findingsApi } from "../services/api";
import { MigrationOverview } from "../sections/migration/MigrationOverview";
import { MigrationGuidanceCard } from "../sections/migration/MigrationGuidanceCard";

// Bounds the per-finding migration-guidance fan-out (GET
// /findings/{id}/migration has no bulk equivalent -- LOCKED DECISION 3,
// docs/api_specification.md Section 8). Same documented-bound pattern as
// RuntimePage/PQC.
const MIGRATION_FINDINGS_PAGE_SIZE = 50;

/**
 * "What should the organization do about its quantum-vulnerable
 * cryptography?" Scoped to the same real backend filter as PQC
 * (quantum_vulnerability_status=QUANTUM_VULNERABLE), then joined with each
 * finding's real, on-demand MigrationGuidance (GET /findings/{id}/migration).
 * This page invents no migration instructions -- every checklist item,
 * target, priority, and flag shown is the backend's own MigrationGuidance,
 * verbatim.
 */
export function Migration() {
  const findingsReq = useFindings({
    page: 1,
    page_size: MIGRATION_FINDINGS_PAGE_SIZE,
    sort_by: "algorithm",
    sort_dir: "asc",
    quantum_vulnerability_status: "QUANTUM_VULNERABLE",
  });

  const findingIds = findingsReq.status === "success" ? findingsReq.data.items.map((i) => i.finding.id) : [];

  const migrationReq = useApiRequest(async () => {
    const results = await Promise.all(
      findingIds.map(async (id) => {
        const response = await findingsApi.getFindingMigration(id);
        return { findingId: id, migration: response.migration_guidance, unavailableReason: response.unavailable_reason };
      }),
    );
    return results;
  }, [JSON.stringify(findingIds)]);

  const loading = findingsReq.status === "loading" || (findingIds.length > 0 && migrationReq.status === "loading");
  const failed = findingsReq.status === "error" || migrationReq.status === "error";
  const error = findingsReq.error ?? migrationReq.error;

  const migrationByFindingId = new Map((migrationReq.data ?? []).map((r) => [r.findingId, r]));

  return (
    <AppShell title="Migration">
      <PageHeader
        eyebrow="Post-Quantum"
        title="What should the organization do?"
        description="GET /api/v1/findings (quantum_vulnerability_status=QUANTUM_VULNERABLE) joined with each finding's real MigrationGuidance (GET /findings/{id}/migration) — every recommendation below is ECDAT_MIGRATION_V1, verbatim."
      />

      {loading && <LoadingState label="Loading migration guidance…" rows={6} />}
      {!loading && failed && (
        <ErrorState
          error={error}
          onRetry={() => {
            findingsReq.reload();
            migrationReq.reload();
          }}
        />
      )}

      {!loading && !failed && findingsReq.data.items.length === 0 && (
        <EmptyState
          title="No quantum-vulnerable findings"
          description="No finding currently has quantum_vulnerability_status = QUANTUM_VULNERABLE. Scan and risk/PQC-assess a repository first."
        />
      )}

      {!loading && !failed && findingsReq.data.items.length > 0 && (
        <div className="space-y-6">
          <MigrationOverview migrationResults={migrationReq.data ?? []} totalFindingsCount={findingsReq.data.pagination.total} />

          <div className="space-y-4">
            {findingsReq.data.items.map((item) => {
              const entry = migrationByFindingId.get(item.finding.id);
              return (
                <MigrationGuidanceCard
                  key={item.finding.id}
                  finding={item.finding}
                  currentRisk={item.latest_overall_risk_classification}
                  migration={entry?.migration}
                  unavailableReason={entry?.unavailableReason}
                />
              );
            })}
          </div>

          {findingsReq.data.pagination.total > findingsReq.data.items.length && (
            <p className="text-xs text-ink-faint">
              Showing {findingsReq.data.items.length} of {findingsReq.data.pagination.total} quantum-vulnerable findings.
            </p>
          )}
        </div>
      )}
    </AppShell>
  );
}
