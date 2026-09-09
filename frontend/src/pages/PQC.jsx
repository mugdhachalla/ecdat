import { AppShell } from "../components/layout/AppShell";
import { PageHeader, LoadingState, ErrorState, EmptyState } from "../components/primitives";
import { useFindings } from "../hooks/useFindings";
import { useApiRequest } from "../hooks/useApiRequest";
import { findingsApi } from "../services/api";
import { PqcOverview } from "../sections/pqc/PqcOverview";
import { PqcRecommendationsTable } from "../sections/pqc/PqcRecommendationsTable";

// Bounds the per-finding PQC fan-out (GET /findings/{id}/pqc has no bulk
// equivalent -- see docs/frontend_api_gaps.md). Matches the same
// documented-bound pattern as RuntimePage's RUNTIME_FINDINGS_PAGE_SIZE.
const PQC_FINDINGS_PAGE_SIZE = 50;

/**
 * "What needs post-quantum migration, and what does ECDAT recommend?"
 * Scoped server-side to quantum_vulnerability_status=QUANTUM_VULNERABLE
 * (the same real filter PqcMigrationPage already established), then joined
 * with each finding's real PQCRecommendation. This page assigns no
 * priority, maps no algorithm to a PQC candidate, and computes no
 * confidence -- every value shown is the backend's own, verbatim.
 */
export function PQC() {
  const findingsReq = useFindings({
    page: 1,
    page_size: PQC_FINDINGS_PAGE_SIZE,
    sort_by: "algorithm",
    sort_dir: "asc",
    quantum_vulnerability_status: "QUANTUM_VULNERABLE",
  });

  const findingIds = findingsReq.status === "success" ? findingsReq.data.items.map((i) => i.finding.id) : [];

  const pqcReq = useApiRequest(async () => {
    const results = await Promise.all(
      findingIds.map(async (id) => ({ findingId: id, pqc: await findingsApi.getFindingPqc(id) })),
    );
    return results;
  }, [JSON.stringify(findingIds)]);

  const loading = findingsReq.status === "loading" || (findingIds.length > 0 && pqcReq.status === "loading");
  const failed = findingsReq.status === "error" || pqcReq.status === "error";
  const error = findingsReq.error ?? pqcReq.error;

  return (
    <AppShell title="PQC">
      <PageHeader
        eyebrow="Post-Quantum"
        title="What needs post-quantum migration?"
        description="GET /api/v1/findings (quantum_vulnerability_status=QUANTUM_VULNERABLE) joined with each finding's real PQCRecommendation (GET /findings/{id}/pqc) — every recommendation below is ECDAT_PQC_V1, verbatim."
      />

      {loading && <LoadingState label="Loading PQC recommendations…" rows={6} />}
      {!loading && failed && (
        <ErrorState
          error={error}
          onRetry={() => {
            findingsReq.reload();
            pqcReq.reload();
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
          <PqcOverview pqcResults={pqcReq.data ?? []} totalFindingsCount={findingsReq.data.pagination.total} />
          <PqcRecommendationsTable
            findings={findingsReq.data.items}
            pqcResults={pqcReq.data ?? []}
            totalFindingsCount={findingsReq.data.pagination.total}
          />
        </div>
      )}
    </AppShell>
  );
}
