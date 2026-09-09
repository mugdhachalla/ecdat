import { apiGet } from "./client";

/** GET /api/v1/findings -- paginated/filterable/sortable inventory. See docs/api_specification.md Section 10. */
export function listFindings(params = {}) {
  return apiGet("/api/v1/findings", { query: params });
}

/** GET /api/v1/findings/{id} -- full composed investigation view (finding, evidence, risk, pqc, migration, runtime). */
export function getFindingDetail(findingId, { signal } = {}) {
  return apiGet(`/api/v1/findings/${encodeURIComponent(findingId)}`, { signal });
}

/** GET /api/v1/findings/{id}/evidence */
export function getFindingEvidence(findingId) {
  return apiGet(`/api/v1/findings/${encodeURIComponent(findingId)}/evidence`);
}

/** GET /api/v1/findings/{id}/risk */
export function getFindingRisk(findingId) {
  return apiGet(`/api/v1/findings/${encodeURIComponent(findingId)}/risk`);
}

/** GET /api/v1/findings/{id}/risk/history */
export function getFindingRiskHistory(findingId) {
  return apiGet(`/api/v1/findings/${encodeURIComponent(findingId)}/risk/history`);
}

/** GET /api/v1/findings/{id}/pqc */
export function getFindingPqc(findingId) {
  return apiGet(`/api/v1/findings/${encodeURIComponent(findingId)}/pqc`);
}

/** GET /api/v1/findings/{id}/pqc/history */
export function getFindingPqcHistory(findingId) {
  return apiGet(`/api/v1/findings/${encodeURIComponent(findingId)}/pqc/history`);
}

/** GET /api/v1/findings/{id}/migration -- on-demand MigrationGuidance, see LOCKED DECISION 3. */
export function getFindingMigration(findingId) {
  return apiGet(`/api/v1/findings/${encodeURIComponent(findingId)}/migration`);
}

/** GET /api/v1/findings/{id}/runtime */
export function getFindingRuntime(findingId) {
  return apiGet(`/api/v1/findings/${encodeURIComponent(findingId)}/runtime`);
}
