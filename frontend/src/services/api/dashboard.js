import { apiGet } from "./client";

/** GET /api/v1/dashboard/summary -- see docs/api_specification.md Section 9. */
export function getDashboardSummary({ repositoryId } = {}) {
  return apiGet("/api/v1/dashboard/summary", { query: { repository_id: repositoryId } });
}
