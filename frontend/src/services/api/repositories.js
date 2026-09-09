import { apiGet, apiPost } from "./client";

/** GET /api/v1/repositories */
export function listRepositories() {
  return apiGet("/api/v1/repositories");
}

/** GET /api/v1/repositories/{id} -- overview: repository + asset_count + finding_count. */
export function getRepositoryOverview(repositoryId) {
  return apiGet(`/api/v1/repositories/${encodeURIComponent(repositoryId)}`);
}

/** POST /api/v1/repositories -- register a repository record directly (no scan). */
export function createRepository({ name, path }) {
  return apiPost("/api/v1/repositories", { name, path });
}
