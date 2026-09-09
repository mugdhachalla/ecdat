import { useApiRequest } from "./useApiRequest";
import { repositoriesApi } from "../services/api";

/**
 * Repositories, each enriched with its real overview (asset_count,
 * finding_count from GET /api/v1/repositories/{id}). Repository counts are
 * typically small (a handful in a demo environment), so fetching each
 * overview individually here is bounded and does not duplicate the
 * per-repository query the backend already exposes -- there is no bulk
 * "all repositories with counts" endpoint.
 */
export function useRepositoriesOverview() {
  return useApiRequest(async () => {
    const repos = await repositoriesApi.listRepositories();
    const overviews = await Promise.all(repos.map((r) => repositoriesApi.getRepositoryOverview(r.id)));
    return overviews;
  }, []);
}
