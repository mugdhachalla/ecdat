import { useApiRequest } from "./useApiRequest";
import { findingsApi } from "../services/api";

/**
 * Fetches GET /api/v1/findings/{id}/runtime for a bounded list of
 * finding_ids, in parallel. There is no repository-wide runtime-comparison
 * endpoint (docs/api_specification.md Section 7 documents this limitation
 * explicitly) -- this hook does not invent one; it calls the real
 * per-finding endpoint once per id and returns the real results unchanged.
 * Callers must bound `findingIds` (the Runtime screen caps it to one page
 * of findings) to avoid an unbounded fan-out of requests.
 */
export function useFindingsRuntimeStatuses(findingIds) {
  return useApiRequest(async () => {
    const results = await Promise.all(
      findingIds.map(async (id) => ({ findingId: id, runtime: await findingsApi.getFindingRuntime(id) })),
    );
    return results;
  }, [JSON.stringify(findingIds)]);
}
