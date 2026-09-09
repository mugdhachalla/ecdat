import { useApiRequest } from "./useApiRequest";
import { findingsApi } from "../services/api";

/** Backs the Finding Detail page: GET /api/v1/findings/{id}. */
export function useFindingDetail(findingId) {
  return useApiRequest((signal) => findingsApi.getFindingDetail(findingId, { signal }), [findingId]);
}
