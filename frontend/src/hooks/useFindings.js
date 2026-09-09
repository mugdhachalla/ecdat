import { useApiRequest } from "./useApiRequest";
import { findingsApi } from "../services/api";

/** Backs the Findings inventory list: GET /api/v1/findings with filters/pagination/sorting. */
export function useFindings(params) {
  return useApiRequest(() => findingsApi.listFindings(params), [JSON.stringify(params)]);
}
