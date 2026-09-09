import { useApiRequest } from "./useApiRequest";
import { runtimeApi } from "../services/api";

/** GET /api/v1/runtime/snapshots -- metadata-only list, used for the Dashboard's Runtime Coverage card. */
export function useRuntimeSnapshots() {
  return useApiRequest(() => runtimeApi.listRuntimeSnapshots(), []);
}
