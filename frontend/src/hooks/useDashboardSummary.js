import { useApiRequest } from "./useApiRequest";
import { dashboardApi } from "../services/api";

export function useDashboardSummary({ repositoryId } = {}) {
  return useApiRequest(() => dashboardApi.getDashboardSummary({ repositoryId }), [repositoryId]);
}
