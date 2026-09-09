import { useApiRequest } from "./useApiRequest";
import { findingsApi } from "../services/api";

// 200 is the backend's own maximum page_size (see
// analysis/intelligence/persistence/queries.py:list_findings_paginated) --
// using it caps this to a single request rather than paginating through an
// unbounded number of calls just to build an algorithm-level tally.
const INVENTORY_PAGE_SIZE = 200;

/**
 * Fetches one page of findings (up to the backend's own page_size cap) for
 * the Inventory screen's algorithm-level breakdown. The per-finding
 * `latest_overall_risk_classification`/`latest_quantum_vulnerability_status`
 * values are already backend-authoritative (see docs/api_specification.md
 * Section 10) -- this hook does not call anything additional per finding,
 * and the Inventory page only ever *counts* these already-classified
 * values, never reclassifies them.
 */
export function useInventoryFindings() {
  return useApiRequest(
    () => findingsApi.listFindings({ page: 1, page_size: INVENTORY_PAGE_SIZE, sort_by: "algorithm", sort_dir: "asc" }),
    [],
  );
}

export { INVENTORY_PAGE_SIZE };
