/**
 * Pure client-side tallying helpers for the Inventory screen. Every input
 * value these functions read (`latest_overall_risk_classification`,
 * `latest_quantum_vulnerability_status`, `algorithm`, `variant`) is already
 * a backend-authoritative classification from a FindingListItemSchema row
 * (GET /api/v1/findings) -- these functions only count/group existing
 * values, they never assign, infer, or recompute a classification. This is
 * the same operation the backend's own GROUP BY queries perform
 * (analysis/intelligence/persistence/queries.py), just applied here because
 * no per-algorithm cross-tab endpoint exists yet
 * (see docs/frontend_api_gaps.md).
 */

/**
 * Groups findings by (algorithm, variant) and returns, per group: usage
 * count, and a tally of how many carry each overall_risk_classification /
 * quantum_vulnerability_status value already present on that row.
 */
export function groupFindingsByAlgorithm(items) {
  const groups = new Map();

  for (const item of items) {
    const key = `${item.finding.algorithm}::${item.finding.variant ?? ""}`;
    if (!groups.has(key)) {
      groups.set(key, {
        algorithm: item.finding.algorithm,
        variant: item.finding.variant,
        count: 0,
        riskTally: {},
        quantumTally: {},
      });
    }
    const group = groups.get(key);
    group.count += 1;

    const risk = item.latest_overall_risk_classification;
    if (risk) group.riskTally[risk] = (group.riskTally[risk] ?? 0) + 1;

    const quantum = item.latest_quantum_vulnerability_status;
    if (quantum) group.quantumTally[quantum] = (group.quantumTally[quantum] ?? 0) + 1;
  }

  return Array.from(groups.values()).sort((a, b) => b.count - a.count);
}
