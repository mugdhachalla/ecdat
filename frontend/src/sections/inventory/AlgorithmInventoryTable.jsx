import { Card, CardBody, SectionHeader, DataTable, AlgorithmBadge } from "../../components/primitives";
import { TallyBadges } from "../../components/charts/TallyBadges";
import { groupFindingsByAlgorithm } from "../../utils/aggregate";

/**
 * "What cryptography exists?" -- one row per distinct (algorithm, variant)
 * actually discovered, built from a single GET /api/v1/findings call (see
 * useInventoryFindings). Risk/Quantum columns are tallies of each row's own
 * already-authoritative classification (see utils/aggregate.js) -- never a
 * new classification computed for the algorithm as a whole.
 */
export function AlgorithmInventoryTable({ findingsPage }) {
  const groups = groupFindingsByAlgorithm(findingsPage.items);
  const truncated = findingsPage.pagination.total > findingsPage.items.length;

  const columns = [
    {
      key: "algorithm",
      header: "Algorithm",
      render: (row) => <AlgorithmBadge algorithm={row.algorithm} variant={row.variant} />,
    },
    { key: "count", header: "Usage Count", render: (row) => <span className="font-mono text-ink-primary">{row.count}</span> },
    { key: "risk", header: "Risk (of findings shown)", render: (row) => <TallyBadges tally={row.riskTally} kind="severity" /> },
    { key: "quantum", header: "Quantum Status (of findings shown)", render: (row) => <TallyBadges tally={row.quantumTally} kind="quantum" /> },
  ];

  return (
    <Card>
      <CardBody>
        <SectionHeader
          index={1}
          title="Algorithm Inventory"
          description="Every distinct algorithm/variant discovered across scanned repositories"
        />
        <DataTable columns={columns} rows={groups} rowKey={(row) => `${row.algorithm}::${row.variant ?? ""}`} />
        {truncated && (
          <p className="mt-3 text-xs text-ink-faint">
            Showing the first {findingsPage.items.length} of {findingsPage.pagination.total} findings (backend page_size limit) — counts
            above reflect only this subset. See the Findings screen for the complete, paginated list.
          </p>
        )}
      </CardBody>
    </Card>
  );
}
