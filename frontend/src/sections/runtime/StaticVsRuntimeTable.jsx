import { Card, CardBody, SectionHeader, DataTable, EmptyState, RuntimeStatusBadge, FindingLink } from "../../components/primitives";

/**
 * One row per finding, joining its static CryptoFinding fields with the
 * real per-finding RuntimeComparisonResult (GET /findings/{id}/runtime --
 * see hooks/useFindingsRuntimeStatuses.js). No repository-wide runtime
 * endpoint exists, so this table is bounded to the findings passed in
 * (the Runtime screen caps this to one page) -- documented, not hidden.
 */
export function StaticVsRuntimeTable({ findings, runtimeStatuses, totalFindingsCount }) {
  const runtimeByFindingId = new Map(runtimeStatuses.map((r) => [r.findingId, r.runtime]));

  const rows = findings.map((item) => ({
    finding: item.finding,
    runtime: runtimeByFindingId.get(item.finding.id),
  }));

  const columns = [
    {
      key: "finding",
      header: "Static Finding",
      render: (row) => <FindingLink findingId={row.finding.id} algorithm={row.finding.algorithm} variant={row.finding.variant} file={row.finding.file} line={row.finding.line} />,
    },
    { key: "operation", header: "Operation", render: (row) => <span className="text-ink-secondary">{row.finding.operation}</span> },
    {
      key: "status",
      header: "Runtime Status",
      render: (row) => (row.runtime ? <RuntimeStatusBadge value={row.runtime.outcome} /> : <span className="text-ink-faint">—</span>),
    },
    {
      key: "matched",
      header: "Matched Algorithms",
      render: (row) =>
        row.runtime?.matched_algorithms?.length ? (
          <span className="font-mono text-xs text-ink-secondary">{row.runtime.matched_algorithms.join(", ")}</span>
        ) : (
          <span className="text-ink-faint">—</span>
        ),
    },
  ];

  return (
    <Card>
      <CardBody>
        <SectionHeader
          index={3}
          title="Static vs Runtime"
          description="Every finding's ComparisonEngine outcome against the most recent snapshot"
        />
        {rows.length === 0 ? (
          <EmptyState title="No findings to compare" description="Scan a repository first." />
        ) : (
          <DataTable columns={columns} rows={rows} rowKey={(row) => row.finding.id} />
        )}
        {totalFindingsCount > findings.length && (
          <p className="mt-3 text-xs text-ink-faint">
            Showing runtime status for {findings.length} of {totalFindingsCount} findings. A repository-wide runtime endpoint does not
            exist yet — see docs/api_specification.md Section 7.
          </p>
        )}
      </CardBody>
    </Card>
  );
}
