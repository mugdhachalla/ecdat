import { Card, CardBody, SectionHeader, DataTable, EmptyState } from "../../components/primitives";

/** GET /api/v1/repositories + GET /api/v1/repositories/{id} per repo (see useRepositoriesOverview). */
export function RepositoriesAssetsTable({ overviews }) {
  const columns = [
    { key: "name", header: "Repository", render: (row) => <span className="text-ink-primary">{row.repository.name}</span> },
    { key: "path", header: "Path", render: (row) => <span className="font-mono text-xs text-ink-muted">{row.repository.path}</span> },
    { key: "assets", header: "Assets", render: (row) => <span className="font-mono">{row.asset_count}</span> },
    { key: "findings", header: "Findings", render: (row) => <span className="font-mono">{row.finding_count}</span> },
    { key: "last_scanned_at", header: "Last Scanned", render: (row) => <span className="text-ink-secondary">{row.repository.last_scanned_at ?? "—"}</span> },
  ];

  return (
    <Card>
      <CardBody>
        <SectionHeader index={2} title="Repositories & Assets" description="GET /api/v1/repositories/{id} overview per repository" />
        {overviews.length === 0 ? (
          <EmptyState title="No repositories scanned yet" description="Run a scan via POST /api/v1/scans to populate this table." />
        ) : (
          <DataTable columns={columns} rows={overviews} rowKey={(row) => row.repository.id} />
        )}
      </CardBody>
    </Card>
  );
}
