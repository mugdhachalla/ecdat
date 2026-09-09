import { useNavigate } from "react-router-dom";
import { Card, CardBody, SectionHeader, DataTable, EmptyState, SeverityBadge } from "../../components/primitives";

/** DashboardSummarySchema.priority_findings: the backend's own top-10 CRITICAL-risk list (see queries.py:get_dashboard_summary). */
export function PriorityFindingsCard({ summary }) {
  const navigate = useNavigate();
  const findings = summary.priority_findings ?? [];

  const columns = [
    { key: "algorithm", header: "Algorithm", render: (row) => <span className="font-mono text-ink-primary">{row.algorithm}</span> },
    { key: "file", header: "Location", render: (row) => <span className="text-ink-secondary">{row.file}</span> },
    { key: "overall_risk_classification", header: "Risk", render: (row) => <SeverityBadge value={row.overall_risk_classification} /> },
    { key: "quantum_urgency", header: "Quantum Urgency", render: (row) => <SeverityBadge value={row.quantum_urgency} /> },
  ];

  return (
    <Card>
      <CardBody>
        <SectionHeader title="Priority Findings" description="Findings with overall_risk_classification = CRITICAL" />
        {findings.length === 0 ? (
          <EmptyState title="No critical-risk findings" description="Nothing in the current inventory is classified CRITICAL." />
        ) : (
          <DataTable
            columns={columns}
            rows={findings}
            rowKey={(row) => row.finding_id}
            onRowClick={(row) => navigate(`/findings/${row.finding_id}`)}
          />
        )}
      </CardBody>
    </Card>
  );
}
