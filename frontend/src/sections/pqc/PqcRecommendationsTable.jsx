import {
  Card,
  CardBody,
  SectionHeader,
  DataTable,
  EmptyState,
  FindingLink,
  QuantumStatusBadge,
  SeverityBadge,
  ConfidenceBadge,
  StatusBadge,
  Badge,
} from "../../components/primitives";
import { enumLabel } from "../../utils/format";

/**
 * One row per quantum-vulnerable finding, joining its static CryptoFinding
 * fields with the real per-finding PQCRecommendation (GET
 * /findings/{id}/pqc). Every value rendered here is copied straight off
 * that recommendation -- this table performs no algorithm-to-PQC mapping,
 * no priority assignment, and no confidence calculation of its own.
 */
export function PqcRecommendationsTable({ findings, pqcResults, totalFindingsCount }) {
  const pqcByFindingId = new Map(pqcResults.map((r) => [r.findingId, r.pqc]));

  const rows = findings.map((item) => ({
    finding: item.finding,
    pqc: pqcByFindingId.get(item.finding.id),
  }));

  const columns = [
    {
      key: "finding",
      header: "Finding",
      render: (row) => (
        <FindingLink findingId={row.finding.id} algorithm={row.finding.algorithm} variant={row.finding.variant} file={row.finding.file} line={row.finding.line} />
      ),
    },
    { key: "operation", header: "Operation", render: (row) => <span className="text-ink-secondary">{row.finding.operation}</span> },
    {
      key: "quantum_status",
      header: "Quantum Status",
      render: (row) => (row.pqc ? <QuantumStatusBadge value={row.pqc.quantum_vulnerability_status} /> : <span className="text-ink-faint">—</span>),
    },
    {
      key: "recommended_action",
      header: "Recommended Action",
      render: (row) => (row.pqc ? <span className="text-ink-secondary">{enumLabel(row.pqc.recommended_action)}</span> : <span className="text-ink-faint">—</span>),
    },
    {
      key: "primary_candidate",
      header: "Primary Candidate",
      render: (row) =>
        row.pqc?.primary_candidate ? <span className="font-mono text-ink-primary">{row.pqc.primary_candidate}</span> : <span className="text-ink-faint">—</span>,
    },
    {
      key: "alternate_candidates",
      header: "Alternate Candidates",
      render: (row) =>
        row.pqc?.alternate_candidates?.length ? (
          <span className="font-mono text-xs text-ink-secondary">{row.pqc.alternate_candidates.join(", ")}</span>
        ) : (
          <span className="text-ink-faint">—</span>
        ),
    },
    {
      key: "migration_strategy",
      header: "Migration Strategy",
      render: (row) => {
        if (!row.pqc) return <span className="text-ink-faint">—</span>;
        if (row.pqc.migration_strategy === "NOT_APPLICABLE") return <span className="text-ink-muted">Not applicable</span>;
        return <span className="text-ink-secondary">{enumLabel(row.pqc.migration_strategy)}</span>;
      },
    },
    {
      key: "migration_priority",
      header: "Migration Priority",
      render: (row) => {
        if (!row.pqc) return <span className="text-ink-faint">—</span>;
        if (row.pqc.migration_priority === "NOT_APPLICABLE") return <span className="text-ink-muted">Not applicable</span>;
        return <SeverityBadge value={row.pqc.migration_priority} />;
      },
    },
    {
      key: "confidence",
      header: "Confidence",
      render: (row) =>
        row.pqc ? <ConfidenceBadge classification={row.pqc.confidence_classification} score={row.pqc.confidence_score} /> : <span className="text-ink-faint">—</span>,
    },
    {
      key: "risk_state",
      header: "Risk Assessment State",
      render: (row) => (row.pqc ? <StatusBadge value={row.pqc.risk_assessment_state} /> : <span className="text-ink-faint">—</span>),
    },
    {
      key: "manual_review",
      header: "Manual Review",
      render: (row) =>
        row.pqc?.requires_manual_review ? (
          <Badge tone="severity-medium">REQUIRED</Badge>
        ) : (
          <span className="text-ink-faint">—</span>
        ),
    },
  ];

  return (
    <Card>
      <CardBody>
        <SectionHeader index={2} title="PQC Recommendations" description="Every real PQCRecommendation (ECDAT_PQC_V1) for the findings shown" />
        {rows.length === 0 ? (
          <EmptyState title="No PQC recommendations to show" description="Scan a repository and assess it first." />
        ) : (
          <DataTable columns={columns} rows={rows} rowKey={(row) => row.finding.id} />
        )}
        {totalFindingsCount > findings.length && (
          <p className="mt-3 text-xs text-ink-faint">
            Showing {findings.length} of {totalFindingsCount} quantum-vulnerable findings.
          </p>
        )}
      </CardBody>
    </Card>
  );
}
