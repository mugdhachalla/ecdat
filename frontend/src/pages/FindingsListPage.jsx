import { useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { AppShell } from "../components/layout/AppShell";
import {
  PageHeader,
  LoadingState,
  ErrorState,
  EmptyState,
  DataTable,
  SeverityBadge,
  ConfidenceBadge,
  AlgorithmBadge,
  QuantumStatusBadge,
} from "../components/primitives";
import { useFindings } from "../hooks/useFindings";
import { FindingsFilterBar } from "../sections/findings/FindingsFilterBar";
import { PaginationBar } from "../sections/findings/PaginationBar";
import { formatLocation, enumLabel } from "../utils/format";

const BASE_DEFAULT_FILTERS = { page: 1, page_size: 25, sort_by: "finding_id", sort_dir: "asc" };

/**
 * The Findings screen: "what does ECDAT believe about individual
 * cryptographic usage?" (as distinct from Inventory's "what cryptography
 * exists?" -- see docs on the Inventory/Findings split in navigation.js).
 *
 * `presetFilters` lets another page (e.g. the PQC Migration view) reuse
 * this exact screen scoped to a fixed, real backend filter (e.g.
 * quantum_vulnerability_status=QUANTUM_VULNERABLE) without duplicating the
 * table/pagination/loading logic -- it is merged into every request and is
 * not user-editable via the filter bar.
 *
 * A `?risk=HIGH`-style query param (from e.g. the Dashboard's "Needs
 * Attention" links) seeds the initial `overall_risk_classification` filter
 * -- this only changes which real backend filter is pre-selected, it does
 * not add a new filter dimension or any client-side risk logic.
 */
export function FindingsListPage({
  eyebrow = "Cryptographic Inventory",
  title = "Findings",
  description = "GET /api/v1/findings — every column is a backend value; sorting/filtering happens server-side.",
  presetFilters = {},
}) {
  const [searchParams] = useSearchParams();
  const riskFromUrl = searchParams.get("risk");

  const [filters, setFilters] = useState({
    ...BASE_DEFAULT_FILTERS,
    ...(riskFromUrl ? { overall_risk_classification: riskFromUrl } : {}),
    ...presetFilters,
  });
  const navigate = useNavigate();
  const { status, data, error, reload } = useFindings({ ...filters, ...presetFilters });

  const columns = [
    {
      key: "algorithm",
      header: "Algorithm",
      render: (row) => <AlgorithmBadge algorithm={row.finding.algorithm} variant={row.finding.variant} />,
    },
    {
      key: "operation",
      header: "Operation",
      render: (row) => <span className="text-ink-secondary">{row.finding.operation}</span>,
    },
    {
      key: "location",
      header: "Location",
      render: (row) => <span className="font-mono text-xs text-ink-secondary">{formatLocation(row.finding.file, row.finding.line)}</span>,
    },
    {
      key: "risk",
      header: "Risk",
      render: (row) => <SeverityBadge value={row.latest_overall_risk_classification} />,
    },
    {
      key: "confidence",
      header: "Confidence",
      render: (row) => (
        <ConfidenceBadge classification={row.latest_confidence_classification} score={row.latest_confidence_score} />
      ),
    },
    {
      key: "quantum",
      header: "Quantum Status",
      render: (row) =>
        row.latest_quantum_vulnerability_status ? (
          <QuantumStatusBadge value={row.latest_quantum_vulnerability_status} />
        ) : (
          <span className="text-ink-faint">—</span>
        ),
    },
    {
      key: "pqc_action",
      header: "PQC Action",
      render: (row) =>
        row.latest_recommended_action ? (
          <span className="text-ink-secondary">{enumLabel(row.latest_recommended_action)}</span>
        ) : (
          <span className="text-ink-faint">—</span>
        ),
    },
    {
      key: "migration_priority",
      header: "Migration Priority",
      render: (row) =>
        row.latest_migration_priority && row.latest_migration_priority !== "NOT_APPLICABLE" ? (
          <SeverityBadge value={row.latest_migration_priority} />
        ) : (
          <span className="text-ink-faint">—</span>
        ),
    },
  ];

  return (
    <AppShell title={title}>
      <PageHeader eyebrow={eyebrow} title={title} description={description} />

      <FindingsFilterBar filters={filters} onChange={setFilters} />

      {status === "loading" && <LoadingState label="Loading findings…" rows={8} />}
      {status === "error" && <ErrorState error={error} onRetry={reload} />}

      {status === "success" && data.items.length === 0 && (
        <EmptyState
          title="No findings match these filters"
          description="Try clearing filters, or scan a repository via POST /api/v1/scans if none has been scanned yet."
        />
      )}

      {status === "success" && data.items.length > 0 && (
        <div className="rounded-lg border border-border bg-surface-raised">
          <DataTable
            columns={columns}
            rows={data.items}
            rowKey={(row) => row.finding.id}
            onRowClick={(row) => navigate(`/findings/${row.finding.id}`)}
          />
        </div>
      )}

      {status === "success" && <PaginationBar pagination={data.pagination} onPageChange={(page) => setFilters((f) => ({ ...f, page }))} />}
    </AppShell>
  );
}
