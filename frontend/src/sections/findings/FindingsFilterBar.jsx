const RISK_OPTIONS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];

/**
 * Controlled filter bar for GET /api/v1/findings. Every option here mirrors
 * a real query parameter the backend supports (docs/api_specification.md
 * Section 10) -- this component only edits `filters` state; the actual
 * filtering happens server-side.
 */
export function FindingsFilterBar({ filters, onChange }) {
  function update(patch) {
    onChange({ ...filters, ...patch, page: 1 });
  }

  return (
    <div className="mb-4 flex flex-wrap items-center gap-3">
      <label className="sr-only" htmlFor="findings-search">
        Search findings
      </label>
      <input
        id="findings-search"
        type="search"
        placeholder="Search file, algorithm, asset…"
        value={filters.search ?? ""}
        onChange={(e) => update({ search: e.target.value })}
        className="w-64 rounded-md border border-border bg-surface px-3 py-1.5 text-sm text-ink-primary placeholder:text-ink-faint focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
      />

      <label className="sr-only" htmlFor="findings-risk-filter">
        Filter by overall risk classification
      </label>
      <select
        id="findings-risk-filter"
        value={filters.overall_risk_classification ?? ""}
        onChange={(e) => update({ overall_risk_classification: e.target.value || undefined })}
        className="rounded-md border border-border bg-surface px-3 py-1.5 text-sm text-ink-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
      >
        <option value="">All risk levels</option>
        {RISK_OPTIONS.map((r) => (
          <option key={r} value={r}>
            {r}
          </option>
        ))}
      </select>

      {(filters.search || filters.overall_risk_classification || filters.algorithm) && (
        <button
          type="button"
          onClick={() => onChange({ page: 1, page_size: filters.page_size })}
          className="text-xs font-medium text-accent hover:underline"
        >
          Clear filters
        </button>
      )}
    </div>
  );
}
