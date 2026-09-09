/** Renders PaginationMeta from GET /api/v1/findings verbatim (page, page_size, total, total_pages). */
export function PaginationBar({ pagination, onPageChange }) {
  const { page, total_pages: totalPages, total } = pagination;
  if (total === 0) return null;

  return (
    <div className="mt-4 flex items-center justify-between text-sm text-ink-secondary">
      <span>
        Page {page} of {totalPages} · {total} finding{total === 1 ? "" : "s"}
      </span>
      <div className="flex gap-2">
        <button
          type="button"
          disabled={page <= 1}
          onClick={() => onPageChange(page - 1)}
          className="rounded-md border border-border px-2.5 py-1 text-xs font-medium text-ink-primary hover:bg-surface-overlay disabled:cursor-not-allowed disabled:opacity-40 disabled:hover:bg-transparent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
        >
          Previous
        </button>
        <button
          type="button"
          disabled={page >= totalPages}
          onClick={() => onPageChange(page + 1)}
          className="rounded-md border border-border px-2.5 py-1 text-xs font-medium text-ink-primary hover:bg-surface-overlay disabled:cursor-not-allowed disabled:opacity-40 disabled:hover:bg-transparent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
        >
          Next
        </button>
      </div>
    </div>
  );
}
