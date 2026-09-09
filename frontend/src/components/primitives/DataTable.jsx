/**
 * Generic data table. `columns` is [{ key, header, render?, className? }],
 * `rows` is an array of arbitrary row objects, `rowKey` extracts a stable
 * key. Rendering only -- no data fetching, filtering, or sorting logic
 * lives here (that belongs to the page/hook supplying `rows`).
 */
export function DataTable({ columns, rows, rowKey, onRowClick, emptyMessage = "No data." }) {
  if (!rows || rows.length === 0) {
    return <div className="px-4 py-8 text-center text-sm text-ink-muted">{emptyMessage}</div>;
  }

  return (
    <div className="overflow-x-auto scrollbar-thin">
      <table className="w-full border-collapse text-sm">
        <thead>
          <tr className="border-b border-border-subtle text-left text-xs uppercase tracking-wider text-ink-muted">
            {columns.map((col) => (
              <th key={col.key} className={`px-4 py-2 font-medium ${col.className ?? ""}`}>
                {col.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr
              key={rowKey(row)}
              onClick={onRowClick ? () => onRowClick(row) : undefined}
              onKeyDown={
                onRowClick
                  ? (e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        onRowClick(row);
                      }
                    }
                  : undefined
              }
              tabIndex={onRowClick ? 0 : undefined}
              role={onRowClick ? "button" : undefined}
              className={`border-b border-border-subtle/60 last:border-0 ${
                onRowClick ? "cursor-pointer hover:bg-surface-overlay/60 focus-visible:bg-surface-overlay/60" : ""
              }`}
            >
              {columns.map((col) => (
                <td key={col.key} className={`px-4 py-3 align-middle ${col.className ?? ""}`}>
                  {col.render ? col.render(row) : row[col.key]}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
