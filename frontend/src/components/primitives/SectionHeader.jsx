export function SectionHeader({ index, title, description, right }) {
  return (
    <div className="mb-4 flex items-start justify-between gap-4">
      <div className="flex items-baseline gap-3">
        {index !== undefined && (
          <span className="font-mono text-xs text-ink-faint">{String(index).padStart(2, "0")}</span>
        )}
        <div>
          <h2 className="text-base font-semibold text-ink-primary">{title}</h2>
          {description && <p className="mt-0.5 text-sm text-ink-secondary">{description}</p>}
        </div>
      </div>
      {right && <div className="shrink-0">{right}</div>}
    </div>
  );
}
