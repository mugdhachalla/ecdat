export function PageHeader({ eyebrow, title, description, actions }) {
  return (
    <header className="mb-6 flex items-start justify-between gap-4 border-b border-border-subtle pb-5">
      <div>
        {eyebrow && (
          <div className="mb-1 text-xs font-medium uppercase tracking-widest text-accent">{eyebrow}</div>
        )}
        <h1 className="text-2xl font-semibold text-ink-primary">{title}</h1>
        {description && <p className="mt-1 text-sm text-ink-secondary">{description}</p>}
      </div>
      {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
    </header>
  );
}
