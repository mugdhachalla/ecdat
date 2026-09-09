/** A single skeleton block -- composed by pages into whatever layout they need while loading. */
export function Skeleton({ className = "" }) {
  return <div className={`animate-pulse rounded-md bg-surface-overlay ${className}`} />;
}

/** Generic full-section loading placeholder with an accessible live-region announcement. */
export function LoadingState({ label = "Loading…", rows = 3 }) {
  return (
    <div role="status" aria-live="polite" className="space-y-3">
      <span className="sr-only">{label}</span>
      {Array.from({ length: rows }).map((_, i) => (
        <Skeleton key={i} className="h-4 w-full" />
      ))}
    </div>
  );
}
