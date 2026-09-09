const TONE_BAR_CLASSES = {
  accent: "bg-accent",
  "severity-low": "bg-severity-low",
  "severity-medium": "bg-severity-medium",
  "severity-high": "bg-severity-high",
  "severity-critical": "bg-severity-critical",
  "confidence-confirmed": "bg-confidence-confirmed",
};

/**
 * Generic horizontal proportion bar (0-1 `value`). Used for confidence
 * score display and any other already-computed ratio the backend supplies
 * (e.g. quantum_exposure_ratio normalized by the caller) -- this component
 * only renders a ratio it is given, it never computes one.
 */
export function ProgressIndicator({ value, tone = "accent", label, valueLabel }) {
  const clamped = Math.max(0, Math.min(1, value ?? 0));
  return (
    <div className="w-full">
      {(label || valueLabel) && (
        <div className="mb-1 flex items-center justify-between text-xs text-ink-secondary">
          <span>{label}</span>
          <span className="font-mono text-ink-primary">{valueLabel}</span>
        </div>
      )}
      <div className="h-1.5 w-full overflow-hidden rounded-full bg-surface-overlay" role="progressbar" aria-valuenow={Math.round(clamped * 100)} aria-valuemin={0} aria-valuemax={100}>
        <div
          className={`h-full rounded-full ${TONE_BAR_CLASSES[tone] ?? TONE_BAR_CLASSES.accent}`}
          style={{ width: `${clamped * 100}%` }}
        />
      </div>
    </div>
  );
}
