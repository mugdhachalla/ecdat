const TONE_CLASSES = {
  "severity-low": "bg-severity-low/10 text-severity-low ring-1 ring-inset ring-severity-low/30",
  "severity-medium": "bg-severity-medium/10 text-severity-medium ring-1 ring-inset ring-severity-medium/30",
  "severity-high": "bg-severity-high/10 text-severity-high ring-1 ring-inset ring-severity-high/30",
  "severity-critical": "bg-severity-critical/10 text-severity-critical ring-1 ring-inset ring-severity-critical/30",
  "confidence-confirmed": "bg-confidence-confirmed/10 text-confidence-confirmed ring-1 ring-inset ring-confidence-confirmed/30",
  "confidence-probable": "bg-confidence-probable/10 text-confidence-probable ring-1 ring-inset ring-confidence-probable/30",
  "confidence-possible": "bg-confidence-possible/10 text-confidence-possible ring-1 ring-inset ring-confidence-possible/30",
  unknown: "bg-ink-faint/10 text-ink-muted ring-1 ring-inset ring-ink-faint/40",
  neutral: "bg-surface-overlay text-ink-secondary ring-1 ring-inset ring-border",
  accent: "bg-accent-soft text-accent ring-1 ring-inset ring-accent/40",
};

/**
 * Generic tone-based badge. Every badge in ECDAT renders as a colored pill
 * WITH a visible text label -- color is never the sole carrier of meaning
 * (a screen reader, a colorblind viewer, and a black-and-white printout
 * must all still be able to read "CRITICAL").
 */
export function Badge({ tone = "neutral", children, icon = null, className = "" }) {
  const toneClass = TONE_CLASSES[tone] ?? TONE_CLASSES.neutral;
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-xs font-medium tracking-wide ${toneClass} ${className}`}
    >
      {icon}
      {children}
    </span>
  );
}
