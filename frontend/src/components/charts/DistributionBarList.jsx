/**
 * Horizontal bar-list visualization for a {category: count} distribution
 * object (e.g. DashboardSummarySchema.algorithm_distribution/
 * risk_distribution/confidence_distribution). Purely a rendering of numbers
 * already computed by the backend (analysis/intelligence/persistence/
 * queries.py:get_dashboard_summary()) -- this component performs no
 * counting, grouping, or classification of its own; it only turns a
 * {label: count} map into bars, sorted by count.
 *
 * `toneFor(label)` is optional and lets a caller color each bar using an
 * existing semantic tone map (e.g. SEVERITY_TONES) -- still purely a
 * display decision, keyed off a label the backend already returned.
 */
import { formatNumber } from "../../utils/format";

const BAR_TONE_CLASSES = {
  "severity-low": "bg-severity-low",
  "severity-medium": "bg-severity-medium",
  "severity-high": "bg-severity-high",
  "severity-critical": "bg-severity-critical",
  "confidence-confirmed": "bg-confidence-confirmed",
  "confidence-probable": "bg-confidence-probable",
  "confidence-possible": "bg-confidence-possible",
  unknown: "bg-ink-faint",
  accent: "bg-accent",
};

export function DistributionBarList({ data, toneFor, labelFor, emptyMessage = "No data yet." }) {
  const entries = Object.entries(data ?? {}).sort((a, b) => b[1] - a[1]);
  const max = Math.max(1, ...entries.map(([, count]) => count));

  if (entries.length === 0) {
    return <p className="text-sm text-ink-muted">{emptyMessage}</p>;
  }

  return (
    <ul className="space-y-2.5">
      {entries.map(([label, count]) => {
        const tone = toneFor ? toneFor(label) : "accent";
        const displayLabel = labelFor ? labelFor(label) : label;
        return (
          <li key={label}>
            <div className="mb-1 flex items-center justify-between text-sm">
              <span className="text-ink-secondary">{displayLabel}</span>
              <span className="font-mono text-ink-primary">{formatNumber(count)}</span>
            </div>
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-surface-overlay">
              <div
                className={`h-full rounded-full ${BAR_TONE_CLASSES[tone] ?? BAR_TONE_CLASSES.accent}`}
                style={{ width: `${(count / max) * 100}%` }}
              />
            </div>
          </li>
        );
      })}
    </ul>
  );
}
