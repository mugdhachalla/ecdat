import { SEVERITY_TONES, lookupTone } from "../../utils/semantics";

const DOT_CLASSES = {
  "severity-low": "bg-severity-low",
  "severity-medium": "bg-severity-medium",
  "severity-high": "bg-severity-high",
  "severity-critical": "bg-severity-critical",
  unknown: "bg-ink-faint",
};

/**
 * A larger, headline-style risk readout for hero/summary contexts -- an
 * icon-and-text severity indicator, not a replacement for SeverityBadge
 * elsewhere. `value` is rendered verbatim; text label always accompanies
 * the color dot.
 */
export function RiskIndicator({ value, label = "Overall Risk" }) {
  const { tone, label: text } = lookupTone(SEVERITY_TONES, value);
  return (
    <div className="flex items-center gap-2">
      <span className={`h-2.5 w-2.5 rounded-full ${DOT_CLASSES[tone] ?? DOT_CLASSES.unknown}`} aria-hidden="true" />
      <div className="leading-tight">
        <div className="text-[11px] uppercase tracking-wider text-ink-muted">{label}</div>
        <div className="text-lg font-semibold text-ink-primary">{text.toUpperCase()}</div>
      </div>
    </div>
  );
}
