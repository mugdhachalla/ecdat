import { Card, CardBody } from "./Card";
import { formatNumber } from "../../utils/format";

const ACCENT_TEXT = {
  neutral: "text-ink-primary",
  critical: "text-severity-critical",
  high: "text-severity-high",
  accent: "text-accent",
};

/** A single top-line dashboard metric: label + big number + optional caption. Value always comes from the API response. */
export function MetricCard({ label, value, caption, accent = "neutral" }) {
  return (
    <Card>
      <CardBody>
        <div className="text-xs font-medium uppercase tracking-wider text-ink-muted">{label}</div>
        <div className={`mt-2 text-3xl font-semibold tabular-nums ${ACCENT_TEXT[accent] ?? ACCENT_TEXT.neutral}`}>
          {typeof value === "number" ? formatNumber(value) : value}
        </div>
        {caption && <div className="mt-1 text-xs text-ink-secondary">{caption}</div>}
      </CardBody>
    </Card>
  );
}
