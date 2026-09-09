import { Badge } from "../primitives/Badge";
import { enumLabel } from "../../utils/format";

/**
 * Renders one DriftEvent (analysis/intelligence/contracts/runtime_contract.py)
 * as Before -> Change -> After. No severity/risk is invented for a drift
 * event -- the contract carries none, so none is shown. The category badge
 * and the "Current" value both use neutral/accent tones only -- a
 * severity-colored tone here would visually imply a risk rating the
 * DriftEvent contract does not carry.
 */
export function DriftChangeCard({ event }) {
  const isAppearance = event.drift_type === "ENDPOINT_APPEARED" || event.drift_type === "ENDPOINT_DISAPPEARED";

  return (
    <div className="rounded-md border border-border-subtle bg-surface p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Badge tone="neutral">{enumLabel(event.drift_type)}</Badge>
          <span className="font-mono text-sm text-ink-primary">{event.endpoint}</span>
        </div>
        <span className="font-mono text-xs text-ink-muted">{event.detected_at}</span>
      </div>

      {!isAppearance && (
        <div className="mt-3 grid grid-cols-1 items-center gap-3 sm:grid-cols-[1fr_auto_1fr]">
          <div>
            <div className="text-[10px] font-semibold uppercase tracking-wider text-ink-muted">Previous</div>
            <div className="mt-0.5 font-mono text-sm text-ink-secondary">{event.before_value ?? "Unknown"}</div>
          </div>
          <div className="hidden text-ink-faint sm:block" aria-hidden="true">
            →
          </div>
          <div>
            <div className="text-[10px] font-semibold uppercase tracking-wider text-ink-muted">Current</div>
            <div className="mt-0.5 font-mono text-sm font-semibold text-ink-primary">{event.after_value ?? "Unknown"}</div>
          </div>
        </div>
      )}

      {event.changed_fields.length > 0 && (
        <div className="mt-3 flex flex-wrap gap-1.5">
          {event.changed_fields.map((f) => (
            <span key={f} className="rounded bg-surface-overlay px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wider text-ink-muted">
              {f}
            </span>
          ))}
        </div>
      )}

      <p className="mt-3 text-sm text-ink-secondary">{event.explanation}</p>
    </div>
  );
}
