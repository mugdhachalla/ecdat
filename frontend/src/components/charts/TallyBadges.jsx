import { Badge } from "../primitives/Badge";
import { SEVERITY_TONES, QUANTUM_STATUS_TONES, lookupTone } from "../../utils/semantics";
import { enumLabel } from "../../utils/format";

const TONE_MAPS = { severity: SEVERITY_TONES, quantum: QUANTUM_STATUS_TONES };

/** Renders a {value: count} tally (see utils/aggregate.js) as small count-labeled badges, sorted by count descending. */
export function TallyBadges({ tally, kind = "severity" }) {
  const entries = Object.entries(tally ?? {}).sort((a, b) => b[1] - a[1]);
  if (entries.length === 0) return <span className="text-ink-faint">—</span>;

  const toneMap = TONE_MAPS[kind] ?? SEVERITY_TONES;
  return (
    <div className="flex flex-wrap gap-1">
      {entries.map(([value, count]) => {
        const { tone, label } = lookupTone(toneMap, value);
        return (
          <Badge key={value} tone={tone}>
            {count} {kind === "quantum" ? enumLabel(value) : label.toUpperCase()}
          </Badge>
        );
      })}
    </div>
  );
}
