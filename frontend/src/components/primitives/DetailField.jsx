import { isPresent } from "../../utils/format";

/**
 * A single label/value pair used across the Finding Detail sections. When
 * `value` is null/undefined, renders the word "UNKNOWN" in a visibly
 * distinct (not reassuring, not hidden) style rather than an empty dash --
 * ECDAT's "Unknown != Low" principle applies to the UI too: missing data
 * must never look like "nothing to see here".
 */
export function DetailField({ label, value, mono = false, unknownLabel = "UNKNOWN" }) {
  const present = isPresent(value);
  return (
    <div>
      <dt className="text-xs font-medium uppercase tracking-wider text-ink-muted">{label}</dt>
      <dd
        className={`mt-0.5 text-sm ${mono ? "font-mono" : ""} ${
          present ? "text-ink-primary" : "font-medium text-severity-medium"
        }`}
      >
        {present ? value : unknownLabel}
      </dd>
    </div>
  );
}

export function DetailGrid({ children, columns = 3 }) {
  const colsClass = columns === 2 ? "sm:grid-cols-2" : columns === 4 ? "sm:grid-cols-4" : "sm:grid-cols-3";
  return <dl className={`grid grid-cols-1 gap-x-6 gap-y-4 ${colsClass}`}>{children}</dl>;
}
