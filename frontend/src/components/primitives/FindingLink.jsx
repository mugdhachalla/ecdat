import { Link } from "react-router-dom";
import { formatLocation } from "../../utils/format";

/**
 * A consistent finding reference used everywhere a table/list links out to
 * a real Finding Detail page (Dashboard priority findings, Runtime
 * static-vs-runtime table, Inventory). Always navigates by the backend's
 * own finding_id -- never a frontend-generated identifier.
 */
export function FindingLink({ findingId, algorithm, file, line, variant }) {
  return (
    <Link to={`/findings/${findingId}`} className="group inline-flex flex-col hover:underline">
      <span className="font-mono text-sm text-ink-primary group-hover:text-accent">
        {algorithm}
        {variant ? ` ${variant}` : ""}
      </span>
      {file && <span className="font-mono text-xs text-ink-muted">{formatLocation(file, line)}</span>}
    </Link>
  );
}
