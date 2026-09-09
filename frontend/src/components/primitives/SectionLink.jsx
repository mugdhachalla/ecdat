import { Link } from "react-router-dom";

/** A consistent "View X →" navigation affordance used in SectionHeader's `right` slot across Dashboard cards. */
export function SectionLink({ to, children }) {
  return (
    <Link to={to} className="text-xs font-medium text-accent hover:underline">
      {children} →
    </Link>
  );
}
