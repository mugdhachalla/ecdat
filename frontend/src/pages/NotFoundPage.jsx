import { Link } from "react-router-dom";
import { AppShell } from "../components/layout/AppShell";
import { EmptyState } from "../components/primitives";

export function NotFoundPage() {
  return (
    <AppShell title="Not Found">
      <EmptyState
        title="Page not found"
        description="That route doesn't exist in ECDAT."
        action={
          <Link to="/dashboard" className="text-sm font-medium text-accent hover:underline">
            Go to Dashboard
          </Link>
        }
      />
    </AppShell>
  );
}
