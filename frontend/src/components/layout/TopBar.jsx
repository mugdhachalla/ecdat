import { useApiHealth } from "../../hooks/useApiHealth";
import { API_BASE_URL } from "../../services/api/client";

export function TopBar({ pageTitle }) {
  const health = useApiHealth();

  return (
    <header className="flex h-14 shrink-0 items-center justify-between border-b border-border bg-surface px-6">
      <div className="text-sm font-medium text-ink-primary">{pageTitle}</div>

      <div className="flex items-center gap-4 text-xs text-ink-secondary">
        {health.status === "connected" && health.repositoryCount !== null && (
          <span className="hidden sm:inline">
            {health.repositoryCount} {health.repositoryCount === 1 ? "repository" : "repositories"} scanned
          </span>
        )}

        <span className="flex items-center gap-1.5" title={API_BASE_URL}>
          <span
            className={`h-1.5 w-1.5 rounded-full ${
              health.status === "connected"
                ? "bg-confidence-confirmed"
                : health.status === "unreachable"
                  ? "bg-severity-critical"
                  : "bg-ink-faint"
            }`}
            aria-hidden="true"
          />
          <span>
            {health.status === "connected" && "API Connected"}
            {health.status === "unreachable" && "API Unreachable"}
            {health.status === "checking" && "Checking API…"}
          </span>
        </span>
      </div>
    </header>
  );
}
