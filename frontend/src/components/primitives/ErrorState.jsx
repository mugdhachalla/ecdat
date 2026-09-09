/**
 * Renders an ApiError (see services/api/client.js) as a clear, user-facing
 * message. Never shows a raw stack trace. Distinguishes:
 *  - status 0 (network/CORS failure, backend not reachable) -> "API unavailable"
 *  - 404 -> "not found"
 *  - everything else -> the backend's own `message` field
 */
export function ErrorState({ error, onRetry, title }) {
  const status = error?.status;
  const heading =
    title ??
    (status === 0
      ? "ECDAT API is unavailable"
      : status === 404
        ? "Not found"
        : "Something went wrong");

  const description =
    status === 0
      ? "Could not reach the backend at the configured API URL. Confirm the ECDAT API server is running."
      : error?.message || "An unexpected error occurred while talking to the ECDAT API.";

  return (
    <div role="alert" className="rounded-lg border border-severity-critical/30 bg-severity-critical/5 px-6 py-8 text-center">
      <div className="text-sm font-semibold text-severity-critical">{heading}</div>
      <p className="mx-auto mt-1 max-w-md text-sm text-ink-secondary">{description}</p>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="mt-4 rounded-md border border-border-strong px-3 py-1.5 text-sm font-medium text-ink-primary hover:bg-surface-overlay focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
        >
          Retry
        </button>
      )}
    </div>
  );
}
