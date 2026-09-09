import { useEffect, useState } from "react";
import { repositoriesApi } from "../services/api";

/**
 * Lightweight backend-reachability probe for the top bar's connectivity
 * indicator. There is no dedicated /health endpoint on the backend (see
 * docs/api_specification.md's endpoint list), so this pings the cheapest
 * real endpoint that exists (GET /api/v1/repositories) rather than
 * inventing a health check the backend doesn't provide. Also surfaces the
 * repository count as real "scan context", not a placeholder.
 */
export function useApiHealth({ pollIntervalMs = 30000 } = {}) {
  const [state, setState] = useState({ status: "checking", repositoryCount: null });

  useEffect(() => {
    let cancelled = false;

    async function check() {
      try {
        const repos = await repositoriesApi.listRepositories();
        if (!cancelled) setState({ status: "connected", repositoryCount: repos.length });
      } catch {
        if (!cancelled) setState({ status: "unreachable", repositoryCount: null });
      }
    }

    check();
    const interval = setInterval(check, pollIntervalMs);
    return () => {
      cancelled = true;
      clearInterval(interval);
    };
  }, [pollIntervalMs]);

  return state;
}
