import { useState, useEffect } from "react";
import { runtimeApi, ApiError } from "../services/api";

/**
 * GET /api/v1/runtime/drift. The backend returns 404 when fewer than two
 * snapshots exist yet (see docs/api_specification.md endpoint list) --
 * that is a legitimate "not enough data yet" state for this hook, not a
 * generic error, so it is surfaced as `data: null` with status "success"
 * rather than status "error".
 */
export function useRuntimeDrift() {
  const [state, setState] = useState({ status: "loading", data: null, error: null });

  useEffect(() => {
    let cancelled = false;
    setState({ status: "loading", data: null, error: null });

    runtimeApi
      .getRuntimeDrift()
      .then((data) => {
        if (!cancelled) setState({ status: "success", data, error: null });
      })
      .catch((error) => {
        if (cancelled) return;
        if (error instanceof ApiError && error.status === 404) {
          setState({ status: "success", data: null, error: null });
        } else {
          setState({ status: "error", data: null, error });
        }
      });

    return () => {
      cancelled = true;
    };
  }, []);

  return state;
}
