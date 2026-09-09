import { useEffect, useRef, useState, useCallback } from "react";
import { ApiError } from "../services/api/client";

/**
 * Generic data-fetching hook backing every API-driven page/section.
 *
 * `fetcher(signal)` must return a Promise resolving to the response body.
 * Re-runs whenever any value in `deps` changes. Aborts the in-flight
 * request on unmount or before starting a new one, so a slow stale
 * response can never overwrite a newer one.
 *
 * Returned `status` is always one of: "loading" | "success" | "error".
 * There is no separate "empty" status -- emptiness is a property of the
 * successfully-returned data (e.g. an empty array), and each page decides
 * how to render that; conflating it with a fetch status here would blur
 * "the request worked and returned nothing" with "the request failed".
 */
export function useApiRequest(fetcher, deps = []) {
  const [state, setState] = useState({ status: "loading", data: null, error: null });
  const fetcherRef = useRef(fetcher);
  fetcherRef.current = fetcher;

  const [reloadToken, setReloadToken] = useState(0);
  const reload = useCallback(() => setReloadToken((t) => t + 1), []);

  useEffect(() => {
    const controller = new AbortController();
    setState((prev) => ({ status: "loading", data: prev.data, error: null }));

    fetcherRef
      .current(controller.signal)
      .then((data) => {
        if (!controller.signal.aborted) setState({ status: "success", data, error: null });
      })
      .catch((error) => {
        if (controller.signal.aborted || error?.name === "AbortError") return;
        const apiError =
          error instanceof ApiError
            ? error
            : new ApiError({ status: 0, code: "UNKNOWN_ERROR", message: error?.message || "Unexpected error." });
        setState({ status: "error", data: null, error: apiError });
      });

    return () => controller.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, reloadToken]);

  return { ...state, reload };
}
