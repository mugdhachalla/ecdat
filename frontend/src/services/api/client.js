/**
 * Centralized HTTP client for the ECDAT backend API (analysis/api/).
 *
 * Every fetch call in the frontend goes through here. Nothing outside this
 * file constructs a URL, calls `fetch`, or parses a response body -- see
 * docs/api_specification.md for the authoritative endpoint/shape reference
 * this module is built against.
 */

export const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || "http://localhost:8000";

/**
 * Thrown for every non-2xx response and for network-level failures.
 *
 * `status === 0` means the request never reached the server (network error,
 * CORS failure, backend down) -- distinct from a real HTTP error status, so
 * callers can render "API unavailable" instead of "not found"/"invalid".
 */
export class ApiError extends Error {
  constructor({ status, code, message, details }) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.details = details ?? null;
  }
}

/**
 * Parse the backend's uniform error envelope ({error, message, details}) --
 * see analysis/api/errors.py. Falls back to a generic message if the body
 * doesn't match that shape (e.g. a proxy/500 page that never reached FastAPI).
 */
async function parseErrorBody(response) {
  try {
    const body = await response.json();
    if (body && typeof body === "object" && "message" in body) {
      return { code: body.error ?? "UNKNOWN_ERROR", message: body.message, details: body.details ?? null };
    }
  } catch {
    // Response body wasn't JSON at all -- fall through to the generic case.
  }
  return { code: "UNKNOWN_ERROR", message: `Request failed with status ${response.status}.`, details: null };
}

/**
 * Low-level request helper. `path` is joined to API_BASE_URL; `query` is an
 * optional object of query params (undefined/null values are omitted so
 * callers can pass optional filters straight through without conditionals).
 */
export async function apiRequest(path, { method = "GET", query, body, signal } = {}) {
  const url = new URL(path.replace(/^\//, ""), API_BASE_URL.endsWith("/") ? API_BASE_URL : `${API_BASE_URL}/`);
  if (query) {
    for (const [key, value] of Object.entries(query)) {
      if (value !== undefined && value !== null && value !== "") {
        url.searchParams.set(key, value);
      }
    }
  }

  let response;
  try {
    response = await fetch(url.toString(), {
      method,
      headers: body ? { "Content-Type": "application/json" } : undefined,
      body: body ? JSON.stringify(body) : undefined,
      signal,
    });
  } catch (networkError) {
    if (networkError?.name === "AbortError") throw networkError;
    throw new ApiError({
      status: 0,
      code: "NETWORK_ERROR",
      message: "Could not reach the ECDAT API. Is the backend running?",
    });
  }

  if (!response.ok) {
    const { code, message, details } = await parseErrorBody(response);
    throw new ApiError({ status: response.status, code, message, details });
  }

  if (response.status === 204) return null;
  return response.json();
}

export const apiGet = (path, options) => apiRequest(path, { ...options, method: "GET" });
export const apiPost = (path, body, options) => apiRequest(path, { ...options, method: "POST", body });
