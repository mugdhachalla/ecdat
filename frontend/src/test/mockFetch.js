import { vi } from "vitest";

/**
 * Installs a global fetch mock resolving canned JSON per URL substring.
 * `routes` is an array of [urlSubstring, status, body] triples, checked in
 * order -- the first substring match wins. Keeps tests focused on "given
 * this exact backend response, does the UI render it verbatim" rather than
 * re-implementing the API client.
 */
export function mockApi(routes) {
  global.fetch = vi.fn((url) => {
    const urlStr = url.toString();
    const match = routes.find(([substr]) => urlStr.includes(substr));
    if (!match) {
      return Promise.resolve({
        ok: false,
        status: 404,
        json: async () => ({ error: "NOT_FOUND", message: `No mock route for ${urlStr}` }),
      });
    }
    const [, status, body] = match;
    return Promise.resolve({
      ok: status >= 200 && status < 300,
      status,
      json: async () => body,
    });
  });
  return global.fetch;
}
