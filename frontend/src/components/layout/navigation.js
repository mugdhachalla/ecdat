/**
 * Sidebar navigation model. `status: "active"` items are fully wired to a
 * real backend endpoint in this phase; `status: "placeholder"` items render
 * a "Coming in a future phase" page and make zero API calls.
 *
 * "Inventory" and "Findings" both point at /findings: only one
 * findings-listing endpoint exists on the backend today
 * (GET /api/v1/findings — see docs/api_specification.md Section 3), so
 * there is no second, distinct dataset to build a separate screen from
 * without inventing one. They are kept as two labeled entries because the
 * sidebar's job is to communicate ECDAT's intended product architecture,
 * not just today's implemented routes; a future phase may differentiate
 * them (e.g. Inventory as an asset/algorithm catalog vs. Findings as a
 * triage queue) once the backend exposes what each would need.
 */
export const NAV_SECTIONS = [
  {
    title: "Overview",
    items: [
      { label: "Dashboard", to: "/dashboard", status: "active" },
      { label: "Inventory", to: "/findings", status: "active" },
      { label: "Findings", to: "/findings", status: "active" },
    ],
  },
  {
    title: "Runtime Intelligence",
    items: [
      { label: "Runtime", to: "/runtime", status: "placeholder" },
      { label: "Drift", to: "/drift", status: "placeholder" },
    ],
  },
  {
    title: "Post-Quantum",
    items: [
      { label: "PQC Migration", to: "/pqc", status: "placeholder" },
      { label: "Migration Guidance", to: "/migration", status: "placeholder" },
    ],
  },
  {
    title: "Analysis",
    items: [
      { label: "Knowledge Graph", to: "/graph", status: "placeholder" },
      { label: "CBOM", to: "/cbom", status: "placeholder" },
    ],
  },
  {
    title: "System",
    items: [{ label: "Settings", to: "/settings", status: "placeholder" }],
  },
];
