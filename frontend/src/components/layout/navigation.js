/**
 * Sidebar navigation model. `status: "active"` items are fully wired to a
 * real backend endpoint; `status: "placeholder"` items render a
 * "Coming in a future phase" page and make zero API calls.
 *
 * Phase 2: Inventory now has its own real page/route ("what cryptography
 * exists?" -- summary + algorithm inventory + repositories/assets) distinct
 * from Findings ("what does ECDAT believe about individual cryptographic
 * usage?" -- the per-finding, filterable/sortable list). See
 * pages/InventoryPage.jsx and pages/FindingsListPage.jsx.
 *
 * PQC Migration and Migration Guidance are both real (Phase 3): each scopes
 * the Findings screen's own real backend filter
 * (quantum_vulnerability_status=QUANTUM_VULNERABLE) and joins it with each
 * finding's real per-finding PQCRecommendation / MigrationGuidance -- see
 * pages/PQC.jsx and pages/Migration.jsx. Neither page introduces a new
 * frontend aggregation engine; there is still no bulk/aggregate endpoint
 * for either on the backend (docs/frontend_api_gaps.md), so both pages
 * bound their per-finding fetch fan-out the same way Runtime already does.
 */
export const NAV_SECTIONS = [
  {
    title: "Overview",
    items: [
      { label: "Dashboard", to: "/dashboard", status: "active" },
      { label: "Inventory", to: "/inventory", status: "active" },
      { label: "Findings", to: "/findings", status: "active" },
    ],
  },
  {
    title: "Runtime Intelligence",
    items: [
      { label: "Runtime", to: "/runtime", status: "active" },
      { label: "Drift", to: "/drift", status: "active" },
    ],
  },
  {
    title: "Post-Quantum",
    items: [
      { label: "PQC Migration", to: "/pqc", status: "active" },
      { label: "Migration Guidance", to: "/migration", status: "active" },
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
