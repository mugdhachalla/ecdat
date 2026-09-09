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
 * PQC Migration is real too: it reuses the Findings screen scoped to a real
 * backend filter (quantum_vulnerability_status=QUANTUM_VULNERABLE) rather
 * than a new frontend aggregation engine -- see pages/PqcMigrationPage.jsx.
 * Migration Guidance stays a placeholder: there is no bulk/aggregate
 * Migration Guidance endpoint, only a per-finding one already shown on
 * Finding Detail (docs/frontend_api_gaps.md).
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
