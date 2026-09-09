import { describe, it, expect, afterEach, vi } from "vitest";
import { render, screen, waitFor, cleanup } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { InventoryPage } from "./InventoryPage";
import { mockApi } from "../test/mockFetch";
import { dashboardSummaryFixture, emptyDashboardSummaryFixture } from "../test/fixtures";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const findingsPageFixture = {
  items: [
    {
      finding: { id: "crypto_1", asset: "auth", algorithm: "RSA", variant: "2048", operation: "SIGN", purpose: "AUTHENTICATION", file: "auth/auth.py", line: 42, evidence_sources: ["SOURCE_CODE"] },
      latest_overall_risk_classification: "HIGH",
      latest_risk_assessment_state: "UNCERTAIN",
      latest_confidence_classification: "CONFIRMED",
      latest_confidence_score: 0.88,
      latest_quantum_urgency: "UNKNOWN",
      latest_recommended_action: "MIGRATE_TO_SIGNATURE_PQC",
      latest_migration_priority: "HIGH",
      latest_quantum_vulnerability_status: "QUANTUM_VULNERABLE",
    },
  ],
  pagination: { page: 1, page_size: 200, total: 1, total_pages: 1 },
};

const repoOverviewFixture = {
  repository: { id: "repo_1", name: "demo_repository", path: "/x", created_at: "t", last_scanned_at: "t" },
  asset_count: 3,
  finding_count: 5,
};

function renderInventory() {
  return render(
    <MemoryRouter>
      <InventoryPage />
    </MemoryRouter>,
  );
}

describe("InventoryPage", () => {
  it("renders real backend data for algorithm inventory and repositories", async () => {
    mockApi([
      ["/dashboard/summary", 200, dashboardSummaryFixture],
      ["/api/v1/findings", 200, findingsPageFixture],
      ["/api/v1/repositories/repo_1", 200, repoOverviewFixture],
      ["/api/v1/repositories", 200, [repoOverviewFixture.repository]],
    ]);

    renderInventory();

    await waitFor(() => expect(screen.getByText("Algorithm Inventory")).toBeInTheDocument());
    expect(screen.getAllByText(/RSA/).length).toBeGreaterThan(0);
    expect(screen.getByText("demo_repository")).toBeInTheDocument();
  });

  it("shows an empty state when nothing has been scanned", async () => {
    mockApi([
      ["/dashboard/summary", 200, emptyDashboardSummaryFixture],
      ["/api/v1/findings", 200, { items: [], pagination: { page: 1, page_size: 200, total: 0, total_pages: 0 } }],
      ["/api/v1/repositories", 200, []],
    ]);

    renderInventory();

    await waitFor(() => expect(screen.getByText("No inventory yet")).toBeInTheDocument());
  });

  it("shows an error state on backend failure", async () => {
    global.fetch = vi.fn(() => Promise.reject(new TypeError("Failed to fetch")));

    renderInventory();

    await waitFor(() => expect(screen.getByText("ECDAT API is unavailable")).toBeInTheDocument());
  });
});
