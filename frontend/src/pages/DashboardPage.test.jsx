import { describe, it, expect, afterEach, vi } from "vitest";
import { render, screen, waitFor, cleanup, fireEvent } from "@testing-library/react";
import { MemoryRouter, Routes, Route } from "react-router-dom";
import { DashboardPage } from "./DashboardPage";
import { FindingDetailPage } from "./FindingDetailPage";
import { mockApi } from "../test/mockFetch";
import { dashboardSummaryFixture, emptyDashboardSummaryFixture, findingDetailFixture } from "../test/fixtures";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

function renderDashboard() {
  return render(
    <MemoryRouter>
      <DashboardPage />
    </MemoryRouter>,
  );
}

describe("DashboardPage", () => {
  it("renders real backend metrics, not hardcoded numbers", async () => {
    mockApi([
      ["/dashboard/summary", 200, dashboardSummaryFixture],
      ["/runtime/snapshots", 200, []],
      ["/repositories", 200, [{ id: "repo_1", name: "demo", path: "/x", created_at: "t", last_scanned_at: "t" }]],
    ]);

    renderDashboard();

    await waitFor(() => expect(screen.getByText("5")).toBeInTheDocument()); // total_findings
    expect(screen.getAllByText("1").length).toBeGreaterThan(0); // quantum_vulnerable / migration_required cards
    expect(screen.getByText(/3 files scanned/)).toBeInTheDocument();
  });

  it("shows an explicit empty state when the backend reports zero findings, never fake data", async () => {
    mockApi([
      ["/dashboard/summary", 200, emptyDashboardSummaryFixture],
      ["/runtime/snapshots", 200, []],
      ["/repositories", 200, []],
    ]);

    renderDashboard();

    await waitFor(() => expect(screen.getByText("No findings yet")).toBeInTheDocument());
  });

  it("shows an API-unavailable error state on network failure, never a silent fallback to fake data", async () => {
    global.fetch = vi.fn(() => Promise.reject(new TypeError("Failed to fetch")));

    renderDashboard();

    await waitFor(() => expect(screen.getByText("ECDAT API is unavailable")).toBeInTheDocument());
  });

  it("navigates a priority finding to the real Finding Detail page using the backend's own finding_id", async () => {
    mockApi([
      ["/findings/crypto_b63e5ab02bb7", 200, { ...findingDetailFixture, finding: { ...findingDetailFixture.finding, id: "crypto_b63e5ab02bb7", algorithm: "MD5" } }],
      ["/dashboard/summary", 200, dashboardSummaryFixture],
      ["/runtime/snapshots", 200, []],
      ["/repositories", 200, []],
    ]);

    render(
      <MemoryRouter initialEntries={["/dashboard"]}>
        <Routes>
          <Route path="/dashboard" element={<DashboardPage />} />
          <Route path="/findings/:findingId" element={<FindingDetailPage />} />
        </Routes>
      </MemoryRouter>,
    );

    const link = await screen.findByRole("link", { name: /MD5/ });
    fireEvent.click(link);

    await waitFor(() => expect(screen.getByText(/GET \/api\/v1\/findings\/crypto_b63e5ab02bb7/)).toBeInTheDocument());
  });
});
