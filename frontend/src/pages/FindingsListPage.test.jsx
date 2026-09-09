import { describe, it, expect, afterEach, vi } from "vitest";
import { render, screen, waitFor, cleanup } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { FindingsListPage } from "./FindingsListPage";
import { mockApi } from "../test/mockFetch";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const findingsListFixture = {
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
  pagination: { page: 1, page_size: 25, total: 1, total_pages: 1 },
};

function renderList() {
  return render(
    <MemoryRouter>
      <FindingsListPage />
    </MemoryRouter>,
  );
}

describe("FindingsListPage", () => {
  it("renders real findings from the backend", async () => {
    mockApi([["/api/v1/findings", 200, findingsListFixture]]);

    renderList();

    await waitFor(() => expect(screen.getByText("RSA 2048")).toBeInTheDocument());
    expect(screen.getAllByText("HIGH").length).toBeGreaterThan(0);
    expect(screen.getByText("auth/auth.py:42")).toBeInTheDocument();
  });

  it("shows an empty state when no findings match", async () => {
    mockApi([["/api/v1/findings", 200, { items: [], pagination: { page: 1, page_size: 25, total: 0, total_pages: 0 } }]]);

    renderList();

    await waitFor(() => expect(screen.getByText("No findings match these filters")).toBeInTheDocument());
  });

  it("shows an error state on backend failure", async () => {
    mockApi([["/api/v1/findings", 500, { error: "INTERNAL_ERROR", message: "boom" }]]);

    renderList();

    await waitFor(() => expect(screen.getByText("Something went wrong")).toBeInTheDocument());
  });
});
