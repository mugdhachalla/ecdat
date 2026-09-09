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

function renderList(initialEntries = ["/findings"]) {
  return render(
    <MemoryRouter initialEntries={initialEntries}>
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

  it("renders PQC action and migration priority columns exactly as the backend supplied them", async () => {
    mockApi([["/api/v1/findings", 200, findingsListFixture]]);

    renderList();

    await waitFor(() => expect(screen.getByText("Migrate To Signature Pqc")).toBeInTheDocument());
    // migration priority HIGH renders as a SeverityBadge alongside the risk HIGH badge -- both present.
    expect(screen.getAllByText("HIGH").length).toBeGreaterThanOrEqual(2);
  });

  it("renders a dash for PQC action / migration priority when a finding has none yet, never a fabricated value", async () => {
    const notYetAssessed = {
      items: [
        {
          finding: { id: "crypto_2", asset: "svc", algorithm: "AES", variant: "128", operation: "ENCRYPT", purpose: "ENCRYPTION", file: "svc/app.py", line: 5, evidence_sources: ["SOURCE_CODE"] },
          latest_overall_risk_classification: null,
          latest_risk_assessment_state: null,
          latest_confidence_classification: null,
          latest_confidence_score: null,
          latest_quantum_urgency: null,
          latest_recommended_action: null,
          latest_migration_priority: null,
          latest_quantum_vulnerability_status: null,
        },
      ],
      pagination: { page: 1, page_size: 25, total: 1, total_pages: 1 },
    };
    mockApi([["/api/v1/findings", 200, notYetAssessed]]);

    renderList();

    await waitFor(() => expect(screen.getByText("AES 128")).toBeInTheDocument());
    expect(screen.getAllByText("—").length).toBeGreaterThan(0);
  });

  it("seeds the risk filter from a ?risk= URL param without inventing a new filter dimension", async () => {
    mockApi([["/api/v1/findings", 200, findingsListFixture]]);

    renderList(["/findings?risk=CRITICAL"]);

    await waitFor(() =>
      expect(global.fetch.mock.calls.some((call) => call[0].toString().includes("/api/v1/findings"))).toBe(true),
    );
    const findingsCall = global.fetch.mock.calls.find((call) => call[0].toString().includes("/api/v1/findings"));
    expect(findingsCall[0].toString()).toContain("overall_risk_classification=CRITICAL");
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
