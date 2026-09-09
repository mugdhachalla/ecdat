import { describe, it, expect, afterEach, vi } from "vitest";
import { render, screen, waitFor, cleanup } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { RuntimePage } from "./RuntimePage";
import { mockApi } from "../test/mockFetch";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const twoFindingsFixture = {
  items: [
    { finding: { id: "crypto_a", asset: "auth", algorithm: "RSA", variant: "2048", operation: "SIGN", purpose: "AUTHENTICATION", file: "auth/auth.py", line: 42, evidence_sources: ["SOURCE_CODE"] } },
    { finding: { id: "crypto_b", asset: "legacy", algorithm: "DES", variant: null, operation: "ENCRYPT", purpose: "ENCRYPTION", file: "legacy/legacy.py", line: 10, evidence_sources: ["SOURCE_CODE"] } },
  ].map((f) => ({
    ...f,
    latest_overall_risk_classification: "HIGH",
    latest_risk_assessment_state: "ASSESSED",
    latest_confidence_classification: "CONFIRMED",
    latest_confidence_score: 0.9,
    latest_quantum_urgency: "LOW",
    latest_recommended_action: "MIGRATE_TO_SIGNATURE_PQC",
    latest_migration_priority: "HIGH",
    latest_quantum_vulnerability_status: "QUANTUM_VULNERABLE",
  })),
  pagination: { page: 1, page_size: 30, total: 2, total_pages: 1 },
};

function renderRuntime() {
  return render(
    <MemoryRouter>
      <RuntimePage />
    </MemoryRouter>,
  );
}

describe("RuntimePage", () => {
  it("renders CORROBORATED and SHADOW outcomes exactly as the backend supplied them", async () => {
    mockApi([
      ["/runtime/snapshots", 200, [{ snapshot_id: "snap_1", captured_at: "2026-01-01T00:00:00Z", observation_count: 2 }]],
      [
        "/findings/crypto_a/runtime",
        200,
        { finding_id: "crypto_a", observation_id: "obs_1", outcome: "CORROBORATED", matched_algorithms: ["RSA"], explanation: "RSA was observed live.", model_version: "ECDAT_RUNTIME_V1" },
      ],
      [
        "/findings/crypto_b/runtime",
        200,
        { finding_id: "crypto_b", observation_id: null, outcome: "STATIC_ONLY_UNVERIFIED", matched_algorithms: [], explanation: "No observation corroborates it.", model_version: "ECDAT_RUNTIME_V1" },
      ],
      ["/api/v1/findings", 200, twoFindingsFixture],
    ]);

    renderRuntime();

    await waitFor(() => expect(screen.getByText("CORROBORATED")).toBeInTheDocument());
    expect(screen.getByText("STATIC ONLY (UNVERIFIED)")).toBeInTheDocument();
    expect(screen.queryByText("MISMATCH")).not.toBeInTheDocument();
  });

  it("renders NO_RUNTIME_COVERAGE distinctly, without inventing MISMATCH", async () => {
    mockApi([
      ["/runtime/snapshots", 200, []],
      [
        "/runtime",
        200,
        { finding_id: null, observation_id: null, outcome: "NO_RUNTIME_COVERAGE", matched_algorithms: [], explanation: "No runtime observations were collected.", model_version: "ECDAT_RUNTIME_V1" },
      ],
      ["/api/v1/findings", 200, twoFindingsFixture],
    ]);

    renderRuntime();

    await waitFor(() => expect(screen.getAllByText("NO RUNTIME COVERAGE").length).toBeGreaterThan(0));
    expect(screen.queryByText("MISMATCH")).not.toBeInTheDocument();
    expect(screen.getByText("No snapshot captured yet")).toBeInTheDocument();
  });

  it("shows an empty state with no findings", async () => {
    mockApi([
      ["/runtime/snapshots", 200, []],
      ["/api/v1/findings", 200, { items: [], pagination: { page: 1, page_size: 30, total: 0, total_pages: 0 } }],
    ]);

    renderRuntime();

    await waitFor(() => expect(screen.getByText("No findings yet")).toBeInTheDocument());
  });
});
