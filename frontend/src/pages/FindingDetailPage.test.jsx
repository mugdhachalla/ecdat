import { describe, it, expect, afterEach, vi } from "vitest";
import { render, screen, waitFor, cleanup } from "@testing-library/react";
import { MemoryRouter, Routes, Route } from "react-router-dom";
import { FindingDetailPage } from "./FindingDetailPage";
import { mockApi } from "../test/mockFetch";
import { findingDetailFixture } from "../test/fixtures";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

function renderFindingDetail(findingId = "crypto_1764ba28bb33") {
  return render(
    <MemoryRouter initialEntries={[`/findings/${findingId}`]}>
      <Routes>
        <Route path="/findings/:findingId" element={<FindingDetailPage />} />
      </Routes>
    </MemoryRouter>,
  );
}

describe("FindingDetailPage", () => {
  it("renders risk, PQC, and migration values exactly as the backend returned them", async () => {
    mockApi([["/findings/crypto_1764ba28bb33", 200, findingDetailFixture]]);

    renderFindingDetail();

    // Risk: overall_risk_classification = HIGH, rendered verbatim.
    await waitFor(() => expect(screen.getAllByText("HIGH").length).toBeGreaterThan(0));

    // PQC: recommended_action / primary_candidate rendered verbatim -- the
    // frontend must not independently derive "RSA -> ML-DSA".
    expect(screen.getAllByText("ML-DSA").length).toBeGreaterThan(0);
    expect(screen.getAllByText("Migrate To Signature Pqc").length).toBeGreaterThan(0);

    // Migration guidance fields rendered verbatim.
    expect(screen.getByText("Replace RSA signing calls with ML-DSA.")).toBeInTheDocument();
  });

  it("preserves UNCERTAIN assessment state and non-empty unknown_factors, never hiding them", async () => {
    mockApi([["/findings/crypto_1764ba28bb33", 200, findingDetailFixture]]);

    renderFindingDetail();

    await waitFor(() => expect(screen.getAllByText("UNCERTAIN").length).toBeGreaterThan(0));
    expect(screen.getByText("quantum_planning_horizon")).toBeInTheDocument();
    expect(screen.getByText("business_criticality")).toBeInTheDocument();
  });

  it("renders UNKNOWN for a risk factor the backend returned as null, never a fabricated value", async () => {
    mockApi([["/findings/crypto_1764ba28bb33", 200, findingDetailFixture]]);

    renderFindingDetail();

    // business_criticality/data_sensitivity/external_exposure are all null
    // in the fixture -- DetailField must render "UNKNOWN" for each, not 0
    // or a blank dash.
    await waitFor(() => expect(screen.getAllByText("UNKNOWN").length).toBeGreaterThanOrEqual(3));
  });

  it("renders NO_RUNTIME_COVERAGE without inventing a MISMATCH state", async () => {
    mockApi([["/findings/crypto_1764ba28bb33", 200, findingDetailFixture]]);

    renderFindingDetail();

    await waitFor(() => expect(screen.getByText("NO RUNTIME COVERAGE")).toBeInTheDocument());
    expect(screen.queryByText("MISMATCH")).not.toBeInTheDocument();
  });

  it("makes manual review clearly visible at the top of the page when the backend requires it", async () => {
    const fixture = JSON.parse(JSON.stringify(findingDetailFixture));
    fixture.pqc_recommendation.requires_manual_review = true;

    mockApi([["/findings/crypto_1764ba28bb33", 200, fixture]]);

    renderFindingDetail();

    await waitFor(() =>
      expect(screen.getByText("Manual review required before acting on this finding's recommendation.")).toBeInTheDocument(),
    );
    expect(screen.getAllByText("MANUAL REVIEW REQUIRED").length).toBeGreaterThan(0);
  });

  it("does not show the manual review banner when the backend does not require it", async () => {
    mockApi([["/findings/crypto_1764ba28bb33", 200, findingDetailFixture]]);

    renderFindingDetail();

    await waitFor(() => expect(screen.getAllByText("Discovery").length).toBeGreaterThan(0));
    expect(screen.queryByText("Manual review required before acting on this finding's recommendation.")).not.toBeInTheDocument();
  });

  it("renders a pipeline stepper linking to every intelligence stage", async () => {
    mockApi([["/findings/crypto_1764ba28bb33", 200, findingDetailFixture]]);

    renderFindingDetail();

    await waitFor(() => expect(screen.getByRole("navigation", { name: "Finding intelligence pipeline" })).toBeInTheDocument());
    const nav = screen.getByRole("navigation", { name: "Finding intelligence pipeline" });
    for (const label of ["Discovery", "Evidence", "Confidence", "Risk", "PQC", "Migration", "Runtime", "Unknowns"]) {
      expect(nav).toHaveTextContent(label);
    }
  });

  it("shows NOT YET ASSESSED (not a fabricated confidence) when a finding has no risk assessment yet", async () => {
    const fixture = JSON.parse(JSON.stringify(findingDetailFixture));
    fixture.risk_assessment = null;
    fixture.pqc_recommendation = null;
    fixture.migration_guidance = null;

    mockApi([["/findings/crypto_1764ba28bb33", 200, fixture]]);

    renderFindingDetail();

    await waitFor(() => expect(screen.getByText("NOT YET ASSESSED")).toBeInTheDocument());
  });

  it("shows a not-found state for a 404 finding, distinct from a generic error", async () => {
    mockApi([
      [
        "/findings/does-not-exist",
        404,
        { error: "NOT_FOUND", message: "Finding 'does-not-exist' does not exist.", details: null },
      ],
    ]);

    renderFindingDetail("does-not-exist");

    await waitFor(() => expect(screen.getByText("Finding not found")).toBeInTheDocument());
  });
});
