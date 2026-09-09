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

function renderWithFixture(overrides) {
  const fixture = JSON.parse(JSON.stringify(findingDetailFixture));
  Object.assign(fixture.risk_assessment, overrides.risk ?? {});
  Object.assign(fixture.pqc_recommendation, overrides.pqc ?? {});
  Object.assign(fixture.migration_guidance, overrides.migration ?? {});

  mockApi([["/findings/crypto_1764ba28bb33", 200, fixture]]);

  return render(
    <MemoryRouter initialEntries={["/findings/crypto_1764ba28bb33"]}>
      <Routes>
        <Route path="/findings/:findingId" element={<FindingDetailPage />} />
      </Routes>
    </MemoryRouter>,
  );
}

describe("FindingDetailPage — no client-side intelligence calculation", () => {
  it("renders overall_risk_classification=LOW verbatim even though the finding is RSA/quantum-vulnerable", async () => {
    // A real Risk Engine would never actually pair RSA with LOW, but the
    // point of this test is structural: the frontend must render whatever
    // the backend says, not re-derive severity from the algorithm name.
    renderWithFixture({
      risk: { overall_risk_classification: "LOW", cryptographic_severity: "LOW" },
      pqc: { migration_priority: "LOW" },
      migration: { migration_priority: "LOW" },
    });

    await waitFor(() => expect(screen.getAllByText("LOW").length).toBeGreaterThan(0));
    expect(screen.queryByText("CRITICAL")).not.toBeInTheDocument();
    expect(screen.queryByText("HIGH")).not.toBeInTheDocument();
  });

  it("renders migration_priority exactly as PQC supplied it, with no independent recalculation", async () => {
    renderWithFixture({ pqc: { migration_priority: "LOW" } });

    await waitFor(() => expect(screen.getAllByText("LOW").length).toBeGreaterThan(0));
  });

  it("renders ML-KEM verbatim when the backend supplies it, rather than independently deciding ML-DSA", async () => {
    renderWithFixture({
      pqc: { primary_candidate: "ML-KEM", recommended_action: "MIGRATE_TO_KEY_ESTABLISHMENT_PQC" },
      migration: { recommended_target: "ML-KEM" },
    });

    await waitFor(() => expect(screen.getAllByText("ML-KEM").length).toBeGreaterThan(0));
  });

  it("preserves requires_manual_review / manual_review_required flags exactly as supplied", async () => {
    renderWithFixture({
      pqc: { requires_manual_review: true },
      migration: { manual_review_required: true },
    });

    await waitFor(() => expect(screen.getAllByText("MANUAL REVIEW REQUIRED").length).toBeGreaterThan(0));
  });

  it("renders primary_candidate verbatim without mapping RSA to a hardcoded target", async () => {
    // If the backend ever recommended a different mechanism for RSA, the
    // frontend must follow it -- there is no RSA -> ML-DSA table in the UI.
    renderWithFixture({
      pqc: { primary_candidate: "SOME-FUTURE-MECHANISM" },
      migration: { recommended_target: "SOME-FUTURE-MECHANISM", alternate_targets: [] },
    });

    await waitFor(() => expect(screen.getAllByText("SOME-FUTURE-MECHANISM").length).toBeGreaterThan(0));
    expect(screen.queryByText("ML-DSA")).not.toBeInTheDocument();
  });

  it("renders a fully contradictory combined fixture (LOW risk + SOME_FUTURE_MECHANISM + CRITICAL migration priority) exactly as supplied", async () => {
    // Combines three independently-contradictory backend values in one
    // response to prove the frontend applies no cross-field consistency
    // logic of its own -- it is purely a renderer.
    renderWithFixture({
      risk: { overall_risk_classification: "LOW", cryptographic_severity: "LOW" },
      pqc: { primary_candidate: "SOME_FUTURE_MECHANISM", migration_priority: "CRITICAL" },
      migration: { recommended_target: "SOME_FUTURE_MECHANISM", migration_priority: "CRITICAL", alternate_targets: [] },
    });

    await waitFor(() => expect(screen.getAllByText("LOW").length).toBeGreaterThan(0));
    expect(screen.getAllByText("SOME_FUTURE_MECHANISM").length).toBeGreaterThan(0);
    expect(screen.getAllByText("CRITICAL").length).toBeGreaterThan(0);
    expect(screen.queryByText("ML-DSA")).not.toBeInTheDocument();
    expect(screen.queryByText("HIGH")).not.toBeInTheDocument();
  });
});
