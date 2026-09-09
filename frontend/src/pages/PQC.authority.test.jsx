import { describe, it, expect, afterEach, vi } from "vitest";
import { render, screen, waitFor, cleanup } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { PQC } from "./PQC";
import { mockApi } from "../test/mockFetch";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

function renderPqc() {
  return render(
    <MemoryRouter>
      <PQC />
    </MemoryRouter>,
  );
}

const rsaFinding = {
  finding: { id: "crypto_rsa_1", asset: "auth", algorithm: "RSA", variant: "2048", operation: "SIGN", purpose: "AUTHENTICATION", file: "auth/auth.py", line: 42, evidence_sources: ["SOURCE_CODE"] },
  latest_overall_risk_classification: "HIGH",
  latest_risk_assessment_state: "ASSESSED",
  latest_confidence_classification: "CONFIRMED",
  latest_confidence_score: 0.88,
  latest_quantum_urgency: "HIGH",
  latest_recommended_action: "MIGRATE_TO_SIGNATURE_PQC",
  latest_migration_priority: "HIGH",
  latest_quantum_vulnerability_status: "QUANTUM_VULNERABLE",
};

function findingsListFixture(items) {
  return { items, pagination: { page: 1, page_size: 50, total: items.length, total_pages: 1 } };
}

function pqcFixture(overrides = {}) {
  return {
    finding_id: "crypto_rsa_1",
    model_version: "ECDAT_PQC_V1",
    input_algorithm: "RSA",
    input_variant: "2048",
    input_operation: "SIGN",
    quantum_vulnerability_status: "QUANTUM_VULNERABLE",
    recommended_action: "MIGRATE_TO_SIGNATURE_PQC",
    primary_candidate: "ML-DSA",
    alternate_candidates: ["SLH-DSA"],
    migration_strategy: "PURE_PQC",
    migration_priority: "HIGH",
    risk_assessment_state: "ASSESSED",
    confidence_score: 0.88,
    confidence_classification: "CONFIRMED",
    requires_manual_review: false,
    policy_references: ["FIPS 204"],
    unknown_factors: [],
    explanation: "RSA SIGN is quantum-vulnerable; ML-DSA is the FIPS 204 replacement.",
    ...overrides,
  };
}

describe("PQC page — no client-side intelligence calculation", () => {
  it("renders an unrecognized primary_candidate exactly as the backend sent it, never substituting ML-DSA for RSA", async () => {
    // If the backend ever recommended a mechanism this frontend has never
    // seen before, the UI must still show it verbatim -- there is no
    // RSA -> ML-DSA lookup table here to fall back on.
    mockApi([
      ["/findings?", 200, findingsListFixture([rsaFinding])],
      ["/findings/crypto_rsa_1/pqc", 200, pqcFixture({ primary_candidate: "SOME_FUTURE_MECHANISM", alternate_candidates: [] })],
    ]);

    renderPqc();

    await waitFor(() => expect(screen.getByText("SOME_FUTURE_MECHANISM")).toBeInTheDocument());
    expect(screen.queryByText("ML-DSA")).not.toBeInTheDocument();
  });

  it("renders an unrecognized migration_priority value verbatim rather than falling back to a known severity", async () => {
    mockApi([
      ["/findings?", 200, findingsListFixture([rsaFinding])],
      ["/findings/crypto_rsa_1/pqc", 200, pqcFixture({ migration_priority: "EXPEDITED" })],
    ]);

    renderPqc();

    await waitFor(() => expect(screen.getByText("EXPEDITED")).toBeInTheDocument());
    expect(screen.queryByText("HIGH")).not.toBeInTheDocument();
    expect(screen.queryByText("CRITICAL")).not.toBeInTheDocument();
  });

  it("preserves UNKNOWN confidence classification instead of defaulting to a calibrated-looking value", async () => {
    mockApi([
      ["/findings?", 200, findingsListFixture([rsaFinding])],
      ["/findings/crypto_rsa_1/pqc", 200, pqcFixture({ confidence_classification: "UNKNOWN", confidence_score: 0 })],
    ]);

    renderPqc();

    await waitFor(() => expect(screen.getByText("UNKNOWN")).toBeInTheDocument());
    expect(screen.queryByText("CONFIRMED")).not.toBeInTheDocument();
  });

  it("renders requires_manual_review=true even when migration_priority looks routine (LOW)", async () => {
    // Manual review must never be hidden just because priority looks low --
    // the two are independent axes and the frontend must not suppress one
    // based on its own reading of the other.
    mockApi([
      ["/findings?", 200, findingsListFixture([rsaFinding])],
      ["/findings/crypto_rsa_1/pqc", 200, pqcFixture({ migration_priority: "LOW", requires_manual_review: true })],
    ]);

    renderPqc();

    await waitFor(() => expect(screen.getByText("REQUIRED")).toBeInTheDocument());
    expect(screen.getByText("LOW")).toBeInTheDocument();
  });

  it("never renders NOT_APPLICABLE migration priority as a severity badge value", async () => {
    mockApi([
      ["/findings?", 200, findingsListFixture([rsaFinding])],
      ["/findings/crypto_rsa_1/pqc", 200, pqcFixture({ migration_priority: "NOT_APPLICABLE", migration_strategy: "NOT_APPLICABLE" })],
    ]);

    renderPqc();

    await waitFor(() => expect(screen.getAllByText("Not applicable").length).toBeGreaterThan(0));
  });
});
