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

function findingListItem(overrides = {}) {
  return {
    finding: {
      id: "crypto_rsa_1",
      asset: "auth",
      algorithm: "RSA",
      variant: "2048",
      operation: "SIGN",
      purpose: "AUTHENTICATION",
      file: "auth/auth.py",
      line: 42,
      evidence_sources: ["SOURCE_CODE"],
    },
    latest_overall_risk_classification: "HIGH",
    latest_risk_assessment_state: "ASSESSED",
    latest_confidence_classification: "CONFIRMED",
    latest_confidence_score: 0.88,
    latest_quantum_urgency: "HIGH",
    latest_recommended_action: "MIGRATE_TO_SIGNATURE_PQC",
    latest_migration_priority: "HIGH",
    latest_quantum_vulnerability_status: "QUANTUM_VULNERABLE",
    ...overrides,
  };
}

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

describe("PQC page", () => {
  it("loads and renders a real PQC recommendation (ML-DSA)", async () => {
    mockApi([
      ["/findings?", 200, findingsListFixture([findingListItem()])],
      ["/findings/crypto_rsa_1/pqc", 200, pqcFixture()],
    ]);

    renderPqc();

    await waitFor(() => expect(screen.getByText("ML-DSA")).toBeInTheDocument());
    expect(screen.getByText("SLH-DSA")).toBeInTheDocument();
    expect(screen.getAllByText("HIGH").length).toBeGreaterThan(0);
  });

  it("renders ML-KEM verbatim when the backend recommends it for a different finding", async () => {
    const ecdhFinding = findingListItem({
      finding: { id: "crypto_ecdh_1", asset: "tls", algorithm: "ECDH", variant: null, operation: "KEY_AGREEMENT", purpose: "KEY_AGREEMENT", file: "tls/handshake.py", line: 10, evidence_sources: ["SOURCE_CODE"] },
    });
    mockApi([
      ["/findings?", 200, findingsListFixture([ecdhFinding])],
      ["/findings/crypto_ecdh_1/pqc", 200, pqcFixture({ finding_id: "crypto_ecdh_1", input_algorithm: "ECDH", primary_candidate: "ML-KEM", alternate_candidates: [], recommended_action: "MIGRATE_TO_KEY_ESTABLISHMENT_PQC" })],
    ]);

    renderPqc();

    await waitFor(() => expect(screen.getByText("ML-KEM")).toBeInTheDocument());
  });

  it("renders alternate candidates and migration priority unchanged from the backend", async () => {
    mockApi([
      ["/findings?", 200, findingsListFixture([findingListItem()])],
      ["/findings/crypto_rsa_1/pqc", 200, pqcFixture({ migration_priority: "CRITICAL", alternate_candidates: ["SLH-DSA", "FALCON"] })],
    ]);

    renderPqc();

    await waitFor(() => expect(screen.getByText("CRITICAL")).toBeInTheDocument());
    expect(screen.getByText("SLH-DSA, FALCON")).toBeInTheDocument();
  });

  it("preserves UNKNOWN risk assessment state rather than substituting a default", async () => {
    mockApi([
      ["/findings?", 200, findingsListFixture([findingListItem()])],
      ["/findings/crypto_rsa_1/pqc", 200, pqcFixture({ risk_assessment_state: "UNCERTAIN" })],
    ]);

    renderPqc();

    await waitFor(() => expect(screen.getByText("UNCERTAIN")).toBeInTheDocument());
  });

  it("shows manual review as visible when the backend requires it", async () => {
    mockApi([
      ["/findings?", 200, findingsListFixture([findingListItem()])],
      ["/findings/crypto_rsa_1/pqc", 200, pqcFixture({ requires_manual_review: true })],
    ]);

    renderPqc();

    await waitFor(() => expect(screen.getByText("REQUIRED")).toBeInTheDocument());
  });

  it("shows an empty state when there are no quantum-vulnerable findings", async () => {
    mockApi([["/findings?", 200, findingsListFixture([])]]);

    renderPqc();

    await waitFor(() => expect(screen.getByText("No quantum-vulnerable findings")).toBeInTheDocument());
  });

  it("shows an error state on a genuine backend failure", async () => {
    mockApi([["/findings?", 500, { error: "INTERNAL_ERROR", message: "boom", details: null }]]);

    renderPqc();

    await waitFor(() => expect(screen.getByText("Something went wrong")).toBeInTheDocument());
  });
});
