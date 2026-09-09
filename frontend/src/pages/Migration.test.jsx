import { describe, it, expect, afterEach, vi } from "vitest";
import { render, screen, waitFor, cleanup } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { Migration } from "./Migration";
import { mockApi } from "../test/mockFetch";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

function renderMigration() {
  return render(
    <MemoryRouter>
      <Migration />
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

function migrationResponseFixture(overrides = {}) {
  return {
    finding_id: "crypto_rsa_1",
    unavailable_reason: null,
    migration_guidance: {
      finding_id: "crypto_rsa_1",
      model_version: "ECDAT_MIGRATION_V1",
      current_algorithm: "RSA",
      current_variant: "2048",
      current_operation: "SIGN",
      current_purpose: "AUTHENTICATION",
      current_location: "auth/auth.py:42",
      guidance_type: "DIRECT_PQC_MIGRATION",
      recommended_target: "ML-DSA",
      alternate_targets: ["SLH-DSA"],
      migration_strategy: "PURE_PQC",
      migration_priority: "HIGH",
      recommended_actions: ["Replace RSA signing calls with ML-DSA."],
      pre_migration_checks: ["Confirm library support for ML-DSA."],
      compatibility_considerations: ["Downstream verifiers must support ML-DSA signatures."],
      validation_steps: ["Verify signatures round-trip with ML-DSA test vectors."],
      runtime_status: "NOT_AVAILABLE",
      manual_review_required: false,
      confidence_score: 0.88,
      confidence_classification: "CONFIRMED",
      risk_assessment_state: "ASSESSED",
      unknown_factors: [],
      policy_references: ["FIPS 204"],
      explanation: "Direct PQC migration recommended for RSA SIGN authentication use.",
      ...overrides,
    },
  };
}

describe("Migration page", () => {
  it("loads and renders the real migration target and strategy", async () => {
    mockApi([
      ["/findings?", 200, findingsListFixture([findingListItem()])],
      ["/findings/crypto_rsa_1/migration", 200, migrationResponseFixture()],
    ]);

    renderMigration();

    await waitFor(() => expect(screen.getByText("ML-DSA")).toBeInTheDocument());
    expect(screen.getByText("Replace RSA signing calls with ML-DSA.")).toBeInTheDocument();
  });

  it("renders alternate targets and migration priority unchanged", async () => {
    mockApi([
      ["/findings?", 200, findingsListFixture([findingListItem()])],
      ["/findings/crypto_rsa_1/migration", 200, migrationResponseFixture({ migration_priority: "CRITICAL", alternate_targets: ["SLH-DSA", "FALCON"] })],
    ]);

    renderMigration();

    await waitFor(() => expect(screen.getByText("CRITICAL")).toBeInTheDocument());
    expect(screen.getByText("SLH-DSA, FALCON")).toBeInTheDocument();
  });

  it("preserves UNCERTAIN risk assessment state", async () => {
    mockApi([
      ["/findings?", 200, findingsListFixture([findingListItem()])],
      ["/findings/crypto_rsa_1/migration", 200, migrationResponseFixture({ risk_assessment_state: "UNCERTAIN" })],
    ]);

    renderMigration();

    await waitFor(() => expect(screen.getByText("UNCERTAIN")).toBeInTheDocument());
  });

  it("renders manual review as visible when required", async () => {
    mockApi([
      ["/findings?", 200, findingsListFixture([findingListItem()])],
      ["/findings/crypto_rsa_1/migration", 200, migrationResponseFixture({ manual_review_required: true })],
    ]);

    renderMigration();

    await waitFor(() => expect(screen.getByText("MANUAL REVIEW REQUIRED")).toBeInTheDocument());
  });

  it("shows the backend's unavailable_reason when migration guidance cannot be produced", async () => {
    mockApi([
      ["/findings?", 200, findingsListFixture([findingListItem()])],
      ["/findings/crypto_rsa_1/migration", 200, { finding_id: "crypto_rsa_1", migration_guidance: null, unavailable_reason: "Finding has not been risk-assessed yet." }],
    ]);

    renderMigration();

    await waitFor(() => expect(screen.getByText("Finding has not been risk-assessed yet.")).toBeInTheDocument());
  });

  it("shows an empty state when there are no quantum-vulnerable findings", async () => {
    mockApi([["/findings?", 200, findingsListFixture([])]]);

    renderMigration();

    await waitFor(() => expect(screen.getByText("No quantum-vulnerable findings")).toBeInTheDocument());
  });

  it("shows an error state on a genuine backend failure", async () => {
    mockApi([["/findings?", 500, { error: "INTERNAL_ERROR", message: "boom", details: null }]]);

    renderMigration();

    await waitFor(() => expect(screen.getByText("Something went wrong")).toBeInTheDocument());
  });
});
