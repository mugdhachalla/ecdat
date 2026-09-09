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

describe("Migration page — no client-side intelligence calculation", () => {
  it("renders an unrecognized recommended_target verbatim, never substituting ML-DSA for RSA", async () => {
    mockApi([
      ["/findings?", 200, findingsListFixture([rsaFinding])],
      ["/findings/crypto_rsa_1/migration", 200, migrationResponseFixture({ recommended_target: "SOME_FUTURE_MECHANISM", alternate_targets: [] })],
    ]);

    renderMigration();

    await waitFor(() => expect(screen.getByText("SOME_FUTURE_MECHANISM")).toBeInTheDocument());
    expect(screen.queryByText("ML-DSA")).not.toBeInTheDocument();
  });

  it("renders an unrecognized guidance_type verbatim rather than mapping it to a known category", async () => {
    mockApi([
      ["/findings?", 200, findingsListFixture([rsaFinding])],
      ["/findings/crypto_rsa_1/migration", 200, migrationResponseFixture({ guidance_type: "HYBRID_TRANSITION_PHASE" })],
    ]);

    renderMigration();

    // enumLabel formats spacing/casing only -- the underlying value is unchanged.
    await waitFor(() => expect(screen.getByText("Hybrid Transition Phase")).toBeInTheDocument());
  });

  it("renders migration_priority backend value unchanged even when it does not match a known severity", async () => {
    // latest_overall_risk_classification is deliberately set to MEDIUM here
    // (distinct from the migration_priority under test) so that if "HIGH"
    // appeared, it could only mean migration_priority was silently coerced
    // to a known severity -- not because some other, unrelated field on the
    // page legitimately renders "HIGH" of its own accord.
    mockApi([
      ["/findings?", 200, findingsListFixture([{ ...rsaFinding, latest_overall_risk_classification: "MEDIUM" }])],
      ["/findings/crypto_rsa_1/migration", 200, migrationResponseFixture({ migration_priority: "EXPEDITED" })],
    ]);

    renderMigration();

    await waitFor(() => expect(screen.getByText("EXPEDITED")).toBeInTheDocument());
    expect(screen.queryByText("HIGH")).not.toBeInTheDocument();
  });

  it("renders manual_review_required=true even when migration_priority looks routine (LOW)", async () => {
    mockApi([
      ["/findings?", 200, findingsListFixture([rsaFinding])],
      ["/findings/crypto_rsa_1/migration", 200, migrationResponseFixture({ migration_priority: "LOW", manual_review_required: true })],
    ]);

    renderMigration();

    await waitFor(() => expect(screen.getByText("MANUAL REVIEW REQUIRED")).toBeInTheDocument());
    expect(screen.getByText("LOW")).toBeInTheDocument();
  });

  it("renders the current risk classification exactly as the Findings list reported it, unrelated to migration priority", async () => {
    // currentRisk is sourced from latest_overall_risk_classification (a
    // different real endpoint) -- it must not be derived from
    // migration_priority or any other migration field.
    mockApi([
      ["/findings?", 200, findingsListFixture([{ ...rsaFinding, latest_overall_risk_classification: "LOW" }])],
      ["/findings/crypto_rsa_1/migration", 200, migrationResponseFixture({ migration_priority: "CRITICAL" })],
    ]);

    renderMigration();

    await waitFor(() => expect(screen.getByText("CRITICAL")).toBeInTheDocument());
    expect(screen.getByText("LOW")).toBeInTheDocument();
  });
});
