import { describe, it, expect, afterEach, vi } from "vitest";
import { render, screen, waitFor, cleanup } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { DriftPage } from "./DriftPage";
import { mockApi } from "../test/mockFetch";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

function renderDrift() {
  return render(
    <MemoryRouter>
      <DriftPage />
    </MemoryRouter>,
  );
}

function driftEvent(overrides) {
  return {
    id: "drift_1",
    endpoint: "api.example.com:443",
    drift_type: "ALGORITHM_CHANGED",
    before_snapshot_id: "snap_before",
    after_snapshot_id: "snap_after",
    before_value: "RSA",
    after_value: "ECDSA",
    changed_fields: ["SIGNATURE_ALGORITHM"],
    detected_at: "2026-01-02T00:00:00Z",
    explanation: "Signature algorithm changed between snapshots.",
    model_version: "ECDAT_RUNTIME_V1",
    ...overrides,
  };
}

const driftReportFixture = {
  endpoint_scope: ["api.example.com:443"],
  before_snapshot_id: "snap_before",
  after_snapshot_id: "snap_after",
  events: [
    driftEvent({}),
    driftEvent({ id: "drift_2", drift_type: "CERTIFICATE_CHANGED", before_value: "cert-fingerprint-a", after_value: "cert-fingerprint-b" }),
    driftEvent({ id: "drift_3", drift_type: "TLS_VERSION_CHANGED", before_value: "TLSv1.2", after_value: "TLSv1.3" }),
  ],
  generated_at: "2026-01-02T00:05:00Z",
  model_version: "ECDAT_RUNTIME_V1",
};

describe("DriftPage", () => {
  it("renders algorithm, certificate, and TLS configuration drift events from real backend data", async () => {
    mockApi([["/runtime/drift", 200, driftReportFixture]]);

    renderDrift();

    await waitFor(() => expect(screen.getByText("Algorithm Changed")).toBeInTheDocument());
    expect(screen.getByText("Certificate Changed")).toBeInTheDocument();
    expect(screen.getByText("Tls Version Changed")).toBeInTheDocument();
    expect(screen.getByText("RSA")).toBeInTheDocument();
    expect(screen.getByText("ECDSA")).toBeInTheDocument();
  });

  it("never renders an invented severity/risk label for a drift event", async () => {
    mockApi([["/runtime/drift", 200, driftReportFixture]]);

    renderDrift();

    await waitFor(() => expect(screen.getByText("Algorithm Changed")).toBeInTheDocument());
    // DriftEvent carries no severity/risk field -- none of these words should
    // ever appear on this page, since nothing on it is a severity value.
    for (const word of ["CRITICAL", "HIGH", "MEDIUM", "LOW"]) {
      expect(screen.queryByText(word)).not.toBeInTheDocument();
    }
  });

  it("shows an explicit not-enough-snapshots empty state on 404, not a generic error", async () => {
    mockApi([["/runtime/drift", 404, { error: "NOT_FOUND", message: "Fewer than two snapshots exist.", details: null }]]);

    renderDrift();

    await waitFor(() => expect(screen.getByText("Not enough snapshots yet")).toBeInTheDocument());
  });

  it("shows an error state on a genuine backend failure", async () => {
    mockApi([["/runtime/drift", 500, { error: "INTERNAL_ERROR", message: "boom", details: null }]]);

    renderDrift();

    await waitFor(() => expect(screen.getByText("Something went wrong")).toBeInTheDocument());
  });
});
