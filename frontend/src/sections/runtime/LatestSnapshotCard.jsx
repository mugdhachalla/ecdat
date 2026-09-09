import { Card, CardBody, SectionHeader, EmptyState, DetailField, DetailGrid } from "../../components/primitives";

/**
 * GET /api/v1/runtime/snapshots -- metadata only (see
 * docs/api_specification.md Section 7: "Runtime metadata-only rule").
 * TLS version, cipher suite, certificate, and key type for individual
 * observations are not exposed by any endpoint, by design (LOCKED DECISION
 * 2) -- this card shows exactly the two fields the backend actually
 * returns per snapshot, and says so explicitly rather than presenting an
 * incomplete table as if it were complete.
 */
export function LatestSnapshotCard({ snapshots }) {
  const latest = snapshots.length > 0 ? snapshots[snapshots.length - 1] : null;

  return (
    <Card>
      <CardBody>
        <SectionHeader index={2} title="Latest Snapshot" description="Most recently captured RuntimeSnapshot" />
        {!latest ? (
          <EmptyState title="No snapshot captured yet" description="Runtime observation has not been run against any endpoint yet." />
        ) : (
          <>
            <DetailGrid columns={2}>
              <DetailField label="Captured At" value={latest.captured_at} mono />
              <DetailField label="Observation Count" value={latest.observation_count} mono />
            </DetailGrid>
            <p className="mt-4 text-xs text-ink-faint">
              Per-observation detail (endpoint, TLS version, cipher suite, certificate, key type) is intentionally not exposed by this
              endpoint — Runtime is metadata-only by backend design. See a finding's own Runtime section in Finding Detail for the
              comparison outcome that was derived from this snapshot.
            </p>
          </>
        )}
      </CardBody>
    </Card>
  );
}
