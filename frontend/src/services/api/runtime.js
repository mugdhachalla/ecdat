import { apiGet } from "./client";

/** GET /api/v1/runtime/snapshots -- metadata only (id, timestamp, observation count). */
export function listRuntimeSnapshots() {
  return apiGet("/api/v1/runtime/snapshots");
}

/** GET /api/v1/runtime/snapshots/{id} */
export function getRuntimeSnapshot(snapshotId) {
  return apiGet(`/api/v1/runtime/snapshots/${encodeURIComponent(snapshotId)}`);
}

/** GET /api/v1/runtime/drift -- drift between the two most recent snapshots. */
export function getRuntimeDrift() {
  return apiGet("/api/v1/runtime/drift");
}
