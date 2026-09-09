import { AppShell } from "../components/layout/AppShell";
import { PageHeader, EmptyState } from "../components/primitives";

/**
 * Renders for every nav item not yet built in this phase (Runtime, Drift,
 * PQC Migration, Migration Guidance, Knowledge Graph, CBOM, Settings).
 * Makes zero API calls -- there is nothing fake to fetch.
 */
export function PlaceholderPage({ title, description }) {
  return (
    <AppShell title={title}>
      <PageHeader eyebrow="Coming Soon" title={title} description={description} />
      <EmptyState
        title="Coming in a future phase"
        description="This section is part of ECDAT's intended architecture but is not implemented yet. Nothing on this page is simulated or mocked."
      />
    </AppShell>
  );
}
