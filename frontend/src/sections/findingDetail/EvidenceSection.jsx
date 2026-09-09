import { Card, CardBody, SectionHeader, EvidenceSourceBadge, EmptyState } from "../../components/primitives";

/** Section 2: Evidence -- every EvidenceItem the Evidence layer collected, verbatim, in persisted order. */
export function EvidenceSection({ evidence }) {
  return (
    <Card>
      <CardBody>
        <SectionHeader
          index={2}
          title="Evidence"
          description="Why ECDAT believes this finding exists — every independent observation that supports it"
        />
        {evidence.length === 0 ? (
          <EmptyState title="No evidence recorded" description="This finding has no persisted EvidenceItem rows." />
        ) : (
          <ul className="space-y-3">
            {evidence.map((item, i) => (
              <li key={i} className="rounded-md border border-border-subtle bg-surface p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <EvidenceSourceBadge source={item.source} />
                    <span className="text-sm font-medium text-ink-primary">{item.type}</span>
                  </div>
                  <span className="text-xs font-medium uppercase tracking-wider text-ink-muted">
                    Strength: {item.strength}
                  </span>
                </div>
                <p className="mt-2 text-sm text-ink-secondary">{item.description}</p>
                <p className="mt-1 font-mono text-xs text-ink-faint">{item.location}</p>
              </li>
            ))}
          </ul>
        )}
      </CardBody>
    </Card>
  );
}
