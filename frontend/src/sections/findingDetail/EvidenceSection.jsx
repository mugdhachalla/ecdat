import { Card, CardBody, SectionHeader, EvidenceSourceBadge, EmptyState } from "../../components/primitives";
import { enumLabel } from "../../utils/format";

// Ordered so provenance reads strongest-to-weakest for a reviewer, without
// implying a numeric confidence ranking -- this is a display order only,
// the Confidence Engine's own score is what actually determines strength.
const SOURCE_ORDER = ["SOURCE_CODE", "RUNTIME", "CONFIGURATION", "CERTIFICATE", "DEPENDENCY"];

const SOURCE_CAVEATS = {
  DEPENDENCY: "A declared dependency capability does not by itself prove the algorithm is actually invoked — see SOURCE_CODE/RUNTIME evidence for that.",
};

function groupBySource(evidence) {
  const groups = new Map();
  for (const item of evidence) {
    if (!groups.has(item.source)) groups.set(item.source, []);
    groups.get(item.source).push(item);
  }
  return SOURCE_ORDER.filter((s) => groups.has(s)).map((s) => [s, groups.get(s)]);
}

/** Section 2: Evidence -- every EvidenceItem the Evidence layer collected, verbatim, grouped by source for clear provenance. */
export function EvidenceSection({ evidence }) {
  const grouped = groupBySource(evidence);

  return (
    <Card id="finding-section-2">
      <CardBody>
        <SectionHeader
          index={2}
          title="Evidence"
          description="Why ECDAT believes this finding exists — every independent observation that supports it"
        />
        {evidence.length === 0 ? (
          <EmptyState title="No evidence recorded" description="This finding has no persisted EvidenceItem rows." />
        ) : (
          <div className="space-y-5">
            {grouped.map(([source, items]) => (
              <div key={source}>
                <div className="mb-2 flex items-center gap-2">
                  <EvidenceSourceBadge source={source} />
                  <span className="text-xs text-ink-muted">
                    {items.length} item{items.length === 1 ? "" : "s"}
                  </span>
                </div>
                {SOURCE_CAVEATS[source] && <p className="mb-2 text-xs text-ink-faint">{SOURCE_CAVEATS[source]}</p>}
                <ul className="space-y-2">
                  {items.map((item, i) => (
                    <li key={i} className="rounded-md border border-border-subtle bg-surface p-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-sm font-medium text-ink-primary">{enumLabel(item.type)}</span>
                        <span className="text-xs font-medium uppercase tracking-wider text-ink-muted">Strength: {item.strength}</span>
                      </div>
                      <p className="mt-2 text-sm text-ink-secondary">{item.description}</p>
                      <p className="mt-1 font-mono text-xs text-ink-faint">{item.location}</p>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        )}
      </CardBody>
    </Card>
  );
}
