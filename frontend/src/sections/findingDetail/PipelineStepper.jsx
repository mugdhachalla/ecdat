/**
 * A compact "these are connected stages of one pipeline" strip at the top
 * of Finding Detail. Each step links to its section further down the page
 * (plain anchor scroll, no new routing). `populated` reflects only whether
 * that section's backend object exists on this response (e.g. risk_assessment
 * is not null) -- it is never a judgment about the *content* of that stage
 * (an UNCERTAIN risk assessment still counts as "populated": ECDAT reached
 * a conclusion, however uncertain, it just did not skip the stage).
 */
const STEPS = [
  { id: "finding-section-1", label: "Discovery", key: "discovery" },
  { id: "finding-section-2", label: "Evidence", key: "evidence" },
  { id: "finding-section-3", label: "Confidence", key: "confidence" },
  { id: "finding-section-4", label: "Risk", key: "risk" },
  { id: "finding-section-5", label: "PQC", key: "pqc" },
  { id: "finding-section-6", label: "Migration", key: "migration" },
  { id: "finding-section-7", label: "Runtime", key: "runtime" },
  { id: "finding-section-8", label: "Unknowns", key: "uncertainty" },
];

export function PipelineStepper({ detail }) {
  const populated = {
    discovery: true,
    evidence: detail.evidence.length > 0,
    confidence: Boolean(detail.risk_assessment),
    risk: Boolean(detail.risk_assessment),
    pqc: Boolean(detail.pqc_recommendation),
    migration: Boolean(detail.migration_guidance),
    runtime: true,
    uncertainty: true,
  };

  return (
    <nav aria-label="Finding intelligence pipeline" className="overflow-x-auto scrollbar-thin">
      <ol className="flex min-w-max items-center gap-1 text-xs">
        {STEPS.map((step, i) => (
          <li key={step.key} className="flex items-center gap-1">
            <a
              href={`#${step.id}`}
              className={`flex items-center gap-1.5 rounded-full border px-2.5 py-1 font-medium transition-colors ${
                populated[step.key]
                  ? "border-border-strong text-ink-secondary hover:border-accent hover:text-accent"
                  : "border-dashed border-border text-ink-faint hover:text-ink-muted"
              }`}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${populated[step.key] ? "bg-accent" : "bg-ink-faint"}`}
                aria-hidden="true"
              />
              {step.label}
            </a>
            {i < STEPS.length - 1 && (
              <span className="text-ink-faint" aria-hidden="true">
                →
              </span>
            )}
          </li>
        ))}
      </ol>
    </nav>
  );
}
