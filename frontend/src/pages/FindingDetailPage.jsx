import { useParams, Link } from "react-router-dom";
import { AppShell } from "../components/layout/AppShell";
import { PageHeader, LoadingState, ErrorState } from "../components/primitives";
import { useFindingDetail } from "../hooks/useFindingDetail";
import { FindingHero } from "../sections/findingDetail/FindingHero";
import { PipelineStepper } from "../sections/findingDetail/PipelineStepper";
import { DiscoverySection } from "../sections/findingDetail/DiscoverySection";
import { EvidenceSection } from "../sections/findingDetail/EvidenceSection";
import { ConfidenceSection } from "../sections/findingDetail/ConfidenceSection";
import { RiskSection } from "../sections/findingDetail/RiskSection";
import { PqcSection } from "../sections/findingDetail/PqcSection";
import { MigrationSection } from "../sections/findingDetail/MigrationSection";
import { RuntimeSection } from "../sections/findingDetail/RuntimeSection";
import { UncertaintySection } from "../sections/findingDetail/UncertaintySection";

export function FindingDetailPage() {
  const { findingId } = useParams();
  const { status, data: detail, error, reload } = useFindingDetail(findingId);

  return (
    <AppShell title="Finding Detail">
      <PageHeader
        eyebrow="Finding Detail"
        title={status === "success" ? `${detail.finding.algorithm} — ${detail.finding.operation}` : "Finding Detail"}
        description={`GET /api/v1/findings/${findingId}`}
        actions={
          <Link to="/findings" className="text-sm font-medium text-accent hover:underline">
            ← Back to Findings
          </Link>
        }
      />

      {status === "loading" && <LoadingState label="Loading finding detail…" rows={10} />}
      {status === "error" && (
        <ErrorState
          error={error}
          onRetry={error?.status !== 404 ? reload : undefined}
          title={error?.status === 404 ? "Finding not found" : undefined}
        />
      )}

      {status === "success" && (
        <div className="space-y-6">
          <FindingHero detail={detail} />
          <PipelineStepper detail={detail} />
          <DiscoverySection finding={detail.finding} />
          <EvidenceSection evidence={detail.evidence} />
          <ConfidenceSection risk={detail.risk_assessment} />
          <RiskSection risk={detail.risk_assessment} />
          <PqcSection pqc={detail.pqc_recommendation} />
          <MigrationSection migration={detail.migration_guidance} unavailableReason={null} />
          <RuntimeSection runtime={detail.runtime} />
          <UncertaintySection risk={detail.risk_assessment} pqc={detail.pqc_recommendation} migration={detail.migration_guidance} />
        </div>
      )}
    </AppShell>
  );
}
