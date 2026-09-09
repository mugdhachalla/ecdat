import { Card, CardBody, SectionHeader, DetailField, DetailGrid } from "../../components/primitives";

/** Section 1: Discovery -- raw CryptoFinding fields, verbatim. */
export function DiscoverySection({ finding }) {
  return (
    <Card id="finding-section-1">
      <CardBody>
        <SectionHeader index={1} title="Discovery" description="Normalized CryptoFinding produced by the Discovery scanners" />
        <DetailGrid>
          <DetailField label="Algorithm" value={finding.algorithm} mono />
          <DetailField label="Variant" value={finding.variant} mono />
          <DetailField label="Operation" value={finding.operation} />
          <DetailField label="Purpose" value={finding.purpose} />
          <DetailField label="File" value={finding.file} mono />
          <DetailField label="Line" value={finding.line} mono />
          <DetailField label="Finding ID" value={finding.id} mono />
          <DetailField label="Asset" value={finding.asset} />
        </DetailGrid>
      </CardBody>
    </Card>
  );
}
