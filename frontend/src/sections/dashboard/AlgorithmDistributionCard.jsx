import { Card, CardBody, SectionHeader, SectionLink } from "../../components/primitives";
import { DistributionBarList } from "../../components/charts/DistributionBarList";

export function AlgorithmDistributionCard({ summary }) {
  return (
    <Card>
      <CardBody>
        <SectionHeader
          title="Algorithm Distribution"
          description="CryptoFinding.algorithm across every scanned repository"
          right={<SectionLink to="/inventory">View Inventory</SectionLink>}
        />
        <DistributionBarList data={summary.algorithm_distribution} />
      </CardBody>
    </Card>
  );
}
