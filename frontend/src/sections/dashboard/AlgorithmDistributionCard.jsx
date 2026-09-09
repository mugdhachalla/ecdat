import { Card, CardBody, SectionHeader } from "../../components/primitives";
import { DistributionBarList } from "../../components/charts/DistributionBarList";

export function AlgorithmDistributionCard({ summary }) {
  return (
    <Card>
      <CardBody>
        <SectionHeader title="Algorithm Distribution" description="CryptoFinding.algorithm across every scanned repository" />
        <DistributionBarList data={summary.algorithm_distribution} />
      </CardBody>
    </Card>
  );
}
