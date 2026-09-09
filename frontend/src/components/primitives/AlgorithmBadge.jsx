import { Badge } from "./Badge";

/** Displays a CryptoFinding's algorithm (+ variant, if present) as a monospace tag. Purely cosmetic -- no classification logic. */
export function AlgorithmBadge({ algorithm, variant, className }) {
  return (
    <Badge tone="accent" className={`font-mono ${className ?? ""}`}>
      {algorithm}
      {variant ? ` ${variant}` : ""}
    </Badge>
  );
}
