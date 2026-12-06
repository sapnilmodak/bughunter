'use client';

import { NetworkGraph3D } from '@/components/visualizations/NetworkGraph3D';
import { Finding, FindingDetail } from '@/types';
import { SEVERITY_HEX } from '@/lib/theme/severity';

interface RelatedFindingsGraphProps {
  findings: (Finding | FindingDetail)[];
  selectedFinding?: Finding | FindingDetail;
  onFindingClick?: (finding: Finding | FindingDetail) => void;
}

export function RelatedFindingsGraph({
  findings,
  selectedFinding,
  onFindingClick,
}: RelatedFindingsGraphProps) {
  const nodes = findings.map((finding) => ({
    id: `${finding.scan_id}-${finding.finding_index}`,
    label: finding.vulnerability,
    color: SEVERITY_HEX[finding.severity] ?? SEVERITY_HEX.low,
  }));

  // Create edges based on related findings (same vulnerability type or endpoint)
  const edges: Array<{ from: string; to: string }> = [];
  findings.forEach((finding1, i) => {
    findings.slice(i + 1).forEach((finding2) => {
      if (
        finding1.vulnerability === finding2.vulnerability ||
        finding1.endpoint === finding2.endpoint
      ) {
        edges.push({
          from: `${finding1.scan_id}-${finding1.finding_index}`,
          to: `${finding2.scan_id}-${finding2.finding_index}`,
        });
      }
    });
  });

  return (
    <div className="h-96">
      <NetworkGraph3D
        nodes={nodes}
        edges={edges}
        onNodeClick={(node) => {
          const finding = findings.find(
            (f) => `${f.scan_id}-${f.finding_index}` === node.id
          );
          if (finding) {
            onFindingClick?.(finding);
          }
        }}
        height={384}
      />
    </div>
  );
}

