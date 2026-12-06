'use client';

import { NetworkGraph3D } from '@/components/visualizations/NetworkGraph3D';
import type { AttackGraph } from '@/lib/api/workbench';
import { useRouter } from 'next/navigation';
import { SEVERITY_HEX } from '@/lib/theme/severity';

const SEVERITY_COLORS = SEVERITY_HEX;

export function AttackGraph3DView({
  graph,
  scanId,
  selectedFindingIndex,
}: {
  graph: AttackGraph;
  scanId: string;
  selectedFindingIndex: number;
}) {
  const router = useRouter();

  const nodes = graph.nodes.map((n) => ({
    id: n.id,
    label: `#${n.finding_index} ${n.label}`.slice(0, 48),
    color: SEVERITY_COLORS[n.severity] || SEVERITY_COLORS.medium,
    type: 'finding' as const,
    size: n.finding_index === selectedFindingIndex ? 1.35 : 1,
  }));

  const edges = graph.edges.map((e) => ({
    from: e.from,
    to: e.to,
    color: e.kind === 'shared_endpoint' ? '#00E5FF' : '#666666',
    weight: 1,
  }));

  return (
    <div className="h-[420px] rounded-lg overflow-hidden">
      <NetworkGraph3D
        nodes={nodes}
        edges={edges}
        height={420}
        onNodeClick={(node) => {
          const gn = graph.nodes.find((x) => x.id === node.id);
          if (gn) {
            router.push(`/findings/${scanId}/${gn.finding_index}`);
          }
        }}
      />
    </div>
  );
}
