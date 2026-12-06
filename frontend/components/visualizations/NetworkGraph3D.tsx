'use client';

import { useMemo, useState } from 'react';
import { Network } from 'lucide-react';

interface Node {
  id: string;
  label: string;
  color?: string;
  type?: 'core' | 'endpoint' | 'finding' | 'scan';
  size?: number;
}

interface Edge {
  from: string;
  to: string;
  color?: string;
  weight?: number;
}

interface NetworkGraph3DProps {
  nodes: Node[];
  edges: Edge[];
  onNodeClick?: (node: Node) => void;
  onNodeHover?: (node: Node | null) => void;
  height?: number;
  width?: number;
}

const TYPE_COLOR: Record<string, string> = {
  core: '#2dd4bf',
  endpoint: '#7df0de',
  finding: '#fb923c',
  scan: '#34d399',
};

const BASE_R = 14;

/** Flat SVG radial graph — replaces the old Three.js orbit-camera scene. Same deterministic layout (core node centered, others ringed around it), just projected to 2D. */
export function NetworkGraph3D({ nodes, edges, onNodeClick, onNodeHover, height = 420, width }: NetworkGraph3DProps) {
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const [selectedNode, setSelectedNode] = useState<Node | null>(null);

  const viewW = 640;
  const viewH = height;
  const cx = viewW / 2;
  const cy = viewH / 2;
  const ringRadius = Math.min(viewW, viewH) / 2 - 60;

  const positions = useMemo(() => {
    const pos: Record<string, { x: number; y: number }> = {};
    const coreNode = nodes.find((n) => n.type === 'core' || n.id === '1');
    const others = nodes.filter((n) => n.id !== coreNode?.id);
    if (coreNode) pos[coreNode.id] = { x: cx, y: cy };
    const total = others.length || 1;
    others.forEach((node, index) => {
      const angle = (index / total) * Math.PI * 2 - Math.PI / 2;
      const radius = ringRadius * (node.type === 'endpoint' ? 1 : 0.85);
      pos[node.id] = { x: cx + Math.cos(angle) * radius, y: cy + Math.sin(angle) * radius };
    });
    return pos;
  }, [nodes, cx, cy, ringRadius]);

  const nodeTypeCounts = useMemo(() => {
    const counts = { core: 0, endpoint: 0, finding: 0, scan: 0 };
    nodes.forEach((n) => {
      if (n.type && n.type in counts) counts[n.type as keyof typeof counts]++;
    });
    return counts;
  }, [nodes]);

  return (
    <div className="relative w-full rounded-lg border border-theme bg-glass-surface" style={{ width: width || '100%', height }}>
      <div className="absolute top-3 left-3 z-10 rounded-lg border border-theme bg-dark-navy/90 p-3">
        <div className="mb-2 text-[10px] font-semibold uppercase tracking-wide text-text-muted">Node types</div>
        <div className="space-y-1.5">
          {(['core', 'endpoint', 'finding', 'scan'] as const).map((type) => (
            <div key={type} className="flex items-center justify-between gap-4 text-xs">
              <div className="flex items-center gap-2">
                <span className="h-2 w-2 rounded-full" style={{ backgroundColor: TYPE_COLOR[type] }} />
                <span className="capitalize text-text-secondary">{type}</span>
              </div>
              <span className="font-medium text-text-primary">{nodeTypeCounts[type]}</span>
            </div>
          ))}
        </div>
      </div>

      <div className="absolute top-3 right-3 z-10 rounded-lg border border-theme bg-dark-navy/90 p-3 text-right">
        <div className="text-lg font-semibold text-text-primary">{nodes.length}</div>
        <div className="text-[10px] text-text-muted">nodes</div>
        <div className="mt-1.5 border-t border-theme pt-1.5 text-lg font-semibold text-text-primary">{edges.length}</div>
        <div className="text-[10px] text-text-muted">connections</div>
      </div>

      {nodes.length === 0 ? (
        <div className="flex h-full items-center justify-center text-center text-sm text-text-secondary">
          No graph data.
        </div>
      ) : (
        <svg viewBox={`0 0 ${viewW} ${viewH}`} className="h-full w-full">
          {edges.map((edge, index) => {
            const a = positions[edge.from];
            const b = positions[edge.to];
            if (!a || !b) return null;
            return (
              <line
                key={index}
                x1={a.x} y1={a.y} x2={b.x} y2={b.y}
                stroke={edge.color || 'var(--glass-border-hover)'}
                strokeWidth={edge.weight || 1}
                opacity={0.5}
              />
            );
          })}
          {nodes.map((node) => {
            const p = positions[node.id];
            if (!p) return null;
            const r = BASE_R * (node.size || (node.type === 'core' ? 1.6 : 1));
            const color = node.color || TYPE_COLOR[node.type || 'scan'];
            const isHovered = hoveredId === node.id;
            return (
              <g
                key={node.id}
                transform={`translate(${p.x}, ${p.y})`}
                className="cursor-pointer"
                onClick={() => {
                  setSelectedNode(node);
                  onNodeClick?.(node);
                }}
                onMouseEnter={() => {
                  setHoveredId(node.id);
                  onNodeHover?.(node);
                }}
                onMouseLeave={() => {
                  setHoveredId((h) => (h === node.id ? null : h));
                  onNodeHover?.(null);
                }}
              >
                <circle r={isHovered ? r * 1.15 : r} fill={color} fillOpacity={isHovered ? 1 : 0.85} />
                {isHovered ? (
                  <foreignObject x={-100} y={-(r + 42)} width={200} height={34}>
                    <div className="pointer-events-none truncate rounded-md border border-theme bg-dark-navy px-2 py-1 text-center text-[11px] text-text-primary shadow-lg">
                      {node.label}
                    </div>
                  </foreignObject>
                ) : null}
              </g>
            );
          })}
        </svg>
      )}

      {selectedNode ? (
        <div className="absolute bottom-3 left-1/2 z-10 w-full max-w-md -translate-x-1/2 rounded-lg border border-theme bg-dark-navy/95 p-3">
          <div className="flex items-start gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-accent/15">
              <Network className="h-4 w-4 text-accent" />
            </div>
            <div className="min-w-0 flex-1">
              <div className="truncate font-medium text-text-primary">{selectedNode.label}</div>
              {selectedNode.type ? <div className="text-xs capitalize text-text-secondary">{selectedNode.type} node</div> : null}
            </div>
            <button
              type="button"
              onClick={() => setSelectedNode(null)}
              className="shrink-0 text-text-muted hover:text-text-primary"
              aria-label="Close"
            >
              ×
            </button>
          </div>
        </div>
      ) : null}
    </div>
  );
}
