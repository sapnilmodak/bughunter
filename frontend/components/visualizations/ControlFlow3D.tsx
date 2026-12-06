'use client';

import '@/components/features/analysis-kit/analysis.css';
import { useEffect, useMemo, useRef, useState } from 'react';
import { Search } from 'lucide-react';
import type { ControlFlowGraph } from '@/types/binary-analysis';
import { computeCfgNodePositions } from '@/lib/utils/cfgLayout';
import { ZoomControls } from '@/components/features/analysis-kit';

interface ControlFlow3DProps {
  cfg: ControlFlowGraph;
  onNodeClick?: (nodeId: string) => void;
  height?: number | string;
  width?: number | string;
}

const EDGE_COLORS: Record<string, string> = {
  call: 'var(--accent)',
  jump: 'var(--blue)',
  return: 'var(--amber)',
};

const X_SPACING = 170;
const Y_SPACING = 70;
const NODE_R_FUNCTION = 22;
const NODE_R_BLOCK = 14;

function formatAddr(addr: number): string {
  try {
    return `0x${addr.toString(16)}`;
  } catch {
    return String(addr);
  }
}

/**
 * Flat SVG control-flow graph in a bordered canvas panel (toolbar: search + zoom, footer: legend).
 * Layout comes from the same layered BFS (computeCfgNodePositions); graph logic is unchanged.
 */
export function ControlFlow3D({ cfg, onNodeClick, height = 600, width = '100%' }: ControlFlow3DProps) {
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const [zoom, setZoom] = useState(1);
  const [query, setQuery] = useState('');

  const positions = useMemo(() => computeCfgNodePositions(cfg), [cfg]);

  const { points, minX, maxX, minY, maxY } = useMemo(() => {
    const pts: Record<string, { x: number; y: number }> = {};
    let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
    for (const node of cfg.nodes) {
      const p = positions[node.id];
      if (!p) continue;
      const x = p[0] * X_SPACING;
      const y = p[1] * Y_SPACING;
      pts[node.id] = { x, y };
      minX = Math.min(minX, x);
      maxX = Math.max(maxX, x);
      minY = Math.min(minY, y);
      maxY = Math.max(maxY, y);
    }
    if (!Number.isFinite(minX)) {
      minX = 0; maxX = 0; minY = 0; maxY = 0;
    }
    return { points: pts, minX, maxX, minY, maxY };
  }, [cfg.nodes, positions]);

  const matches = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return null;
    const set = new Set<string>();
    for (const n of cfg.nodes) {
      if ((n.label || '').toLowerCase().includes(q) || formatAddr(n.address).includes(q)) set.add(n.id);
    }
    return set;
  }, [cfg.nodes, query]);

  const pad = 60;
  const viewW = Math.max(maxX - minX + pad * 2, 200);
  const viewH = Math.max(maxY - minY + pad * 2, 200);
  const offsetX = -minX + pad;
  const offsetY = -minY + pad;

  const canvasRef = useRef<HTMLDivElement | null>(null);
  const fitZoom = () => {
    const el = canvasRef.current;
    if (!el || !el.clientWidth || !el.clientHeight) return 1;
    return Math.max(0.3, Math.min(1, +Math.min(el.clientWidth / viewW, el.clientHeight / viewH).toFixed(2)));
  };
  useEffect(() => {
    // Fit the whole graph into the panel on first layout (and when a new graph arrives).
    setZoom(fitZoom());
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [cfg.nodes.length, viewW, viewH]);

  const heightStyle = typeof height === 'number' ? `${height}px` : height;
  const widthStyle = typeof width === 'number' ? `${width}px` : width;

  if (cfg.nodes.length === 0) {
    return (
      <div className="an-canvas-panel" style={{ width: widthStyle, height: heightStyle }}>
        <div className="tz-empty">
          <h3>No control flow data</h3>
        </div>
      </div>
    );
  }

  const functionCount = cfg.nodes.filter((n) => n.type === 'function').length;

  return (
    <div className="an-canvas-panel" style={{ width: widthStyle, height: heightStyle }}>
      <div className="an-toolbar">
        <label className="tz-search" style={{ maxWidth: 280, minWidth: 160 }}>
          <Search aria-hidden />
          <input type="search" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Find function or address" aria-label="Find node" />
        </label>
        {matches && <span className="tz-tag" data-tone={matches.size ? 'accent' : 'amber'}>{matches.size} match{matches.size === 1 ? '' : 'es'}</span>}
        <span className="grow" />
        <span className="tz-muted" style={{ fontSize: 12 }}>
          {cfg.nodes.length.toLocaleString()} nodes / {cfg.edges.length.toLocaleString()} edges
        </span>
        <ZoomControls
          onIn={() => setZoom((z) => Math.min(3, +(z + 0.2).toFixed(2)))}
          onOut={() => setZoom((z) => Math.max(0.3, +(z - 0.2).toFixed(2)))}
          onReset={() => setZoom(fitZoom())}
          label={`${Math.round(zoom * 100)}%`}
        />
      </div>
      <div className="an-canvas" ref={canvasRef} style={{ minHeight: 0 }}>
        <svg width={viewW * zoom} height={viewH * zoom} viewBox={`0 0 ${viewW} ${viewH}`} className="block">
          {cfg.edges.map((edge, edgeIdx) => {
            const a = points[edge.from];
            const b = points[edge.to];
            if (!a || !b) return null;
            const color = EDGE_COLORS[edge.type] ?? 'rgb(var(--c-muted))';
            const x1 = a.x + offsetX, y1 = a.y + offsetY;
            const x2 = b.x + offsetX, y2 = b.y + offsetY;
            const midX = (x1 + x2) / 2;
            const dim = matches && !(matches.has(edge.from) || matches.has(edge.to));
            return (
              <path
                key={`${edge.from}-${edge.to}-${edge.type}-${edgeIdx}`}
                d={`M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`}
                stroke={color}
                strokeWidth={1.5}
                fill="none"
                opacity={dim ? 0.12 : 0.7}
              />
            );
          })}

          {cfg.nodes.map((node) => {
            const p = points[node.id];
            if (!p) return null;
            const isFunction = node.type === 'function';
            const r = isFunction ? NODE_R_FUNCTION : NODE_R_BLOCK;
            const cx = p.x + offsetX, cy = p.y + offsetY;
            const isHovered = hoveredId === node.id;
            const hit = matches?.has(node.id);
            const dim = matches && !hit;
            const fill = isFunction ? 'var(--accent)' : 'var(--blue)';
            return (
              <g
                key={node.id}
                transform={`translate(${cx}, ${cy})`}
                className="cursor-pointer"
                opacity={dim ? 0.25 : 1}
                onClick={() => onNodeClick?.(node.id)}
                onMouseEnter={() => setHoveredId(node.id)}
                onMouseLeave={() => setHoveredId((h) => (h === node.id ? null : h))}
              >
                <title>{`${node.label || (isFunction ? 'function' : 'block')} ${formatAddr(node.address)}`}</title>
                {hit && <circle r={r + 6} fill="none" stroke="var(--accent)" strokeWidth={2} strokeDasharray="3 3" />}
                <circle
                  r={isHovered ? r * 1.15 : r}
                  fill={fill}
                  fillOpacity={isHovered ? 0.9 : 0.62}
                  stroke={fill}
                  strokeWidth={1.5}
                />
                {isHovered ? (
                  <foreignObject x={-90} y={-r - 46} width={180} height={40}>
                    <div className="an-node-tip">
                      <div className="t">{node.label || (isFunction ? 'function' : 'block')}</div>
                      <div className="s">{formatAddr(node.address)}</div>
                    </div>
                  </foreignObject>
                ) : null}
              </g>
            );
          })}
        </svg>
      </div>
      <div className="an-legend">
        <span><i className="dot" style={{ background: 'var(--accent)' }} /> Function ({functionCount})</span>
        <span><i className="dot" style={{ background: 'var(--blue)' }} /> Basic block ({cfg.nodes.length - functionCount})</span>
        <span className="sp" />
        <span><i style={{ background: EDGE_COLORS.call }} /> call</span>
        <span><i style={{ background: EDGE_COLORS.jump }} /> jump</span>
        <span><i style={{ background: EDGE_COLORS.return }} /> return</span>
      </div>
    </div>
  );
}
