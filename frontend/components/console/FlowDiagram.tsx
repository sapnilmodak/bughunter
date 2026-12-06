'use client';

import { useId } from 'react';

export interface FlowNode {
  id: string;
  label: string;
  value: string | number;
  color?: string;
  /** Secondary line under the label (for example "3 sources"). */
  sub?: string;
}

interface FlowDiagramProps {
  /** Sources on the left (inputs funneling into the core). */
  left: FlowNode[];
  /** The hub in the middle. */
  coreLabel: string;
  coreValue: string | number;
  coreSub?: string;
  /** Destinations on the right (outputs flowing out of the core). */
  right: FlowNode[];
  height?: number;
  className?: string;
  /** Makes nodes and the hub clickable (drill-down). */
  onNodeClick?: (side: 'left' | 'right' | 'core', node: FlowNode | null) => void;
  /** Small caption above each column. */
  leftTitle?: string;
  rightTitle?: string;
}

const toNum = (v: string | number) => {
  const n = typeof v === 'number' ? v : parseFloat(String(v).replace(/[^0-9.]/g, ''));
  return Number.isFinite(n) && n > 0 ? n : 0;
};

/**
 * The command-center "river" diagram: weighted input streams curve into a central ring hub and fan back
 * out to outputs. Ribbon width is the node's share of its column (never a fixed decoration), a light
 * dashed stroke runs along each ribbon to show direction, and nodes can be clickable for drill-down.
 * Pure inline SVG, responsive through the viewBox.
 */
export function FlowDiagram({ left, coreLabel, coreValue, coreSub, right, height = 360, className, onNodeClick, leftTitle, rightTitle }: FlowDiagramProps) {
  const gid = useId().replace(/:/g, '');
  const width = 1000;
  const cx = width / 2;
  const cy = height / 2;
  const coreR = Math.min(92, height * 0.27);
  const leftX = 190;
  const rightX = width - 190;

  const slot = (count: number, index: number) => {
    const top = height * 0.14;
    const usable = height * 0.72;
    return count <= 1 ? cy : top + (usable / (count - 1)) * index;
  };
  const sum = (ns: FlowNode[]) => ns.reduce((a, n) => a + toNum(n.value), 0) || 1;
  const lSum = sum(left);
  const rSum = sum(right);
  const widthOf = (n: FlowNode, total: number) => Math.min(height * 0.16, 3 + (toNum(n.value) / total) * (height * 0.3));

  const ribbon = (x1: number, y1: number, x2: number, y2: number, w: number) => {
    const mx = (x1 + x2) / 2;
    const h = w / 2;
    return `M ${x1} ${y1 - h} C ${mx} ${y1 - h}, ${mx} ${y2 - h}, ${x2} ${y2 - h} L ${x2} ${y2 + h} C ${mx} ${y2 + h}, ${mx} ${y1 + h}, ${x1} ${y1 + h} Z`;
  };
  const centreLine = (x1: number, y1: number, x2: number, y2: number) => {
    const mx = (x1 + x2) / 2;
    return `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`;
  };

  // Ring of particles + ticks around the hub (deterministic: no layout shift between renders).
  const ticks = Array.from({ length: 72 }, (_, i) => i);
  const dots = Array.from({ length: 46 }, (_, i) => {
    const a = (i / 46) * Math.PI * 2;
    const u = (((Math.sin(i * 12.9898) * 43758.5453) % 1) + 1) % 1;
    const r = coreR * (0.74 + 0.2 * u);   // particles live on an outer annulus so the centre text stays clean
    return { x: cx + Math.cos(a) * r, y: cy + Math.sin(a) * r, o: 0.25 + ((i * 37) % 10) / 16 };
  });
  const click = (side: 'left' | 'right' | 'core', node: FlowNode | null) => (onNodeClick ? () => onNodeClick(side, node) : undefined);
  const cls = onNodeClick ? 'cc-node cc-node-click' : 'cc-node';

  const renderSide = (side: 'left' | 'right', nodes: FlowNode[], total: number) =>
    nodes.map((node, i) => {
      const y = slot(nodes.length, i);
      const w = widthOf(node, total);
      const color = node.color || (side === 'left' ? 'var(--accent)' : 'var(--green)');
      const x = side === 'left' ? leftX : rightX;
      const [x1, y1, x2, y2] = side === 'left' ? [x, y, cx - coreR + 4, cy] : [cx + coreR - 4, cy, x, y];
      const gradId = `${gid}-${side}-${i}`;
      return (
        <g key={`${side}-${node.id}`}>
          <defs>
            <linearGradient id={gradId} x1="0" x2="1" y1="0" y2="0">
              <stop offset="0%" stopColor={side === 'left' ? color : 'var(--accent)'} stopOpacity={side === 'left' ? 0.55 : 0.18} />
              <stop offset="100%" stopColor={side === 'left' ? 'var(--accent)' : color} stopOpacity={side === 'left' ? 0.16 : 0.55} />
            </linearGradient>
          </defs>
          <path d={ribbon(x1, y1, x2, y2, w)} fill={`url(#${gradId})`} />
          <path d={centreLine(x1, y1, x2, y2)} className="cc-flow" stroke={color} strokeWidth={1.4} fill="none" strokeDasharray="5 13" opacity={0.85} />
          <g className={cls} onClick={click(side, node)} role={onNodeClick ? 'button' : undefined} tabIndex={onNodeClick ? 0 : undefined}
            onKeyDown={onNodeClick ? (e) => { if (e.key === 'Enter' || e.key === ' ') onNodeClick(side, node); } : undefined} aria-label={`${node.label}: ${node.value}`}>
            <circle cx={x} cy={y} r={11} fill="var(--surface)" stroke={color} strokeWidth={2} />
            <circle cx={x} cy={y} r={4} fill={color} />
            <text x={side === 'left' ? x - 20 : x + 20} y={y - 2} textAnchor={side === 'left' ? 'end' : 'start'} fontSize={22} fontWeight={700} fill="var(--text)">
              {node.value}
            </text>
            <text x={side === 'left' ? x - 20 : x + 20} y={y + 15} textAnchor={side === 'left' ? 'end' : 'start'} fontSize={12} fill="var(--text-2)">
              {node.label}
            </text>
            {node.sub && (
              <text x={side === 'left' ? x - 20 : x + 20} y={y + 29} textAnchor={side === 'left' ? 'end' : 'start'} fontSize={10.5} fill="var(--muted)">
                {node.sub}
              </text>
            )}
          </g>
        </g>
      );
    });

  return (
    <svg viewBox={`0 0 ${width} ${height}`} className={className} width="100%" style={{ display: 'block' }} role="group" aria-label={`${coreLabel} flow`}>
      <defs>
        <radialGradient id={`${gid}-core`} cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="var(--accent)" stopOpacity="0.26" />
          <stop offset="60%" stopColor="var(--accent)" stopOpacity="0.08" />
          <stop offset="100%" stopColor="var(--accent)" stopOpacity="0" />
        </radialGradient>
      </defs>

      {leftTitle && <text x={leftX - 20} y={20} textAnchor="end" fontSize={10.5} letterSpacing={1.6} fill="var(--muted)">{leftTitle.toUpperCase()}</text>}
      {rightTitle && <text x={rightX + 20} y={20} textAnchor="start" fontSize={10.5} letterSpacing={1.6} fill="var(--muted)">{rightTitle.toUpperCase()}</text>}

      {renderSide('left', left, lSum)}
      {renderSide('right', right, rSum)}

      {/* hub: glow, tick ring, orbit rings, particles, disc */}
      <g className={cls} onClick={click('core', null)} role={onNodeClick ? 'button' : undefined} tabIndex={onNodeClick ? 0 : undefined}
        onKeyDown={onNodeClick ? (e) => { if (e.key === 'Enter' || e.key === ' ') onNodeClick('core', null); } : undefined} aria-label={`${coreLabel}: ${coreValue}`}>
        <circle cx={cx} cy={cy} r={coreR * 1.9} fill={`url(#${gid}-core)`} />
        {ticks.map((i) => {
          const a = (i / ticks.length) * Math.PI * 2;
          const r1 = coreR * 1.32;
          const r2 = coreR * (i % 6 === 0 ? 1.46 : 1.4);
          return <line key={i} x1={cx + Math.cos(a) * r1} y1={cy + Math.sin(a) * r1} x2={cx + Math.cos(a) * r2} y2={cy + Math.sin(a) * r2} stroke="var(--accent)" strokeOpacity={i % 6 === 0 ? 0.7 : 0.28} strokeWidth={i % 6 === 0 ? 1.4 : 1} />;
        })}
        <circle cx={cx} cy={cy} r={coreR * 1.2} fill="none" stroke="var(--accent)" strokeOpacity={0.35} strokeWidth={1} />
        <circle cx={cx} cy={cy} r={coreR} fill="var(--bg)" stroke="var(--accent)" strokeOpacity={0.85} strokeWidth={1.6} />
        {dots.map((d, i) => <circle key={i} cx={d.x} cy={d.y} r={1.6} fill="var(--accent-strong)" opacity={d.o} />)}
        <text x={cx} y={cy + 2} textAnchor="middle" fontSize={coreR > 70 ? 38 : 30} fontWeight={700} fill="var(--text)">{coreValue}</text>
        <text x={cx} y={cy + 26} textAnchor="middle" fontSize={12} letterSpacing={0.4} fill="var(--text-2)">{coreLabel}</text>
        {coreSub && <text x={cx} y={cy + 43} textAnchor="middle" fontSize={10} fill="var(--muted)">{coreSub}</text>}
      </g>
    </svg>
  );
}
