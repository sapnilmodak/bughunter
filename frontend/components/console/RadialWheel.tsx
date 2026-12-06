'use client';

import { useId, useState } from 'react';

export interface WheelSegment {
  id: string;
  label: string;
  value: number;
  color: string;
  /** Optional second line in the callout. */
  sub?: string;
}

interface RadialWheelProps {
  segments: WheelSegment[];
  centerValue: string | number;
  centerLabel: string;
  centerSub?: string;
  height?: number;
  className?: string;
  onSegmentClick?: (segment: WheelSegment) => void;
  /** Shown instead of the wheel when every value is 0. */
  emptyLabel?: string;
}

const TAU = Math.PI * 2;

/** Annular sector path between radii r0 and r1, from angle a0 to a1 (radians, 0 = top, clockwise). */
function sector(cx: number, cy: number, r0: number, r1: number, a0: number, a1: number): string {
  if (a1 - a0 > TAU - 0.002) a1 = a0 + TAU - 0.002; // a single full-circle segment would otherwise start and end on the same point and draw nothing
  const p = (r: number, a: number) => [cx + r * Math.sin(a), cy - r * Math.cos(a)];
  const [x0, y0] = p(r1, a0);
  const [x1, y1] = p(r1, a1);
  const [x2, y2] = p(r0, a1);
  const [x3, y3] = p(r0, a0);
  const large = a1 - a0 > Math.PI ? 1 : 0;
  return `M ${x0} ${y0} A ${r1} ${r1} 0 ${large} 1 ${x1} ${y1} L ${x2} ${y2} A ${r0} ${r0} 0 ${large} 0 ${x3} ${y3} Z`;
}

/**
 * Sector wheel (like the "data in motion" dashboards): a segmented ring whose arc length is each value's real
 * share, a fine tick ring around it, a glowing centre readout, and a callout per segment. A hover/focus on a
 * segment brightens it and shows its value in the centre.
 */
export function RadialWheel({ segments, centerValue, centerLabel, centerSub, height = 360, className, onSegmentClick, emptyLabel = 'No data yet' }: RadialWheelProps) {
  const gid = useId().replace(/:/g, '');
  const [hot, setHot] = useState<string | null>(null);
  const width = 470;
  const cx = width / 2;
  const cy = height / 2;
  const R = Math.min(height * 0.32, 116);
  const r0 = R * 0.62;
  const total = segments.reduce((a, s) => a + Math.max(0, s.value), 0);
  if (total <= 0) {
    return <p className="console-empty-line">{emptyLabel}</p>;
  }
  const gap = segments.filter((s) => s.value > 0).length > 1 ? 0.025 : 0;
  let acc = 0;
  const arcs = segments.filter((s) => s.value > 0).map((s) => {
    const a0 = (acc / total) * TAU + gap / 2;
    acc += s.value;
    const a1 = (acc / total) * TAU - gap / 2;
    return { s, a0, a1, mid: (a0 + a1) / 2 };
  });
  const ticks = Array.from({ length: 120 }, (_, i) => i);
  const active = arcs.find((a) => a.s.id === hot);

  return (
    <svg viewBox={`0 0 ${width} ${height}`} width="100%" className={className} style={{ display: 'block' }} role="group" aria-label={`${centerLabel} breakdown`}>
      <defs>
        <radialGradient id={`${gid}-g`} cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="var(--accent)" stopOpacity="0.16" />
          <stop offset="100%" stopColor="var(--accent)" stopOpacity="0" />
        </radialGradient>
      </defs>
      <circle cx={cx} cy={cy} r={R * 1.55} fill={`url(#${gid}-g)`} />
      {ticks.map((i) => {
        const a = (i / ticks.length) * TAU;
        const long = i % 10 === 0;
        const rA = R * 1.14;
        const rB = R * (long ? 1.24 : 1.19);
        return <line key={i} x1={cx + Math.sin(a) * rA} y1={cy - Math.cos(a) * rA} x2={cx + Math.sin(a) * rB} y2={cy - Math.cos(a) * rB} stroke="var(--accent)" strokeOpacity={long ? 0.55 : 0.2} strokeWidth={long ? 1.3 : 1} />;
      })}
      <circle cx={cx} cy={cy} r={R * 1.08} fill="none" stroke="var(--border-strong)" strokeWidth={1} />
      {arcs.map(({ s, a0, a1, mid }) => {
        const isHot = hot === s.id;
        const pct = Math.round((s.value / total) * 100);
        const lx = cx + Math.sin(mid) * R * 1.25;
        const ly = cy - Math.cos(mid) * R * 1.25;
        const right = Math.sin(mid) >= 0;
        return (
          <g key={s.id} onMouseEnter={() => setHot(s.id)} onMouseLeave={() => setHot(null)} onFocus={() => setHot(s.id)} onBlur={() => setHot(null)}
            onClick={onSegmentClick ? () => onSegmentClick(s) : undefined} className={onSegmentClick ? 'cc-node cc-node-click' : 'cc-node'}
            role={onSegmentClick ? 'button' : undefined} tabIndex={onSegmentClick ? 0 : undefined} aria-label={`${s.label}: ${s.value} (${pct}%)`}
            onKeyDown={onSegmentClick ? (e) => { if (e.key === 'Enter' || e.key === ' ') onSegmentClick(s); } : undefined}>
            <path d={sector(cx, cy, r0, R * (isHot ? 1.06 : 1), a0, a1)} fill={s.color} fillOpacity={isHot ? 0.95 : 0.72} stroke={s.color} strokeWidth={1} />
            <line x1={cx + Math.sin(mid) * R * 1.08} y1={cy - Math.cos(mid) * R * 1.08} x2={lx} y2={ly} stroke={s.color} strokeOpacity={0.7} strokeWidth={1} />
            <text x={lx + (right ? 8 : -8)} y={ly - 3} textAnchor={right ? 'start' : 'end'} fontSize={18} fontWeight={700} fill="var(--text)">{s.value}</text>
            <text x={lx + (right ? 8 : -8)} y={ly + 13} textAnchor={right ? 'start' : 'end'} fontSize={11.5} fill="var(--text-2)">{s.label} · {pct}%</text>
            {s.sub && <text x={lx + (right ? 8 : -8)} y={ly + 27} textAnchor={right ? 'start' : 'end'} fontSize={10.5} fill="var(--muted)">{s.sub}</text>}
          </g>
        );
      })}
      <circle cx={cx} cy={cy} r={r0 - 6} fill="var(--bg)" stroke="var(--accent)" strokeOpacity={0.55} strokeWidth={1.2} />
      <circle cx={cx} cy={cy} r={r0 - 16} fill="none" stroke="var(--accent)" strokeOpacity={0.18} strokeDasharray="2 6" />
      <text x={cx} y={cy + 2} textAnchor="middle" fontSize={active ? 30 : 34} fontWeight={700} fill="var(--text)">{active ? active.s.value : centerValue}</text>
      <text x={cx} y={cy + 22} textAnchor="middle" fontSize={12} fill="var(--text-2)">{active ? active.s.label : centerLabel}</text>
      {!active && centerSub && <text x={cx} y={cy + 38} textAnchor="middle" fontSize={10.5} fill="var(--muted)">{centerSub}</text>}
    </svg>
  );
}
