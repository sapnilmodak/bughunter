'use client';

import type { SurfaceGroup } from '@/lib/saas-intake/insights';

const W = 680;
const H = 380;
const CX = W / 2;
const CY = H / 2;
const RX = 255;
const RY = 135;
const NODE_W = 132;
const NODE_H = 46;

const clip = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

/**
 * Hub-and-spoke map of everything the intake puts in scope. Built purely from
 * the form (no guessing): node size is a count, a dashed outline means "none
 * declared yet", and a red outline marks sensitive data classifications.
 */
export function AttackSurfaceMap({ name, groups }: { name: string; groups: SurfaceGroup[] }) {
  const total = groups.reduce((n, g) => n + g.count, 0);
  const nodes = groups.map((g, i) => {
    const angle = (i / groups.length) * Math.PI * 2 - Math.PI / 2;
    return { g, x: CX + Math.cos(angle) * RX, y: CY + Math.sin(angle) * RY };
  });

  return (
    <svg
      viewBox={`0 0 ${W} ${H}`}
      role="img"
      aria-label={`Attack surface of ${name || 'this intake'}: ${total} declared assets. ${groups.map((g) => `${g.label} ${g.count}`).join(', ')}.`}
      className="w-full"
    >
      {nodes.map(({ g, x, y }) => (
        <line key={`e-${g.id}`} x1={CX} y1={CY} x2={x} y2={y} stroke={g.count ? 'var(--accent)' : 'var(--border)'} strokeWidth={g.count ? 1.25 : 1} strokeDasharray={g.count ? undefined : '3 4'} opacity={g.count ? 0.55 : 0.8} />
      ))}

      <circle cx={CX} cy={CY} r={46} fill="var(--surface, transparent)" stroke="var(--accent)" strokeWidth="2" />
      <text x={CX} y={CY - 2} textAnchor="middle" fontSize="12" fontWeight="600" fill="var(--text)">{clip(name || 'Intake', 14)}</text>
      <text x={CX} y={CY + 14} textAnchor="middle" fontSize="10" fill="var(--muted)">{total} assets</text>

      {nodes.map(({ g, x, y }) => {
        const stroke = g.sensitive ? 'var(--red)' : g.count ? 'var(--accent)' : 'var(--border)';
        return (
          <g key={g.id} transform={`translate(${x - NODE_W / 2}, ${y - NODE_H / 2})`}>
            <title>{`${g.label}: ${g.count}${g.samples.length ? ` (${g.samples.join(', ')})` : ''}${g.sensitive ? ' · sensitive data' : ''}`}</title>
            <rect width={NODE_W} height={NODE_H} rx="8" fill="var(--surface, transparent)" stroke={stroke} strokeWidth={g.count ? 1.5 : 1} strokeDasharray={g.count ? undefined : '4 4'} />
            <text x="10" y="18" fontSize="11" fontWeight="600" fill={g.count ? 'var(--text)' : 'var(--muted)'}>{g.label}</text>
            <text x={NODE_W - 10} y="18" textAnchor="end" fontSize="13" fontWeight="700" fill={g.sensitive ? 'var(--red)' : g.count ? 'var(--accent)' : 'var(--muted)'}>{g.count}</text>
            <text x="10" y="35" fontSize="9" fill="var(--muted)">{g.count ? clip(g.samples.join(', '), 24) : 'none declared'}</text>
          </g>
        );
      })}
    </svg>
  );
}
