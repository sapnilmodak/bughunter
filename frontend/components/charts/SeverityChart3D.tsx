'use client';

import { useMemo } from 'react';

interface SeverityData {
  severity: string;
  count: number;
  color: string;
}

interface SeverityChart3DProps {
  data: SeverityData[];
}

const SIZE = 220;
const STROKE = 28;
const RADIUS = (SIZE - STROKE) / 2;
const CIRCUMFERENCE = 2 * Math.PI * RADIUS;

/** Flat SVG donut chart — replaces the old Three.js extruded pie (hard to read proportions in 3D, and lost its GPU context on some devices). */
export function SeverityChart3D({ data }: SeverityChart3DProps) {
  const total = data.reduce((sum, d) => sum + d.count, 0);

  const segments = useMemo(() => {
    if (total <= 0) return [];
    let offset = 0;
    return data
      .filter((d) => d.count > 0)
      .map((d) => {
        const fraction = d.count / total;
        const length = fraction * CIRCUMFERENCE;
        const segment = { ...d, fraction, dashArray: `${length} ${CIRCUMFERENCE - length}`, dashOffset: -offset };
        offset += length;
        return segment;
      });
  }, [data, total]);

  if (total <= 0) {
    return (
      <div className="flex h-full min-h-[280px] items-center justify-center text-center text-sm text-text-secondary">
        No severity data yet.
      </div>
    );
  }

  return (
    <div className="flex h-full flex-col items-center justify-center gap-6 sm:flex-row">
      <svg width={SIZE} height={SIZE} viewBox={`0 0 ${SIZE} ${SIZE}`} className="-rotate-90">
        <circle cx={SIZE / 2} cy={SIZE / 2} r={RADIUS} fill="none" stroke="var(--glass-border)" strokeWidth={STROKE} />
        {segments.map((segment) => (
          <circle
            key={segment.severity}
            cx={SIZE / 2}
            cy={SIZE / 2}
            r={RADIUS}
            fill="none"
            stroke={segment.color}
            strokeWidth={STROKE}
            strokeDasharray={segment.dashArray}
            strokeDashoffset={segment.dashOffset}
          />
        ))}
        <text
          x={SIZE / 2}
          y={SIZE / 2}
          textAnchor="middle"
          dominantBaseline="central"
          className="rotate-90 fill-text-primary text-2xl font-semibold"
          style={{ transformOrigin: 'center', transform: 'rotate(90deg)' }}
        >
          {total}
        </text>
      </svg>
      <div className="space-y-2">
        {data.map((item) => (
          <div key={item.severity} className="flex items-center gap-2 text-sm">
            <span className="h-2.5 w-2.5 shrink-0 rounded-full" style={{ backgroundColor: item.color }} aria-hidden />
            <span className="text-text-secondary">{item.severity}</span>
            <span className="ml-auto font-medium text-text-primary">{item.count}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
