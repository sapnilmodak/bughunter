'use client';

import { RadialGauge, RadialSegment } from './RadialGauge';
import { cn } from '@/lib/utils';

interface DonutChartProps {
  segments: RadialSegment[];
  centerValue: string | number;
  centerLabel?: string;
  size?: number;
  thickness?: number;
  /** Show the label/value legend beside the ring. */
  legend?: boolean;
  className?: string;
}

/**
 * A donut ring plus an optional legend list — the compact sibling of the hero
 * RadialGauge for severity/status breakdowns inside a panel.
 */
export function DonutChart({
  segments,
  centerValue,
  centerLabel,
  size = 180,
  thickness = 16,
  legend = true,
  className,
}: DonutChartProps) {
  const total = segments.reduce((sum, s) => sum + Math.max(0, s.value), 0);

  return (
    <div className={cn('console-donut', className)}>
      <RadialGauge
        segments={segments}
        centerValue={centerValue}
        centerLabel={centerLabel}
        size={size}
        thickness={thickness}
      />
      {legend && (
        <ul className="console-donut-legend">
          {segments.map((segment) => {
            const pct = total ? Math.round((segment.value / total) * 100) : 0;
            return (
              <li key={segment.label} className="console-donut-legend-row">
                <span className="console-donut-dot" style={{ background: segment.color }} />
                <span className="console-donut-legend-label">{segment.label}</span>
                <span className="console-donut-legend-value">{segment.value}</span>
                <span className="console-donut-legend-pct">{pct}%</span>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
