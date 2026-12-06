'use client';

import { cn } from '@/lib/utils';

export interface BarRow {
  label: string;
  value: number;
  color?: string;
  /** Optional right-aligned caption instead of the raw value. */
  caption?: string;
}

interface BarMeterProps {
  rows: BarRow[];
  /** Fixed denominator; defaults to the largest row value. */
  max?: number;
  className?: string;
  emptyLabel?: string;
}

/**
 * Horizontal bar list — ranked endpoints, severity counts, source buckets.
 * Each bar is normalized to `max` (or the row maximum) and animates its width.
 */
export function BarMeter({ rows, max, className, emptyLabel = 'No data yet.' }: BarMeterProps) {
  if (!rows || rows.length === 0) {
    return <p className="console-empty-line">{emptyLabel}</p>;
  }
  const denom = max ?? Math.max(...rows.map((r) => r.value), 1);

  return (
    <div className={cn('console-barmeter', className)}>
      {rows.map((row, i) => {
        const pct = Math.max(2, Math.min(100, (row.value / denom) * 100));
        const color = row.color || 'var(--accent)';
        return (
          <div key={`${row.label}-${i}`} className="console-barmeter-row">
            <div className="console-barmeter-top">
              <span className="console-barmeter-label" title={row.label}>
                {row.label}
              </span>
              <span className="console-barmeter-value">{row.caption ?? row.value}</span>
            </div>
            <div className="console-barmeter-track">
              <div
                className="console-barmeter-fill"
                style={{ width: `${pct}%`, background: color }}
              />
            </div>
          </div>
        );
      })}
    </div>
  );
}
