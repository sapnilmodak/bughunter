'use client';

import { LucideIcon } from 'lucide-react';
import { ReactNode } from 'react';
import { cn } from '@/lib/utils';
import { Sparkline } from './Sparkline';

type Tone = 'accent' | 'green' | 'red' | 'amber' | 'blue' | 'violet' | 'neutral';

const TONE_VAR: Record<Tone, string> = {
  accent: 'var(--accent)',
  green: 'var(--green)',
  red: 'var(--red)',
  amber: 'var(--amber)',
  blue: 'var(--blue)',
  violet: 'var(--violet)',
  neutral: 'var(--muted)',
};

interface StatTileProps {
  label: string;
  value: ReactNode;
  icon?: LucideIcon;
  tone?: Tone;
  hint?: string;
  /** Small delta chip, e.g. "+12%". */
  delta?: string;
  deltaDirection?: 'up' | 'down' | 'flat';
  spark?: number[];
  className?: string;
  onClick?: () => void;
}

/**
 * KPI tile used across the console: an accent rail, label + big value, an
 * optional icon, a delta chip, and an optional sparkline. Theme-token colored
 * so a row of tiles reads as one system.
 */
export function StatTile({
  label,
  value,
  icon: Icon,
  tone = 'accent',
  hint,
  delta,
  deltaDirection = 'flat',
  spark,
  className,
  onClick,
}: StatTileProps) {
  const color = TONE_VAR[tone];
  const deltaColor =
    deltaDirection === 'up' ? 'var(--green)' : deltaDirection === 'down' ? 'var(--red)' : 'var(--muted)';
  const Tag = onClick ? 'button' : 'div';

  return (
    <Tag
      onClick={onClick}
      className={cn('console-tile', onClick && 'console-tile-btn', className)}
      style={{ ['--tile-accent' as string]: color }}
    >
      <span className="console-tile-rail" aria-hidden />
      <div className="console-tile-head">
        <span className="console-tile-label">{label}</span>
        {Icon && <Icon className="console-tile-icon" style={{ color }} aria-hidden />}
      </div>
      <div className="console-tile-value" style={{ color }}>
        {value}
      </div>
      <div className="console-tile-foot">
        {delta ? (
          <span className="console-tile-delta" style={{ color: deltaColor }}>
            {deltaDirection === 'up' ? '▲' : deltaDirection === 'down' ? '▼' : '•'} {delta}
          </span>
        ) : hint ? (
          <span className="console-tile-hint">{hint}</span>
        ) : (
          <span className="console-tile-hint" />
        )}
        {spark && spark.length > 1 ? (
          <Sparkline data={spark} stroke={color} width={88} height={26} />
        ) : null}
      </div>
    </Tag>
  );
}
