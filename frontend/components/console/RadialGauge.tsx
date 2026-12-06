'use client';

import { useId } from 'react';

export interface RadialSegment {
  label: string;
  value: number;
  color: string;
}

interface RadialGaugeProps {
  /** Segments drawn around the ring, proportional to value. */
  segments: RadialSegment[];
  /** Big number in the middle. */
  centerValue: string | number;
  centerLabel?: string;
  size?: number;
  thickness?: number;
  /** Degrees of gap between segments. */
  gap?: number;
  className?: string;
}

/**
 * The signature command-center hero ring: a thick segmented donut with a large
 * value in the hollow center. Built as inline SVG so it tracks the theme and
 * renders identically in light/dark without a chart library.
 */
export function RadialGauge({
  segments,
  centerValue,
  centerLabel,
  size = 260,
  thickness = 22,
  gap = 3,
  className,
}: RadialGaugeProps) {
  const trackId = useId();
  const radius = (size - thickness) / 2;
  const cx = size / 2;
  const cy = size / 2;
  const circumference = 2 * Math.PI * radius;
  const total = segments.reduce((sum, s) => sum + Math.max(0, s.value), 0) || 1;

  let offsetDeg = -90; // start at top
  const arcs = segments.map((segment) => {
    const fraction = Math.max(0, segment.value) / total;
    const rawLen = fraction * circumference;
    const gapLen = (gap / 360) * circumference;
    const dash = Math.max(0, rawLen - gapLen);
    const rotation = offsetDeg;
    offsetDeg += fraction * 360;
    return { ...segment, dash, rotation };
  });

  return (
    <div
      className={className}
      style={{ position: 'relative', width: size, height: size }}
    >
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} aria-hidden>
        <circle
          id={trackId}
          cx={cx}
          cy={cy}
          r={radius}
          fill="none"
          stroke="var(--border)"
          strokeWidth={thickness}
          opacity={0.5}
        />
        {arcs.map((arc, index) => (
          <circle
            key={`${arc.label}-${index}`}
            cx={cx}
            cy={cy}
            r={radius}
            fill="none"
            stroke={arc.color}
            strokeWidth={thickness}
            strokeLinecap="round"
            strokeDasharray={`${arc.dash} ${circumference - arc.dash}`}
            strokeDashoffset={0}
            transform={`rotate(${arc.rotation} ${cx} ${cy})`}
            style={{ transition: 'stroke-dasharray 0.8s cubic-bezier(0.2,0.7,0.2,1)' }}
          />
        ))}
      </svg>
      <div
        style={{
          position: 'absolute',
          inset: 0,
          display: 'flex',
          flexDirection: 'column',
          alignItems: 'center',
          justifyContent: 'center',
          textAlign: 'center',
          padding: thickness,
        }}
      >
        <span
          style={{
            fontSize: Math.max(26, size * 0.17),
            fontWeight: 700,
            lineHeight: 1,
            letterSpacing: '-0.02em',
            color: 'var(--text)',
          }}
        >
          {centerValue}
        </span>
        {centerLabel && (
          <span
            style={{
              marginTop: 6,
              fontSize: 12,
              color: 'var(--muted)',
              maxWidth: radius * 1.3,
            }}
          >
            {centerLabel}
          </span>
        )}
      </div>
    </div>
  );
}
