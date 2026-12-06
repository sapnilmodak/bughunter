'use client';

import { cn } from '@/lib/utils';
import { getSeverityColor, Severity } from '@/lib/utils/colors';

interface HolographicBadgeProps {
  label: string;
  severity?: Severity;
  variant?: 'severity' | 'status' | 'custom';
  color?: string;
  className?: string;
  pulse?: boolean;
}

export function HolographicBadge({
  label,
  severity,
  variant = 'severity',
  color,
  className,
  pulse: _pulse = false,
}: HolographicBadgeProps) {
  const badgeColor = variant === 'severity' && severity
    ? getSeverityColor(severity)
    : color || '#2dd4bf';

  return (
    <span
      className={cn('badge', className)}
      style={{
        color: badgeColor,
        backgroundColor: `${badgeColor}21`,
      }}
    >
      {label}
    </span>
  );
}

