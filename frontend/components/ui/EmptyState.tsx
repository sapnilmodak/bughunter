'use client';

import Link from 'next/link';
import { LucideIcon } from 'lucide-react';
import { GlassCard } from '@/components/ui/GlassCard';
import { NeonButton } from '@/components/ui/NeonButton';
import { cn } from '@/lib/utils';

export interface EmptyStateProps {
  icon?: LucideIcon;
  title: string;
  description?: string;
  actionLabel?: string;
  actionHref?: string;
  onAction?: () => void;
  className?: string;
}

export function EmptyState({
  icon: Icon,
  title,
  description,
  actionLabel,
  actionHref,
  onAction,
  className,
}: EmptyStateProps) {
  const action =
    actionLabel && (actionHref || onAction) ? (
      actionHref ? (
        <Link href={actionHref}>
          <NeonButton type="button">{actionLabel}</NeonButton>
        </Link>
      ) : (
        <NeonButton type="button" onClick={onAction}>
          {actionLabel}
        </NeonButton>
      )
    ) : null;

  return (
    <GlassCard className={cn('flex flex-col items-center px-6 py-14 text-center', className)}>
      {Icon ? (
        <span className="mb-3 grid h-[52px] w-[52px] place-items-center rounded-2xl border border-theme bg-[color:var(--surface-2)] text-text-muted">
          <Icon className="h-6 w-6" aria-hidden />
        </span>
      ) : null}
      <h3 className="mb-1.5 text-[15px] font-semibold text-text-primary">{title}</h3>
      {description ? <p className="mx-auto mb-5 max-w-[420px] text-[13px] text-text-muted">{description}</p> : null}
      {action}
    </GlassCard>
  );
}
