'use client';

/**
 * Presentation-only building blocks for the New Scan wizard. None of these
 * own form state: values, handlers and validation stay in page.tsx.
 */

import { ReactNode } from 'react';
import { AlertTriangle, ChevronDown, Info } from 'lucide-react';
import { LucideIcon } from 'lucide-react';
import { Panel } from '@/components/console';
import { cn } from '@/lib/utils';

export const FIELD_CODE = 'font-code text-xs';

/** Numbered section card (Target, Scan type, ...). Anchor target for the nav. */
export function WizardSection({
  id,
  step,
  total,
  title,
  description,
  icon,
  children,
}: {
  id: string;
  step: number;
  total: number;
  title: string;
  description: string;
  icon: LucideIcon;
  children: ReactNode;
}) {
  return (
    <div id={id} className="scroll-mt-20">
      <Panel
        title={title}
        icon={icon}
        subtitle={description}
        aside={
          <span className="text-xs font-medium tabular-nums text-text-muted">
            Step {step} of {total}
          </span>
        }
      >
        <div className="space-y-5">{children}</div>
      </Panel>
    </div>
  );
}

/** Label + control + helper / error text with consistent spacing. */
export function Field({
  htmlFor,
  label,
  hint,
  error,
  className,
  children,
}: {
  htmlFor?: string;
  label: ReactNode;
  hint?: ReactNode;
  error?: string;
  className?: string;
  children: ReactNode;
}) {
  return (
    <div className={className}>
      <label htmlFor={htmlFor} className="mb-1.5 block text-sm font-medium text-text-primary">
        {label}
      </label>
      {children}
      {error ? (
        <p role="alert" className="mt-1.5 flex items-start gap-1.5 text-sm text-error">
          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden />
          {error}
        </p>
      ) : hint ? (
        <p className="mt-1.5 text-xs leading-relaxed text-text-secondary">{hint}</p>
      ) : null}
    </div>
  );
}

/** Amber (intrusive / heavy) or neutral informational callout. */
export function Note({
  tone = 'info',
  children,
}: {
  tone?: 'info' | 'warn';
  children: ReactNode;
}) {
  const warn = tone === 'warn';
  const Icon = warn ? AlertTriangle : Info;
  return (
    <div
      className={cn(
        'flex items-start gap-2.5 rounded-lg border px-3 py-2.5 text-xs leading-relaxed',
        warn
          ? 'border-amber-500/35 bg-amber-500/10 text-text-primary'
          : 'border-veil/10 bg-veil/5 text-text-secondary'
      )}
    >
      <Icon
        className={cn('mt-0.5 h-3.5 w-3.5 shrink-0', warn ? 'text-amber-500' : 'text-text-muted')}
        aria-hidden
      />
      <div>{children}</div>
    </div>
  );
}

/** Collapsible group. Content stays mounted (hidden) so form values persist. */
export function Accordion({
  title,
  description,
  badge,
  open,
  onToggle,
  children,
  flush = false,
}: {
  title: ReactNode;
  description?: ReactNode;
  badge?: ReactNode;
  open: boolean;
  onToggle: () => void;
  children: ReactNode;
  flush?: boolean;
}) {
  return (
    <div className={cn('rounded-lg border border-veil/10', flush ? '' : 'bg-veil/[0.03]')}>
      <button
        type="button"
        onClick={onToggle}
        aria-expanded={open}
        className="flex w-full items-center gap-3 px-4 py-3 text-left"
      >
        <span className="min-w-0 flex-1">
          <span className="block text-sm font-medium text-text-primary">{title}</span>
          {description ? (
            <span className="mt-0.5 block text-xs text-text-secondary">{description}</span>
          ) : null}
        </span>
        {badge ? <span className="shrink-0">{badge}</span> : null}
        <ChevronDown
          className={cn('h-4 w-4 shrink-0 text-text-muted transition-transform', open && 'rotate-180')}
          aria-hidden
        />
      </button>
      <div hidden={!open} className="border-t border-veil/10 px-4 py-4">
        {children}
      </div>
    </div>
  );
}

/** Small status chip using theme tokens only. */
export function Chip({
  tone = 'neutral',
  children,
}: {
  tone?: 'neutral' | 'ok' | 'warn' | 'bad' | 'accent';
  children: ReactNode;
}) {
  const tones = {
    neutral: 'border-veil/15 bg-veil/5 text-text-secondary',
    ok: 'border-emerald-500/35 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400',
    warn: 'border-amber-500/35 bg-amber-500/10 text-amber-600 dark:text-amber-400',
    bad: 'border-red-500/35 bg-red-500/10 text-red-600 dark:text-red-400',
    accent: 'border-accent/35 bg-accent/10 text-accent',
  } as const;
  return (
    <span
      className={cn(
        'inline-flex items-center rounded-md border px-1.5 py-0.5 text-[11px] font-medium leading-none',
        tones[tone]
      )}
    >
      {children}
    </span>
  );
}

/** Row inside a bordered feature box (checkbox + help). */
export const BOX = 'rounded-lg border border-veil/10 bg-veil/5 p-4';
