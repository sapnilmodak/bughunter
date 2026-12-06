'use client';

import { ReactNode, useEffect } from 'react';
import { AlertTriangle, CheckCircle2, Inbox, X, type LucideIcon } from 'lucide-react';

/* Local presentational kit for the scanner-intelligence workspace. Theme tokens only. */

export type Tone = 'success' | 'error' | 'warn' | 'accent' | 'info' | 'neutral';

const CHIP: Record<Tone, string> = {
  success: 'border-success/25 bg-success/10 text-success',
  error: 'border-error/25 bg-error/10 text-error',
  warn: 'border-warning/30 bg-warning/10 text-warning',
  accent: 'border-accent/25 bg-accent/10 text-accent',
  info: 'border-info/25 bg-info/10 text-info',
  neutral: 'border-veil/10 bg-veil/5 text-text-secondary',
};

const DOT: Record<Tone, string> = {
  success: 'bg-success',
  error: 'bg-error',
  warn: 'bg-warning',
  accent: 'bg-accent',
  info: 'bg-info',
  neutral: 'bg-text-muted',
};

export function Chip({ tone = 'neutral', children, title, className = '' }: { tone?: Tone; children: ReactNode; title?: string; className?: string }) {
  return (
    <span
      title={title}
      className={`inline-flex max-w-full items-center gap-1 whitespace-nowrap rounded-md border px-1.5 py-0.5 text-[11px] font-medium leading-4 ${CHIP[tone]} ${className}`}
    >
      {children}
    </span>
  );
}

export function StatusDot({ tone = 'neutral', pulse = false }: { tone?: Tone; pulse?: boolean }) {
  return <span aria-hidden className={`inline-block h-2 w-2 shrink-0 rounded-full ${DOT[tone]} ${pulse ? 'animate-pulse' : ''}`} />;
}

export function StatusLabel({ tone, children }: { tone: Tone; children: ReactNode }) {
  return (
    <span className="inline-flex items-center gap-2 text-xs text-text-primary">
      <StatusDot tone={tone} pulse={tone === 'warn'} />
      <span className="capitalize">{children}</span>
    </span>
  );
}

/** Truncating text that exposes the full value as a tooltip. */
export function Trunc({ text, className = '', mono = false }: { text?: string | null; className?: string; mono?: boolean }) {
  const value = text || '';
  return (
    <span title={value} className={`block truncate ${mono ? 'font-code text-[12px]' : ''} ${className}`}>
      {value || '—'}
    </span>
  );
}

export function relTime(value?: number | string | null): string {
  if (!value) return 'Never';
  const date = typeof value === 'number' ? new Date(value * 1000) : new Date(value);
  const ms = date.getTime();
  if (Number.isNaN(ms)) return 'Unknown';
  const diff = Math.round((Date.now() - ms) / 1000);
  const abs = Math.abs(diff);
  const suffix = diff >= 0 ? 'ago' : 'from now';
  if (abs < 45) return diff >= 0 ? 'just now' : 'in a moment';
  if (abs < 3600) return `${Math.round(abs / 60)}m ${suffix}`;
  if (abs < 86400) return `${Math.round(abs / 3600)}h ${suffix}`;
  if (abs < 86400 * 30) return `${Math.round(abs / 86400)}d ${suffix}`;
  return date.toLocaleDateString();
}

export function absTime(value?: number | string | null): string {
  if (!value) return '';
  const date = typeof value === 'number' ? new Date(value * 1000) : new Date(value);
  return Number.isNaN(date.getTime()) ? '' : date.toLocaleString();
}

export function RelTime({ value }: { value?: number | string | null }) {
  return (
    <time title={absTime(value)} className="whitespace-nowrap text-text-secondary">
      {relTime(value)}
    </time>
  );
}

/** Scroll container for a table: sticky header, hairline frame, optional max height. */
export function TableShell({ children, minWidth = 640, maxHeight }: { children: ReactNode; minWidth?: number; maxHeight?: number }) {
  return (
    <div className="si-table overflow-auto rounded-lg border border-veil/10" style={maxHeight ? { maxHeight } : undefined}>
      <table className="w-full text-left text-[13px]" style={{ minWidth }}>
        {children}
      </table>
      <style>{`
        .si-table thead th { position: sticky; top: 0; z-index: 1; background: var(--card-2, var(--card)); white-space: nowrap; }
        .si-table thead th { padding: 10px 14px; font-size: 11px; }
        .si-table tbody td { vertical-align: middle; padding: 11px 14px; }
        .si-table .num { text-align: right; font-variant-numeric: tabular-nums; }
      `}</style>
    </div>
  );
}

export function EmptyState({ icon: Icon = Inbox, title, hint, action }: { icon?: LucideIcon; title: string; hint?: string; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center gap-2 px-4 py-10 text-center">
      <span className="flex h-10 w-10 items-center justify-center rounded-lg border border-veil/10 bg-veil/5 text-text-muted">
        <Icon className="h-5 w-5" aria-hidden />
      </span>
      <p className="text-sm font-medium text-text-primary">{title}</p>
      {hint ? <p className="max-w-sm text-xs text-text-muted">{hint}</p> : null}
      {action ? <div className="mt-1">{action}</div> : null}
    </div>
  );
}

export function SkeletonRows({ rows = 4 }: { rows?: number }) {
  return (
    <div className="space-y-2 p-1" aria-busy="true" aria-label="Loading">
      {Array.from({ length: rows }).map((_, index) => (
        <div key={index} className="h-9 animate-pulse rounded-md bg-veil/5" />
      ))}
    </div>
  );
}

export function Banner({ tone, children, onDismiss }: { tone: 'error' | 'success'; children: ReactNode; onDismiss?: () => void }) {
  const Icon = tone === 'error' ? AlertTriangle : CheckCircle2;
  return (
    <div
      role={tone === 'error' ? 'alert' : 'status'}
      className={`flex items-start gap-3 rounded-lg border px-4 py-2.5 text-sm ${
        tone === 'error' ? 'border-error/30 bg-error/10 text-error' : 'border-success/30 bg-success/10 text-success'
      }`}
    >
      <Icon className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
      <p className="min-w-0 flex-1 break-words">{children}</p>
      {onDismiss ? (
        <button type="button" onClick={onDismiss} aria-label="Dismiss message" className="shrink-0 rounded p-0.5 opacity-70 hover:opacity-100">
          <X className="h-4 w-4" />
        </button>
      ) : null}
    </div>
  );
}

export function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return (
    <label className="block">
      <span className="mb-1 block text-[11px] font-medium uppercase tracking-wide text-text-muted">{label}</span>
      {children}
      {hint ? <span className="mt-1 block text-[11px] text-text-muted">{hint}</span> : null}
    </label>
  );
}

export function MiniStat({ label, value, tone = 'neutral', hint }: { label: string; value: ReactNode; tone?: Tone; hint?: string }) {
  const color = tone === 'neutral' ? 'text-text-primary' : tone === 'accent' ? 'text-accent' : tone === 'warn' ? 'text-warning' : tone === 'info' ? 'text-info' : tone === 'success' ? 'text-success' : 'text-error';
  return (
    <div className="min-w-0 rounded-lg border border-veil/10 bg-veil/[0.03] px-3 py-2.5">
      <p className="truncate text-[11px] uppercase tracking-wide text-text-muted">{label}</p>
      <p className={`mt-1 truncate text-lg font-semibold tabular-nums ${color}`}>{value}</p>
      {hint ? <p className="truncate text-[11px] text-text-muted" title={hint}>{hint}</p> : null}
    </div>
  );
}

/** Right-hand detail / form drawer. Click outside or Escape to close. */
export function Drawer({
  open,
  onClose,
  title,
  subtitle,
  children,
  footer,
  width = 520,
}: {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  subtitle?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  width?: number;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-shade/60" onClick={onClose}>
      <aside
        role="dialog"
        aria-modal="true"
        aria-label={typeof title === 'string' ? title : 'Details'}
        onClick={(event) => event.stopPropagation()}
        className="flex h-full w-full flex-col border-l border-veil/15 bg-[var(--card)] shadow-2xl"
        style={{ maxWidth: width }}
      >
        <header className="flex items-start justify-between gap-4 border-b border-veil/10 px-5 py-4">
          <div className="min-w-0">
            <h2 className="truncate text-base font-semibold text-text-primary">{title}</h2>
            {subtitle ? <p className="mt-0.5 break-all text-xs text-text-muted">{subtitle}</p> : null}
          </div>
          <button type="button" onClick={onClose} aria-label="Close panel" className="rounded-md border border-veil/10 p-1.5 text-text-secondary hover:text-text-primary">
            <X className="h-4 w-4" />
          </button>
        </header>
        <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">{children}</div>
        {footer ? <footer className="flex flex-wrap items-center justify-end gap-2 border-t border-veil/10 px-5 py-3">{footer}</footer> : null}
      </aside>
    </div>
  );
}

/** Small ghost action button used inside tables. */
export function RowButton({
  children,
  onClick,
  tone = 'neutral',
  disabled,
  title,
  ariaLabel,
}: {
  children: ReactNode;
  onClick?: () => void;
  tone?: 'neutral' | 'accent' | 'danger';
  disabled?: boolean;
  title?: string;
  ariaLabel?: string;
}) {
  const cls =
    tone === 'danger'
      ? 'border-error/25 text-error hover:bg-error/10'
      : tone === 'accent'
        ? 'border-accent/30 text-accent hover:bg-accent/10'
        : 'border-veil/10 text-text-secondary hover:border-veil/25 hover:text-text-primary';
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={disabled}
      title={title}
      aria-label={ariaLabel}
      className={`inline-flex h-7 items-center gap-1.5 rounded-md border px-2 text-xs transition disabled:cursor-not-allowed disabled:opacity-50 ${cls}`}
    >
      {children}
    </button>
  );
}
