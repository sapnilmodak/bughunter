'use client';

import './triage.css';
import { ReactNode, useState } from 'react';
import { Check, Copy } from 'lucide-react';
import { formatDate, formatRelativeTime } from '@/lib/utils/formatters';

/** Local presentation helpers shared by the scans and findings pages only. */

export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'] as const;

export function normSeverity(value: unknown): string {
  const s = String(value ?? 'info').toLowerCase();
  return (SEVERITY_ORDER as readonly string[]).includes(s) ? s : 'info';
}

export function statusKey(status?: string | null): string {
  return String(status || 'open').toLowerCase().replace(/_/g, '-');
}

export function statusText(status?: string | null): string {
  return statusKey(status).replace(/-/g, ' ');
}

export function SeverityChip({ severity }: { severity: unknown }) {
  const sev = normSeverity(severity);
  return (
    <span className="tz-sev" data-sev={sev}>
      {sev}
    </span>
  );
}

export function StatusDot({ status, label }: { status?: string | null; label?: string }) {
  return (
    <span className="tz-status" data-st={statusKey(status)}>
      {label ?? statusText(status)}
    </span>
  );
}

export function Tag({ children, tone, title }: { children: ReactNode; tone?: 'green' | 'amber' | 'red' | 'blue' | 'accent'; title?: string }) {
  return (
    <span className="tz-tag" data-tone={tone} title={title}>
      {children}
    </span>
  );
}

/** Relative time with the absolute timestamp in the tooltip. Accepts ISO strings, ms or unix seconds. */
export function RelTime({ value, seconds }: { value: Date | string | number | null | undefined; seconds?: boolean }) {
  if (value === null || value === undefined || value === '') return <span className="tz-muted">-</span>;
  const v = seconds && typeof value === 'number' ? value * 1000 : value;
  return (
    <time className="tz-time" title={formatDate(v, 'PPpp')}>
      {formatRelativeTime(v)}
    </time>
  );
}

export function Card({
  title,
  icon: Icon,
  sub,
  aside,
  children,
  bodyClass = 'tz-card-body',
  className = '',
}: {
  title?: ReactNode;
  icon?: React.ComponentType<{ className?: string }>;
  sub?: ReactNode;
  aside?: ReactNode;
  children: ReactNode;
  bodyClass?: string;
  className?: string;
}) {
  return (
    <section className={`tz-card ${className}`}>
      {(title || aside) && (
        <header className="tz-card-head">
          <div style={{ minWidth: 0 }}>
            <h2 className="tz-card-title">
              {Icon && <Icon />}
              {title}
            </h2>
            {sub && <p className="tz-card-sub">{sub}</p>}
          </div>
          {aside && <div className="tz-group">{aside}</div>}
        </header>
      )}
      <div className={bodyClass}>{children}</div>
    </section>
  );
}

export function CopyButton({ text, label = 'Copy' }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      className="tz-copy"
      aria-label={`${label} to clipboard`}
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
          setDone(true);
          setTimeout(() => setDone(false), 1400);
        } catch {
          /* clipboard unavailable */
        }
      }}
    >
      {done ? <Check /> : <Copy />}
      {done ? 'Copied' : label}
    </button>
  );
}

export function CodeBlock({
  title,
  code,
  badge,
  maxHeight,
}: {
  title?: ReactNode;
  code: string;
  badge?: ReactNode;
  maxHeight?: number;
}) {
  return (
    <div className="tz-code">
      <div className="tz-code-head">
        <span className="tz-code-title">
          {title}
          {badge}
        </span>
        <CopyButton text={code} />
      </div>
      <pre style={maxHeight ? { maxHeight } : undefined}>{code}</pre>
    </div>
  );
}

/** Pretty-print an arbitrary value for a code panel without ever showing "[object Object]". */
export function pretty(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') return value;
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

export function SkeletonRows({ rows = 8, cols = 6 }: { rows?: number; cols?: number }) {
  return (
    <tbody aria-hidden>
      {Array.from({ length: rows }).map((_, r) => (
        <tr key={r}>
          {Array.from({ length: cols }).map((__, c) => (
            <td key={c}>
              <span className="tz-skel" style={{ width: `${c === 0 ? 40 : 55 + ((r * 7 + c * 13) % 40)}%` }} />
            </td>
          ))}
        </tr>
      ))}
    </tbody>
  );
}

export function EmptyBlock({
  icon: Icon,
  title,
  text,
  tone,
  children,
}: {
  icon: React.ComponentType<{ className?: string }>;
  title: string;
  text?: ReactNode;
  tone?: 'red';
  children?: ReactNode;
}) {
  return (
    <div className="tz-empty" data-tone={tone}>
      <span className="tz-empty-ico">
        <Icon />
      </span>
      <h3>{title}</h3>
      {text && <p>{text}</p>}
      {children}
    </div>
  );
}

export function StripCell({
  label,
  children,
  sub,
  small,
  wide,
}: {
  label: string;
  children: ReactNode;
  sub?: ReactNode;
  small?: boolean;
  wide?: boolean;
}) {
  return (
    <div className={`tz-strip-cell${wide ? ' is-wide' : ''}`}>
      <div className="tz-strip-label">{label}</div>
      <div className={`tz-strip-value${small ? ' is-sm' : ''}`}>{children}</div>
      {sub && <div className="tz-strip-sub">{sub}</div>}
    </div>
  );
}

export function SeverityCounts({ counts }: { counts: Record<string, number> }) {
  return (
    <div className="tz-sevcount">
      {SEVERITY_ORDER.map((s) => (
        <span key={s} data-sev={s} data-zero={!(counts[s] > 0)} title={`${counts[s] || 0} ${s}`}>
          {counts[s] || 0} <span style={{ textTransform: 'capitalize', opacity: 0.7, marginLeft: 0 }}>{s.slice(0, 1).toUpperCase()}</span>
        </span>
      ))}
    </div>
  );
}

/** Stacked bar of severity share. */
export function SeverityBar({ counts }: { counts: Record<string, number> }) {
  const total = SEVERITY_ORDER.reduce((n, s) => n + (counts[s] || 0), 0);
  if (!total) return <span className="tz-muted">-</span>;
  return (
    <div className="tz-sevbar" role="img" aria-label={SEVERITY_ORDER.map((s) => `${counts[s] || 0} ${s}`).join(', ')}>
      {SEVERITY_ORDER.filter((s) => counts[s] > 0).map((s) => (
        <i key={s} data-sev={s} style={{ width: `${(counts[s] / total) * 100}%` }} />
      ))}
    </div>
  );
}
