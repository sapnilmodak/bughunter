'use client';

import './ops.css';
import { ReactNode, useEffect, useRef, useState } from 'react';
import { AlertTriangle, MoreHorizontal, Search, X } from 'lucide-react';

/** Presentation helpers shared by the operations / reporting / content pages. No data logic lives here. */

type Icon = React.ComponentType<{ className?: string }>;

export function Drawer({
  open,
  onClose,
  title,
  sub,
  children,
  footer,
  width = 520,
}: {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  sub?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  width?: number;
}) {
  const ref = useRef<HTMLElement>(null);
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    ref.current?.focus();
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);
  if (!open) return null;
  return (
    <div className="ops-scrim" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <aside
        ref={ref}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-label={typeof title === 'string' ? title : 'Details'}
        className="ops-drawer"
        style={{ ['--ops-w' as string]: `${width}px` }}
      >
        <header className="ops-drawer-head">
          <div style={{ minWidth: 0 }}>
            <h2>{title}</h2>
            {sub && <p>{sub}</p>}
          </div>
          <button type="button" className="tz-icon-btn" onClick={onClose} aria-label="Close panel">
            <X />
          </button>
        </header>
        <div className="ops-drawer-body">{children}</div>
        {footer && <footer className="ops-drawer-foot">{footer}</footer>}
      </aside>
    </div>
  );
}

export function Field({
  label,
  hint,
  error,
  full,
  children,
}: {
  label: string;
  hint?: ReactNode;
  error?: string;
  full?: boolean;
  children: ReactNode;
}) {
  return (
    <label className={`ops-field${full ? ' is-full' : ''}`}>
      <span className="ops-label">{label}</span>
      {children}
      {hint && <span className="ops-hint">{hint}</span>}
      {error && <span className="ops-err">{error}</span>}
    </label>
  );
}

export function Switch({
  checked,
  onChange,
  label,
  disabled,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  label: string;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      title={label}
      disabled={disabled}
      className="ops-switch"
      onClick={(e) => {
        e.stopPropagation();
        onChange(!checked);
      }}
    />
  );
}

function hueOf(text: string) {
  let h = 0;
  for (let i = 0; i < text.length; i++) h = (h * 31 + text.charCodeAt(i)) % 360;
  return h;
}

export function initials(name?: string | null) {
  const parts = String(name || '?')
    .replace(/[@._-]+/g, ' ')
    .trim()
    .split(/\s+/);
  return ((parts[0]?.[0] || '?') + (parts.length > 1 ? parts[1][0] : '')).toUpperCase();
}

export function Avatar({ name, size }: { name?: string | null; size?: 'lg' }) {
  return (
    <span className="ops-avatar" data-size={size} style={{ ['--h' as string]: hueOf(String(name || '?')) }} aria-hidden>
      {initials(name)}
    </span>
  );
}

export function Actor({ name }: { name?: string | null }) {
  return (
    <span className="ops-actor" title={name || undefined}>
      <Avatar name={name} />
      <span>{name || 'system'}</span>
    </span>
  );
}

export function SearchBox({
  value,
  onChange,
  placeholder,
  label,
}: {
  value: string;
  onChange: (v: string) => void;
  placeholder: string;
  label: string;
}) {
  return (
    <div className="tz-search">
      <Search aria-hidden />
      <input type="text" value={value} placeholder={placeholder} aria-label={label} onChange={(e) => onChange(e.target.value)} />
    </div>
  );
}

export function Chip({
  active,
  onClick,
  children,
  count,
}: {
  active: boolean;
  onClick: () => void;
  children: ReactNode;
  count?: number;
}) {
  return (
    <button type="button" className="tz-chip" aria-pressed={active} onClick={onClick}>
      {children}
      {count !== undefined && <span className="tz-n">{count}</span>}
    </button>
  );
}

export function ErrorNote({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="tz-note" data-tone="red" role="alert" style={{ margin: 12, display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
      <AlertTriangle style={{ width: 16, height: 16, color: 'var(--red)', flex: 'none' }} />
      <span style={{ flex: 1, minWidth: 180 }}>{message}</span>
      {onRetry && (
        <button type="button" className="tz-btn" onClick={onRetry}>
          Retry
        </button>
      )}
    </div>
  );
}

export interface MenuItem {
  label: string;
  icon?: Icon;
  onClick: () => void;
  danger?: boolean;
  disabled?: boolean;
}

/** Row action menu (kebab). Closes on outside click or Escape. */
export function RowMenu({ items, label = 'Row actions' }: { items: MenuItem[]; label?: string }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLSpanElement>(null);
  useEffect(() => {
    if (!open) return;
    const onDoc = (e: MouseEvent) => {
      if (!ref.current?.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && setOpen(false);
    document.addEventListener('mousedown', onDoc);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDoc);
      document.removeEventListener('keydown', onKey);
    };
  }, [open]);
  return (
    <span className="tz-menu-wrap" ref={ref} onClick={(e) => e.stopPropagation()}>
      <button type="button" className="tz-icon-btn" aria-label={label} aria-haspopup="menu" aria-expanded={open} onClick={() => setOpen((v) => !v)}>
        <MoreHorizontal />
      </button>
      {open && (
        <div className="tz-menu" role="menu">
          {items.map((item) => (
            <button
              key={item.label}
              type="button"
              role="menuitem"
              disabled={item.disabled}
              data-tone={item.danger ? 'danger' : undefined}
              onClick={() => {
                setOpen(false);
                item.onClick();
              }}
            >
              {item.icon && <item.icon />}
              {item.label}
            </button>
          ))}
        </div>
      )}
    </span>
  );
}

/** Wrap matches of `query` in <mark>. */
export function Highlight({ text, query }: { text: string; query: string }) {
  const q = query.trim();
  if (!q || !text) return <>{text}</>;
  const lower = text.toLowerCase();
  const needle = q.toLowerCase();
  const out: ReactNode[] = [];
  let i = 0;
  let k = 0;
  while (i < text.length) {
    const at = lower.indexOf(needle, i);
    if (at < 0) {
      out.push(text.slice(i));
      break;
    }
    if (at > i) out.push(text.slice(i, at));
    out.push(
      <mark key={k++} className="ops-mark">
        {text.slice(at, at + needle.length)}
      </mark>
    );
    i = at + needle.length;
  }
  return <>{out}</>;
}

export function fmtBytes(n?: number | null) {
  if (n === null || n === undefined || Number.isNaN(Number(n))) return '-';
  const v = Number(n);
  if (v < 1024) return `${v} B`;
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`;
  if (v < 1024 * 1024 * 1024) return `${(v / 1024 / 1024).toFixed(1)} MB`;
  return `${(v / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

const DAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
const pad = (n: string | number) => String(n).padStart(2, '0');

/** Plain-English rendering of a 5-field cron expression. Falls back to the raw expression. */
export function humanCron(expr: string): string {
  const f = (expr || '').trim().split(/\s+/);
  if (f.length !== 5) return expr || '-';
  const [m, h, dom, mon, dow] = f;
  const num = (v: string) => /^\d+$/.test(v);
  if (f.every((x) => x === '*')) return 'Every minute';
  const step = m.match(/^\*\/(\d+)$/);
  if (step && h === '*' && dom === '*' && mon === '*' && dow === '*') return `Every ${step[1]} minutes`;
  if (num(m) && h === '*' && dom === '*' && mon === '*' && dow === '*') return m === '0' ? 'Every hour, on the hour' : `Hourly at :${pad(m)}`;
  const hstep = h.match(/^\*\/(\d+)$/);
  if (num(m) && hstep && dom === '*' && mon === '*' && dow === '*') return `Every ${hstep[1]} hours at :${pad(m)}`;
  if (num(m) && num(h) && mon === '*') {
    const at = `${pad(h)}:${pad(m)}`;
    if (dom === '*' && dow === '*') return `Daily at ${at}`;
    if (dom === '*' && num(dow)) return `Every ${DAYS[Number(dow) % 7]} at ${at}`;
    if (num(dom) && dow === '*') return `Monthly on day ${dom} at ${at}`;
  }
  return 'Custom schedule';
}

/** Group items by a day bucket label (Today / Yesterday / date). Input timestamps are unix seconds. */
export function dayLabel(seconds: number): string {
  const d = new Date(seconds * 1000);
  const today = new Date();
  const start = (x: Date) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
  const diff = Math.round((start(today) - start(d)) / 86400000);
  if (diff <= 0) return 'Today';
  if (diff === 1) return 'Yesterday';
  if (diff < 7) return d.toLocaleDateString(undefined, { weekday: 'long' });
  return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
}

export function Pager({
  from,
  to,
  total,
  noun,
  canPrev,
  canNext,
  onPrev,
  onNext,
  busy,
}: {
  from: number;
  to: number;
  total: number;
  noun: string;
  canPrev: boolean;
  canNext: boolean;
  onPrev: () => void;
  onNext: () => void;
  busy?: boolean;
}) {
  return (
    <div className="tz-foot">
      <span>
        Showing <b>{from}</b>-<b>{to}</b> of <b>{total.toLocaleString()}</b> {noun}
      </span>
      <span className="tz-pager">
        <button type="button" className="tz-btn" disabled={!canPrev || busy} onClick={onPrev}>
          Previous
        </button>
        <button type="button" className="tz-btn" disabled={!canNext || busy} onClick={onNext}>
          Next
        </button>
      </span>
    </div>
  );
}
