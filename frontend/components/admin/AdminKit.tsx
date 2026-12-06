'use client';

import './admin.css';
import Link from 'next/link';
import { ReactNode, useEffect, useMemo, useRef, useState } from 'react';
import { AlertTriangle, CheckCircle2, Info, Loader2, MoreHorizontal, Search, X, Copy, Check, type LucideIcon } from 'lucide-react';
import { EmptyBlock, SkeletonRows } from '@/components/features/scans/TriageKit';
import { formatRelativeTime } from '@/lib/utils/formatters';

/* Presentation kit for the admin / settings / platform pages. Theme tokens only. */

export type Tone = 'green' | 'red' | 'amber' | 'blue' | 'accent' | 'neutral';

/* ---------- small atoms ---------- */

export function Avatar({ name, square, size, icon: Icon }: { name?: string | null; square?: boolean; size?: 'lg'; icon?: LucideIcon }) {
  const value = (name || '?').trim();
  const initials = value
    .split(/[\s._@-]+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((p) => p[0])
    .join('') || '?';
  let hash = 0;
  for (let i = 0; i < value.length; i += 1) hash = (hash * 31 + value.charCodeAt(i)) % 360;
  return (
    <span className="adm-avatar" data-sq={square ? 'true' : undefined} data-size={size} style={{ ['--h' as string]: hash }} aria-hidden>
      {Icon ? <Icon /> : initials}
    </span>
  );
}

export function Dot({ tone = 'neutral', pulse, children }: { tone?: Tone; pulse?: boolean; children: ReactNode }) {
  return (
    <span className="adm-dot" data-tone={tone === 'neutral' ? undefined : tone} data-pulse={pulse ? 'true' : undefined}>
      {children}
    </span>
  );
}

export function Tag({ children, tone, title }: { children: ReactNode; tone?: Exclude<Tone, 'neutral'>; title?: string }) {
  return (
    <span className="tz-tag" data-tone={tone} title={title}>
      {children}
    </span>
  );
}

export function Rel({ value, seconds = true, never = 'Never' }: { value?: number | string | null; seconds?: boolean; never?: string }) {
  if (value === null || value === undefined || value === '' || value === 0) return <span className="tz-muted">{never}</span>;
  const ms = typeof value === 'number' ? (seconds ? value * 1000 : value) : new Date(value).getTime();
  if (Number.isNaN(ms)) return <span className="tz-muted">Unknown</span>;
  return (
    <time className="tz-time" title={new Date(ms).toLocaleString()}>
      {formatRelativeTime(ms)}
    </time>
  );
}

export function Btn({
  children,
  onClick,
  tone,
  type = 'button',
  disabled,
  loading,
  form,
  title,
  ariaLabel,
  href,
  icon: Icon,
}: {
  children?: ReactNode;
  onClick?: () => void;
  tone?: 'primary' | 'danger';
  type?: 'button' | 'submit';
  disabled?: boolean;
  loading?: boolean;
  form?: string;
  title?: string;
  ariaLabel?: string;
  href?: string;
  icon?: LucideIcon;
}) {
  const content = (
    <>
      {loading ? <Loader2 className="animate-spin" aria-hidden /> : Icon ? <Icon aria-hidden /> : null}
      {children}
    </>
  );
  if (href) {
    return (
      <Link href={href} className="tz-btn" data-tone={tone} title={title} aria-label={ariaLabel}>
        {content}
      </Link>
    );
  }
  return (
    <button type={type} form={form} className="tz-btn" data-tone={tone} onClick={onClick} disabled={disabled || loading} title={title} aria-label={ariaLabel}>
      {content}
    </button>
  );
}

export function Switch({ checked, onChange, label, disabled, id }: { checked: boolean; onChange: (next: boolean) => void; label: string; disabled?: boolean; id?: string }) {
  return (
    <button id={id} type="button" role="switch" aria-checked={checked} aria-label={label} disabled={disabled} className="adm-switch" onClick={() => onChange(!checked)} />
  );
}

export function CopyIconButton({ text, label = 'Copy', onCopied }: { text: string; label?: string; onCopied?: () => void }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      className="tz-btn"
      aria-label={`${label} to clipboard`}
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
          setDone(true);
          onCopied?.();
          setTimeout(() => setDone(false), 1400);
        } catch {
          /* clipboard unavailable */
        }
      }}
    >
      {done ? <Check aria-hidden /> : <Copy aria-hidden />}
      {done ? 'Copied' : label}
    </button>
  );
}

export function Banner({ tone = 'neutral', children, onDismiss, icon }: { tone?: 'red' | 'amber' | 'green' | 'accent' | 'neutral'; children: ReactNode; onDismiss?: () => void; icon?: LucideIcon }) {
  const Icon = icon ?? (tone === 'red' ? AlertTriangle : tone === 'green' ? CheckCircle2 : tone === 'amber' ? AlertTriangle : Info);
  return (
    <div className="adm-banner" data-tone={tone === 'neutral' ? undefined : tone} role={tone === 'red' ? 'alert' : 'status'}>
      <Icon aria-hidden />
      <div>{children}</div>
      {onDismiss ? (
        <button type="button" className="adm-banner-x" onClick={onDismiss} aria-label="Dismiss message">
          <X />
        </button>
      ) : null}
    </div>
  );
}

/* ---------- surfaces ---------- */

export function Panel({ title, sub, aside, children, flush }: { title?: ReactNode; sub?: ReactNode; aside?: ReactNode; children: ReactNode; flush?: boolean }) {
  return (
    <section className="adm-panel">
      {(title || aside) && (
        <header className="tz-card-head">
          <div style={{ minWidth: 0 }}>
            <h2 className="tz-card-title">{title}</h2>
            {sub ? <p className="tz-card-sub">{sub}</p> : null}
          </div>
          {aside}
        </header>
      )}
      <div className={flush ? undefined : 'tz-card-body'}>{children}</div>
    </section>
  );
}

export function Strip({ children }: { children: ReactNode }) {
  return <div className="tz-strip">{children}</div>;
}

export function Cell({ label, children, sub }: { label: string; children: ReactNode; sub?: ReactNode }) {
  return (
    <div className="tz-strip-cell">
      <div className="tz-strip-label">{label}</div>
      <div className="tz-strip-value">{children}</div>
      {sub ? <div className="tz-strip-sub">{sub}</div> : null}
    </div>
  );
}

/** Skeleton shown under an already-rendered header while data loads. */
export function LoadingBlock({ cells = 4, rows = 6, cols = 5 }: { cells?: number; rows?: number; cols?: number }) {
  return (
    <div aria-busy="true" aria-label="Loading" className="console-stack">
      {cells > 0 && (
        <div className="tz-strip">
          {Array.from({ length: cells }).map((_, i) => (
            <div key={i} className="tz-strip-cell">
              <span className="tz-skel" style={{ width: 70 }} />
              <span className="tz-skel" style={{ width: 44, height: 18, marginTop: 10 }} />
            </div>
          ))}
        </div>
      )}
      {rows > 0 && (
        <div className="adm-panel">
          <div className="adm-tablewrap">
            <table className="tz-table" style={{ minWidth: 0 }}>
              <SkeletonRows rows={rows} cols={cols} />
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

export function ErrorBlock({ title = 'Could not load this data', error, onRetry }: { title?: string; error?: unknown; onRetry?: () => void }) {
  const message = error instanceof Error ? error.message : typeof error === 'string' ? error : undefined;
  return (
    <div className="adm-panel">
      <EmptyBlock icon={AlertTriangle} tone="red" title={title} text={message || 'The API did not respond. Check the connection and try again.'}>
        {onRetry ? (
          <Btn onClick={onRetry}>Retry</Btn>
        ) : null}
      </EmptyBlock>
    </div>
  );
}

/* ---------- toolbar ---------- */

export function SearchBox({ value, onChange, placeholder, label }: { value: string; onChange: (v: string) => void; placeholder: string; label?: string }) {
  return (
    <div className="tz-search">
      <Search aria-hidden />
      <input type="search" value={value} onChange={(e) => onChange(e.target.value)} placeholder={placeholder} aria-label={label || placeholder} />
    </div>
  );
}

export function FilterChips<T extends string>({ options, value, onChange, label }: { options: { key: T; label: string; count?: number }[]; value: T; onChange: (v: T) => void; label?: string }) {
  return (
    <div className="tz-group" role="group" aria-label={label}>
      {options.map((o) => (
        <button key={o.key} type="button" className="tz-chip" aria-pressed={value === o.key} onClick={() => onChange(o.key)}>
          {o.label}
          {o.count !== undefined && <span className="tz-n">{o.count}</span>}
        </button>
      ))}
    </div>
  );
}

export function TableFoot({ shown, total, noun }: { shown: number; total: number; noun: string }) {
  return (
    <div className="tz-foot">
      <span>
        <b>{shown}</b> of <b>{total}</b> {noun}
      </span>
    </div>
  );
}

/* ---------- row action menu ---------- */

export interface MenuItem {
  label: string;
  icon?: LucideIcon;
  onClick?: () => void;
  href?: string;
  tone?: 'danger';
  disabled?: boolean;
}

export function RowMenu({ items, label = 'Row actions' }: { items: MenuItem[]; label?: string }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLSpanElement>(null);
  useEffect(() => {
    if (!open) return;
    const onDoc = (e: MouseEvent) => {
      if (!ref.current?.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    document.addEventListener('mousedown', onDoc);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDoc);
      document.removeEventListener('keydown', onKey);
    };
  }, [open]);
  return (
    <span className="tz-menu-wrap" ref={ref}>
      <button type="button" className="tz-icon-btn" aria-label={label} aria-haspopup="menu" aria-expanded={open} onClick={() => setOpen((v) => !v)}>
        <MoreHorizontal />
      </button>
      {open && (
        <div className="tz-menu" role="menu">
          {items.map((item) => {
            const Icon = item.icon;
            const body = (
              <>
                {Icon ? <Icon aria-hidden /> : null}
                {item.label}
              </>
            );
            return item.href ? (
              <Link key={item.label} href={item.href} role="menuitem" onClick={() => setOpen(false)}>
                {body}
              </Link>
            ) : (
              <button
                key={item.label}
                type="button"
                role="menuitem"
                data-tone={item.tone}
                disabled={item.disabled}
                onClick={() => {
                  setOpen(false);
                  item.onClick?.();
                }}
              >
                {body}
              </button>
            );
          })}
        </div>
      )}
    </span>
  );
}

/* ---------- drawer / dialog ---------- */

function useEscape(open: boolean, onClose: () => void) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);
}

export function Drawer({
  open,
  onClose,
  title,
  subtitle,
  children,
  footer,
  width = 480,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  width?: number;
}) {
  useEscape(open, onClose);
  if (!open) return null;
  return (
    <div className="adm-scrim" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <aside role="dialog" aria-modal="true" aria-label={title} className="adm-drawer" style={{ maxWidth: width }}>
        <header className="adm-drawer-head">
          <div style={{ minWidth: 0 }}>
            <h2>{title}</h2>
            {subtitle ? <p>{subtitle}</p> : null}
          </div>
          <button type="button" className="tz-icon-btn" onClick={onClose} aria-label="Close panel">
            <X />
          </button>
        </header>
        <div className="adm-drawer-body">{children}</div>
        {footer ? <footer className="adm-drawer-foot">{footer}</footer> : null}
      </aside>
    </div>
  );
}

export function ConfirmDialog({
  open,
  title,
  children,
  confirmLabel = 'Confirm',
  tone = 'danger',
  busy,
  onConfirm,
  onCancel,
}: {
  open: boolean;
  title: string;
  children: ReactNode;
  confirmLabel?: string;
  tone?: 'danger' | 'primary';
  busy?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  useEscape(open, onCancel);
  if (!open) return null;
  return (
    <div className="adm-scrim" data-center="true" onMouseDown={(e) => e.target === e.currentTarget && onCancel()}>
      <div role="alertdialog" aria-modal="true" aria-label={title} className="adm-dialog">
        <header className="adm-dialog-head">
          <h2>{title}</h2>
        </header>
        <div className="adm-dialog-body">{children}</div>
        <footer className="adm-dialog-foot">
          <Btn onClick={onCancel}>Cancel</Btn>
          <Btn tone={tone} onClick={onConfirm} loading={busy}>
            {confirmLabel}
          </Btn>
        </footer>
      </div>
    </div>
  );
}

/** Tiny hook: holds the item awaiting confirmation. */
export function usePending<T>() {
  const [pending, setPending] = useState<T | null>(null);
  return { pending, ask: setPending, clear: () => setPending(null) };
}

/* ---------- form field wrapper ---------- */

export function Field({ label, hint, error, required, children }: { label: string; hint?: ReactNode; error?: string; required?: boolean; children: ReactNode }) {
  return (
    <label className="adm-field">
      <span className="adm-label">
        {label}
        {required ? <i aria-hidden>*</i> : null}
      </span>
      {children}
      {hint ? <span className="adm-hint">{hint}</span> : null}
      {error ? <span className="adm-err">{error}</span> : null}
    </label>
  );
}

export function SwitchRow({ title, help, checked, onChange }: { title: string; help?: string; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <div className="adm-inline-switch">
      <div>
        <strong>{title}</strong>
        {help ? <span>{help}</span> : null}
      </div>
      <Switch checked={checked} onChange={onChange} label={title} />
    </div>
  );
}

/* ---------- settings primitives ---------- */

export function SettingGroup({ title, description, children, id }: { title: string; description?: string; children: ReactNode; id?: string }) {
  return (
    <section className="adm-group" id={id}>
      <header className="adm-group-head">
        <h2>{title}</h2>
        {description ? <p>{description}</p> : null}
      </header>
      {children}
    </section>
  );
}

export function SettingRow({ label, help, children }: { label: string; help?: ReactNode; children: ReactNode }) {
  return (
    <div className="adm-setting">
      <div>
        <div className="adm-setting-label">{label}</div>
        {help ? <p className="adm-setting-help">{help}</p> : null}
      </div>
      <div className="adm-setting-ctl">{children}</div>
    </div>
  );
}

/* ---------- one-time secret ---------- */

export function SecretReveal({ title, secret, note, lines, onDismiss, onCopied }: { title: string; secret?: string; note?: string; lines?: string[]; onDismiss: () => void; onCopied?: () => void }) {
  return (
    <div className="adm-banner" data-tone="amber" role="alert">
      <AlertTriangle aria-hidden />
      <div>
        <b>{title}</b>
        {note ? <div style={{ marginTop: 2 }}>{note}</div> : null}
        {lines?.map((l) => (
          <div key={l} style={{ marginTop: 2 }}>
            {l}
          </div>
        ))}
        {secret ? (
          <div className="adm-secret">
            <code>{secret}</code>
            <CopyIconButton text={secret} onCopied={onCopied} />
          </div>
        ) : null}
      </div>
      <button type="button" className="adm-banner-x" onClick={onDismiss} aria-label="Dismiss message">
        <X />
      </button>
    </div>
  );
}

/* ---------- sparkline ---------- */

export function Spark({ data, tone = 'accent' }: { data: number[]; tone?: 'accent' | 'green' | 'amber' | 'red' }) {
  const path = useMemo(() => {
    const s = data.length > 1 ? data : [0, 0];
    const max = Math.max(...s);
    const min = Math.min(...s);
    const span = max - min || 1;
    const pts = s.map((v, i) => [(i / (s.length - 1)) * 100, 4 + (1 - (v - min) / span) * 26] as const);
    const line = pts.map(([x, y], i) => `${i ? 'L' : 'M'}${x.toFixed(2)} ${y.toFixed(2)}`).join(' ');
    return { line, area: `${line} L100 34 L0 34 Z` };
  }, [data]);
  return (
    <svg className="adm-spark" viewBox="0 0 100 34" preserveAspectRatio="none" style={{ ['--c' as string]: `var(--${tone})` }} aria-hidden>
      <path className="a" d={path.area} />
      <path className="l" d={path.line} />
    </svg>
  );
}
