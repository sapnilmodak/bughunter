'use client';

import './analysis.css';
import { ReactNode } from 'react';
import { AlertTriangle, Info, Minus, Plus, RotateCcw, Search } from 'lucide-react';
import { EmptyBlock } from '@/components/features/scans/TriageKit';

export {
  Card,
  CodeBlock,
  CopyButton,
  EmptyBlock,
  RelTime,
  SeverityBar,
  SeverityChip,
  SeverityCounts,
  SkeletonRows,
  StatusDot,
  StripCell,
  Tag,
  normSeverity,
  pretty,
  statusKey,
} from '@/components/features/scans/TriageKit';

/* ---------- skeletons ---------- */

export function StripSkeleton({ cells = 5 }: { cells?: number }) {
  return (
    <div className="tz-strip" aria-hidden>
      {Array.from({ length: cells }).map((_, i) => (
        <div className="tz-strip-cell" key={i}>
          <span className="tz-skel" style={{ width: 54, height: 9 }} />
          <span className="tz-skel" style={{ width: `${55 + ((i * 17) % 35)}%`, height: 18, marginTop: 10 }} />
        </div>
      ))}
    </div>
  );
}

export function PanelSkeleton({ rows = 6, title = true, minHeight }: { rows?: number; title?: boolean; minHeight?: number }) {
  return (
    <section className="tz-card" aria-hidden style={minHeight ? { minHeight } : undefined}>
      {title && (
        <div className="tz-card-head">
          <span className="tz-skel" style={{ width: 120, height: 11 }} />
        </div>
      )}
      <div className="tz-card-body" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        {Array.from({ length: rows }).map((_, i) => (
          <span key={i} className="tz-skel" style={{ width: `${45 + ((i * 23) % 50)}%`, height: 10 }} />
        ))}
      </div>
    </section>
  );
}

export function TableSkeleton({ rows = 8, cols = 5 }: { rows?: number; cols?: number }) {
  return (
    <div className="an-table-wrap" aria-hidden>
      <table className="tz-table">
        <thead>
          <tr>
            {Array.from({ length: cols }).map((_, c) => (
              <th key={c}>
                <span className="tz-skel" style={{ width: 52, height: 8 }} />
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {Array.from({ length: rows }).map((_, r) => (
            <tr key={r}>
              {Array.from({ length: cols }).map((__, c) => (
                <td key={c}>
                  <span className="tz-skel" style={{ width: `${c === 0 ? 62 : 38 + ((r * 7 + c * 13) % 44)}%` }} />
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/* ---------- states ---------- */

export function ErrorBlock({ title, message, onRetry, children }: { title: string; message?: string; onRetry?: () => void; children?: ReactNode }) {
  return (
    <EmptyBlock icon={AlertTriangle} title={title} text={message} tone="red">
      {onRetry && (
        <button type="button" className="tz-btn" onClick={onRetry}>
          <RotateCcw /> Retry
        </button>
      )}
      {children}
    </EmptyBlock>
  );
}

export function Callout({ tone, icon: Icon = Info, children }: { tone?: 'amber' | 'red' | 'green'; icon?: React.ComponentType<{ className?: string }>; children: ReactNode }) {
  return (
    <div className="an-callout" data-tone={tone} role={tone === 'red' ? 'alert' : undefined}>
      <Icon />
      <div style={{ minWidth: 0 }}>{children}</div>
    </div>
  );
}

export function errMsg(error: unknown, fallback: string): string {
  if (error instanceof Error && error.message) return error.message;
  const m = (error as { message?: string } | null)?.message;
  return m || fallback;
}

/* ---------- controls ---------- */

export interface ChipOption {
  id: string;
  label: string;
  count?: number;
  /** data-st / data-sev attribute value for the coloured dot. */
  dot?: { st?: string; sev?: string };
}

export function Chips({ options, value, onChange, label }: { options: ChipOption[]; value: string; onChange: (id: string) => void; label?: string }) {
  return (
    <div className="tz-group" role="group" aria-label={label}>
      {label && <span className="tz-group-label">{label}</span>}
      {options.map((o) => (
        <button
          key={o.id}
          type="button"
          className="tz-chip"
          aria-pressed={value === o.id}
          data-st={o.dot?.st}
          data-sev={o.dot?.sev}
          onClick={() => onChange(o.id)}
        >
          {o.dot && <span className="tz-dot" />}
          {o.label}
          {o.count !== undefined && <span className="tz-n">{o.count}</span>}
        </button>
      ))}
    </div>
  );
}

export function SearchBox({ value, onChange, placeholder, ariaLabel }: { value: string; onChange: (v: string) => void; placeholder: string; ariaLabel?: string }) {
  return (
    <label className="tz-search">
      <Search aria-hidden />
      <input type="search" value={value} onChange={(e) => onChange(e.target.value)} placeholder={placeholder} aria-label={ariaLabel || placeholder} />
    </label>
  );
}

export interface DetailTab {
  id: string;
  label: string;
  count?: number | string;
}

/** Underlined tab strip (same vocabulary as scans/[id]). */
export function DetailTabs({ tabs, value, onChange, ariaLabel }: { tabs: DetailTab[]; value: string; onChange: (id: string) => void; ariaLabel: string }) {
  return (
    <div className="tz-tabs" role="tablist" aria-label={ariaLabel}>
      {tabs.map((t) => (
        <button key={t.id} type="button" role="tab" aria-selected={value === t.id} className="tz-tab" onClick={() => onChange(t.id)}>
          {t.label}
          {t.count !== undefined && <span className="tz-n">{t.count}</span>}
        </button>
      ))}
    </div>
  );
}

export function Pager({ offset, pageSize, total, onOffset, busy }: { offset: number; pageSize: number; total: number; onOffset: (o: number) => void; busy?: boolean }) {
  const from = total === 0 ? 0 : offset + 1;
  const to = Math.min(total, offset + pageSize);
  return (
    <div className="tz-foot">
      <span>
        Showing <b>{from.toLocaleString()}</b>-<b>{to.toLocaleString()}</b> of <b>{total.toLocaleString()}</b>
      </span>
      <span className="tz-pager">
        <button type="button" className="tz-btn" disabled={offset === 0 || busy} onClick={() => onOffset(Math.max(0, offset - pageSize))}>
          Previous
        </button>
        <button type="button" className="tz-btn" disabled={offset + pageSize >= total || busy} onClick={() => onOffset(offset + pageSize)}>
          Next
        </button>
      </span>
    </div>
  );
}

export function ZoomControls({ onIn, onOut, onReset, label }: { onIn: () => void; onOut: () => void; onReset: () => void; label?: string }) {
  return (
    <div className="an-zoom" role="group" aria-label="Zoom">
      <button type="button" onClick={onOut} aria-label="Zoom out">
        <Minus />
      </button>
      {label && <button type="button" onClick={onReset} aria-label="Reset zoom">{label}</button>}
      <button type="button" onClick={onIn} aria-label="Zoom in">
        <Plus />
      </button>
    </div>
  );
}

/** Ranked horizontal bars (label, track, value). */
export function Bars({ rows, total, color }: { rows: Array<[string, number]>; total?: number; color?: string }) {
  const max = total ?? Math.max(1, ...rows.map((r) => r[1]));
  return (
    <div className="an-bars">
      {rows.map(([label, value]) => (
        <div className="an-bar-row" key={label}>
          <span title={label}>{label.replace(/_/g, ' ')}</span>
          <div className="tz-meter" style={color ? { ['--st' as string]: color } : undefined}>
            <i style={{ width: `${Math.min(100, (value / max) * 100)}%` }} />
          </div>
          <b>{value.toLocaleString()}</b>
        </div>
      ))}
    </div>
  );
}

/** Risk score chip coloured by severity band. */
export function ScoreChip({ score, severity }: { score: number; severity: string }) {
  return (
    <span className="an-score" data-sev={severity} title={`Risk ${score} (${severity})`}>
      {score}
    </span>
  );
}

export function scoreSeverity(score: number): string {
  if (score >= 85) return 'critical';
  if (score >= 65) return 'high';
  if (score >= 40) return 'medium';
  if (score > 0) return 'low';
  return 'info';
}

/** Pressable option cards (analysis type, profile ...). */
export function OptionGrid<T extends string>({ options, value, onChange, label }: { options: Array<{ value: T; label?: string; hint?: string }>; value: T; onChange: (v: T) => void; label?: string }) {
  return (
    <div className="an-opts" role="group" aria-label={label}>
      {options.map((o) => (
        <button key={o.value} type="button" className="an-opt" aria-pressed={value === o.value} onClick={() => onChange(o.value)}>
          <b>{o.label ?? o.value}</b>
          {o.hint && <span>{o.hint}</span>}
        </button>
      ))}
    </div>
  );
}
