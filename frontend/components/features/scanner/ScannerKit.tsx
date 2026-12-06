'use client';

import './scanner.css';
import {
  Fragment,
  KeyboardEvent,
  ReactNode,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useQuery } from '@tanstack/react-query';
import {
  AlertTriangle,
  ChevronLeft,
  ChevronRight,
  Download,
  File as FileIcon,
  Plus,
  RefreshCw,
  Search,
  SearchX,
  Upload,
  X,
} from 'lucide-react';
import {
  Card,
  EmptyBlock,
  RelTime,
  SEVERITY_ORDER,
  SeverityBar,
  SeverityCounts,
  SkeletonRows,
  StatusDot,
  StripCell,
  Tag,
} from '@/components/features/scans/TriageKit';
import { formatDate, formatDuration } from '@/lib/utils/formatters';

/** Local presentation helpers shared by the scanner-family pages only. */

export { Card, EmptyBlock, RelTime, SeverityBar, SeverityCounts, StatusDot, StripCell, Tag };
export { CodeBlock, CopyButton, SeverityChip } from '@/components/features/scans/TriageKit';

/* ------------------------------------------------------------------ */
/* small atoms                                                         */
/* ------------------------------------------------------------------ */

export type BandTone = 'green' | 'blue' | 'amber' | 'red' | undefined;

export function bandTone(band?: string | null): BandTone {
  switch ((band || '').toLowerCase()) {
    case 'clean':
      return 'green';
    case 'minor concerns':
      return 'blue';
    case 'notable concerns':
      return 'amber';
    case 'significant concerns':
      return 'red';
    default:
      return undefined;
  }
}

/** Severity chip that keeps the original label ("unknown" stays "unknown" instead of collapsing to "info"). */
export function Sev({ severity, score }: { severity: unknown; score?: number | null }) {
  const raw = String(severity ?? 'info').toLowerCase();
  const key = (SEVERITY_ORDER as readonly string[]).includes(raw) ? raw : 'info';
  return (
    <span className="tz-sev" data-sev={key}>
      {raw}
      {typeof score === 'number' ? ` ${score.toFixed(1)}` : ''}
    </span>
  );
}

const TIER_TONE: Record<string, 'red' | 'amber' | undefined> = { confirmed: 'red', needs_review: 'amber' };
const TIER_TEXT: Record<string, string> = { confirmed: 'Confirmed', needs_review: 'Needs review', advisory: 'Advisory', suppressed: 'Hidden signal' };
export function TierTag({ tier, title }: { tier?: string; title?: string }) {
  const key = tier || 'needs_review';
  return (
    <Tag tone={TIER_TONE[key]} title={title}>
      {TIER_TEXT[key] || key}
    </Tag>
  );
}

export function RiskCell({ score, band }: { score?: number | null; band?: string | null }) {
  if (typeof score !== 'number') return <span className="tz-muted">-</span>;
  return (
    <div className="sk-risk" data-band={(band || '').toLowerCase()} title={`${score}/100${band ? ` - ${band}` : ''}`}>
      <b>{score}</b>
      {band && <small className="sk-band" style={{ marginTop: 0 }}>{band.replace(' concerns', '')}</small>}
    </div>
  );
}

export function Num({ value, tone }: { value?: number | null; tone?: 'red' | 'amber' }) {
  if (typeof value !== 'number') return <span className="tz-muted">-</span>;
  return (
    <span style={tone && value > 0 ? { color: tone === 'red' ? 'var(--red)' : 'var(--amber)' } : value === 0 ? { opacity: 0.55 } : undefined}>
      {value.toLocaleString()}
    </span>
  );
}

export function Mono({ children, title }: { children: ReactNode; title?: string }) {
  return (
    <span className="tz-mono sk-wrap" title={title}>
      {children}
    </span>
  );
}

export function Truncate({ children, title, mono }: { children: ReactNode; title?: string; mono?: boolean }) {
  return (
    <span className={`tz-ellipsis${mono ? ' tz-mono' : ''}`} style={{ maxWidth: 360 }} title={title ?? (typeof children === 'string' ? children : undefined)}>
      {children}
    </span>
  );
}

/* ------------------------------------------------------------------ */
/* generic list page                                                   */
/* ------------------------------------------------------------------ */

export interface Col<T> {
  key: string;
  header: ReactNode;
  cell: (row: T, index: number) => ReactNode;
  num?: boolean;
  className?: string;
}

export interface StripSpec {
  label: string;
  value: ReactNode;
  sub?: ReactNode;
  tone?: 'red' | 'amber' | 'green';
}

const STATUS_ORDER = ['running', 'pending', 'completed', 'failed'];

export function ScannerList<T extends { status?: string | null }>({
  noun,
  rows,
  rowId,
  rowHref,
  columns,
  strip,
  searchText,
  searchPlaceholder,
  newHref,
  newLabel,
  isLoading,
  isError,
  error,
  onRetry,
  emptyIcon,
  emptyText,
  stripLabel,
}: {
  noun: string;
  rows: T[];
  rowId: (row: T) => string;
  rowHref: (row: T) => string;
  columns: Col<T>[];
  strip: StripSpec[];
  searchText: (row: T) => string;
  searchPlaceholder: string;
  newHref: string;
  newLabel: string;
  isLoading: boolean;
  isError?: boolean;
  error?: unknown;
  onRetry?: () => void;
  emptyIcon: React.ComponentType<{ className?: string }>;
  emptyText: string;
  stripLabel: string;
}) {
  const router = useRouter();
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [pageSize, setPageSize] = useState(20);
  const [page, setPage] = useState(0);

  const counts = useMemo(() => {
    const c: Record<string, number> = {};
    rows.forEach((r) => {
      const s = String(r.status || 'unknown').toLowerCase();
      c[s] = (c[s] || 0) + 1;
    });
    return c;
  }, [rows]);
  const statuses = useMemo(
    () => {
      const rank = (s: string) => (STATUS_ORDER.indexOf(s) < 0 ? 99 : STATUS_ORDER.indexOf(s));
      return Object.keys(counts).sort((a, b) => rank(a) - rank(b) || a.localeCompare(b));
    },
    [counts]
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return rows.filter((r) => {
      if (statusFilter !== 'all' && String(r.status || 'unknown').toLowerCase() !== statusFilter) return false;
      return !q || searchText(r).toLowerCase().includes(q);
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rows, search, statusFilter]);

  useEffect(() => setPage(0), [search, statusFilter, pageSize]);
  const pages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const safePage = Math.min(page, pages - 1);
  const slice = filtered.slice(safePage * pageSize, safePage * pageSize + pageSize);
  const from = filtered.length === 0 ? 0 : safePage * pageSize + 1;
  const to = safePage * pageSize + slice.length;
  const hasFilter = Boolean(search.trim()) || statusFilter !== 'all';
  const errMsg = error instanceof Error ? error.message : 'The scan list could not be loaded.';

  return (
    <>
      <div className="tz-strip" aria-label={stripLabel}>
        {strip.map((s) => (
          <StripCell key={s.label} label={s.label} sub={isLoading ? undefined : s.sub}>
            {isLoading ? (
              <span className="tz-skel" style={{ width: 44, height: 18, marginTop: 2 }} />
            ) : (
              <span style={s.tone && String(s.value) !== '0' ? { color: `var(--${s.tone})` } : undefined}>{s.value}</span>
            )}
          </StripCell>
        ))}
      </div>

      <section className="tz-card" aria-label={`${noun} list`}>
        <div className="tz-toolbar">
          <div className="tz-search">
            <Search aria-hidden />
            <input
              type="text"
              placeholder={searchPlaceholder}
              aria-label={searchPlaceholder}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <div className="tz-group" role="group" aria-label="Filter by status">
            <button type="button" className="tz-chip" aria-pressed={statusFilter === 'all'} onClick={() => setStatusFilter('all')}>
              All <span className="tz-n">{rows.length}</span>
            </button>
            {statuses.map((s) => (
              <button
                key={s}
                type="button"
                className="tz-chip"
                data-st={s}
                aria-pressed={statusFilter === s}
                onClick={() => setStatusFilter(statusFilter === s ? 'all' : s)}
              >
                <span className="tz-dot" />
                {s} <span className="tz-n">{counts[s]}</span>
              </button>
            ))}
          </div>
          {hasFilter && (
            <button
              type="button"
              className="tz-btn"
              onClick={() => {
                setSearch('');
                setStatusFilter('all');
              }}
            >
              <X /> Clear
            </button>
          )}
        </div>

        {isError && rows.length === 0 && !isLoading ? (
          <EmptyBlock icon={AlertTriangle} tone="red" title={`Unable to load ${noun}s`} text={errMsg}>
            {onRetry && (
              <button type="button" className="tz-btn" data-tone="primary" onClick={onRetry}>
                <RefreshCw /> Try again
              </button>
            )}
          </EmptyBlock>
        ) : !isLoading && filtered.length === 0 ? (
          <EmptyBlock
            icon={hasFilter ? SearchX : emptyIcon}
            title={hasFilter ? `No ${noun}s match` : `No ${noun}s yet`}
            text={hasFilter ? 'Nothing matches the current search or status filter. Try widening it.' : emptyText}
          >
            {hasFilter ? (
              <button
                type="button"
                className="tz-btn"
                onClick={() => {
                  setSearch('');
                  setStatusFilter('all');
                }}
              >
                Clear filters
              </button>
            ) : (
              <Link href={newHref} className="tz-btn" data-tone="primary">
                <Plus /> {newLabel}
              </Link>
            )}
          </EmptyBlock>
        ) : (
          <>
            <div className="tz-scroll">
              <table className="tz-table sk-table">
                <thead>
                  <tr>
                    {columns.map((c) => (
                      <th key={c.key} className={c.num ? 'tz-num' : c.className}>
                        {c.header}
                      </th>
                    ))}
                  </tr>
                </thead>
                {isLoading ? (
                  <SkeletonRows rows={8} cols={columns.length} />
                ) : (
                  <tbody>
                    {slice.map((row, i) => {
                      const href = rowHref(row);
                      const go = () => router.push(href);
                      return (
                        <tr
                          key={rowId(row)}
                          className="tz-row"
                          tabIndex={0}
                          onClick={go}
                          onKeyDown={(e: KeyboardEvent) => {
                            if (e.key === 'Enter' && e.target === e.currentTarget) go();
                          }}
                        >
                          {columns.map((c) => (
                            <td key={c.key} className={c.num ? 'tz-num' : c.className}>
                              {c.cell(row, i)}
                            </td>
                          ))}
                        </tr>
                      );
                    })}
                  </tbody>
                )}
              </table>
            </div>
            <div className="tz-foot">
              <span>
                Showing <b>{from}</b>-<b>{to}</b> of <b>{filtered.length}</b> {noun}(s)
                {hasFilter && rows.length !== filtered.length ? ` (filtered from ${rows.length})` : ''}
              </span>
              <span className="tz-pager">
                <label className="tz-muted" style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                  Rows
                  <select
                    aria-label="Rows per page"
                    value={pageSize}
                    onChange={(e) => setPageSize(Number(e.target.value))}
                    style={{ height: 28, fontSize: 12, width: 64 }}
                  >
                    {[20, 50, 100].map((n) => (
                      <option key={n} value={n}>
                        {n}
                      </option>
                    ))}
                  </select>
                </label>
                <button type="button" className="tz-btn" disabled={safePage <= 0} onClick={() => setPage(safePage - 1)}>
                  <ChevronLeft /> Previous
                </button>
                <button type="button" className="tz-btn" disabled={safePage >= pages - 1} onClick={() => setPage(safePage + 1)}>
                  Next <ChevronRight />
                </button>
              </span>
            </div>
          </>
        )}
      </section>
    </>
  );
}

/** Name cell: link to the scan, with a secondary line. */
export function NameCell({ href, name, sub, tag, mono = true }: { href: string; name: string; sub?: ReactNode; tag?: ReactNode; mono?: boolean }) {
  return (
    <div style={{ minWidth: 0 }}>
      <Link href={href} className={`sk-name${mono ? ' tz-mono' : ''}`} title={name} onClick={(e) => e.stopPropagation()}>
        {name}
      </Link>
      {(sub || tag) && (
        <span className="tz-cell-sub sk-inline" style={{ display: 'flex' }}>
          {tag}
          {sub}
        </span>
      )}
    </div>
  );
}

export function NewScanButton({ href, label, icon: Icon = Upload }: { href: string; label: string; icon?: React.ComponentType<{ className?: string }> }) {
  return (
    <Link href={href} className="tz-btn" data-tone="primary" style={{ height: 34, padding: '0 14px' }}>
      <Icon />
      {label}
    </Link>
  );
}

/* ------------------------------------------------------------------ */
/* detail page                                                         */
/* ------------------------------------------------------------------ */

export function DetailSkeleton() {
  return (
    <div className="tz-stack" aria-busy="true" aria-label="Loading scan">
      <div className="tz-strip">
        {[0, 1, 2, 3, 4].map((i) => (
          <div key={i} className="tz-strip-cell">
            <span className="tz-skel" style={{ width: 70, height: 9 }} />
            <span className="tz-skel" style={{ width: 90, height: 18, marginTop: 10 }} />
          </div>
        ))}
      </div>
      <div className="tz-card">
        <div className="tz-card-body" style={{ display: 'grid', gap: 12 }}>
          {[92, 80, 64, 86, 70].map((w, i) => (
            <span key={i} className="tz-skel" style={{ width: `${w}%`, height: 11 }} />
          ))}
        </div>
      </div>
    </div>
  );
}

export function NotFoundCard({ noun }: { noun: string }) {
  return (
    <section className="tz-card">
      <EmptyBlock icon={SearchX} title={`${noun} not found`} text="It may have been deleted, or the link is wrong." />
    </section>
  );
}

export function DownloadButton({ onClick, busy, label = 'Download Report' }: { onClick: () => void; busy: boolean; label?: string }) {
  return (
    <button type="button" className="tz-btn" onClick={onClick} disabled={busy}>
      <Download />
      {busy ? 'Preparing...' : label}
    </button>
  );
}

export function HeaderActions({
  status,
  children,
}: {
  status: string;
  children?: ReactNode;
}) {
  return (
    <div className="tz-group" style={{ gap: 10 }}>
      {children}
      <StatusDot status={status} />
    </div>
  );
}

export function ProgressPanel({ stage, percentage, noun = 'Scan' }: { stage?: string; percentage?: number; noun?: string }) {
  const pct = Math.max(0, Math.min(100, Number(percentage ?? 0)));
  return (
    <section className="tz-card" data-st="running" aria-live="polite">
      <div className="sk-progress">
        <div className="sk-progress-top">
          <span>
            {noun} in progress - <b style={{ fontWeight: 500 }}>{stage || 'processing'}...</b>
          </span>
          <b>{Math.round(pct)}%</b>
        </div>
        <div className="tz-meter sk-meter-lg" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(pct)}>
          <i style={{ width: `${pct}%` }} />
        </div>
      </div>
    </section>
  );
}

export function FailedPanel({ noun = 'Scan', error }: { noun?: string; error?: string }) {
  return (
    <div className="tz-note" data-tone="red" role="alert" style={{ display: 'flex', gap: 10, alignItems: 'flex-start' }}>
      <AlertTriangle style={{ width: 16, height: 16, color: 'var(--red)', flex: 'none', marginTop: 2 }} />
      <span>
        <strong>{noun} failed:</strong> {error || 'Unknown error'}
      </span>
    </div>
  );
}

export function Notice({ tone = 'amber', children }: { tone?: 'amber' | 'red' | 'accent' | 'green'; children: ReactNode }) {
  return (
    <div className="tz-note" data-tone={tone} role="status">
      {children}
    </div>
  );
}

export interface SummaryProps {
  status: string;
  target: string;
  createdAt?: number | string;
  updatedAt?: number | string;
  riskScore?: number | null;
  riskLabel?: string;
  riskBand?: string | null;
  findingCount?: number;
  counts?: Record<string, number>;
  extra?: { label: string; value: ReactNode; sub?: ReactNode }[];
  summaryText?: string;
  /** Measured analysis time. Preferred over the created/updated difference. */
  durationMs?: number;
}

export function SummaryStrip({ status, target, createdAt, updatedAt, riskScore, riskLabel = 'Risk score', riskBand, findingCount, counts, extra, summaryText, durationMs }: SummaryProps) {
  const dur =
    typeof durationMs === 'number'
      ? durationMs < 1000
        ? `${Math.max(1, Math.round(durationMs))} ms`
        : formatDuration(Math.round(durationMs / 1000))
      : createdAt !== undefined && updatedAt !== undefined && status === 'completed' && Number(updatedAt) >= Number(createdAt)
      ? formatDuration(Math.round(Number(updatedAt) - Number(createdAt)))
      : null;
  const hasCounts = counts && SEVERITY_ORDER.some((s) => (counts[s] || 0) > 0);
  return (
    <div className="tz-strip" aria-label="Scan summary">
      <StripCell label="Status" small sub={createdAt !== undefined ? <RelTime value={createdAt as number | string} /> : undefined}>
        <StatusDot status={status} />
      </StripCell>
      <StripCell label="Target" small wide sub={[summaryText, dur ? `took ${dur}` : null].filter(Boolean).join(' - ') || undefined}>
        <span className="tz-ellipsis tz-mono" title={target} style={{ fontSize: 13 }}>
          {target}
        </span>
      </StripCell>
      {typeof riskScore === 'number' && (
        <StripCell label={riskLabel}>
          <div className="sk-risk-gauge">
            <b>{riskScore}</b>
            <span>/ 100</span>
          </div>
          {riskBand && (
            <div className="sk-band" data-band={riskBand.toLowerCase()}>
              {riskBand.replace(' concerns', '')}
            </div>
          )}
        </StripCell>
      )}
      {typeof findingCount === 'number' && (
        <StripCell label="Findings" wide={Boolean(hasCounts)} sub={hasCounts ? undefined : 'No severity data'}>
          <span style={{ display: 'flex', alignItems: 'baseline', gap: 12 }}>
            {findingCount.toLocaleString()}
            {hasCounts && counts && (
              <span style={{ flex: 1, minWidth: 0 }}>
                <SeverityBar counts={counts} />
              </span>
            )}
          </span>
          {hasCounts && counts && <SeverityCounts counts={counts} />}
        </StripCell>
      )}
      {extra?.map((e) => (
        <StripCell key={e.label} label={e.label} sub={e.sub}>
          {e.value}
        </StripCell>
      ))}
    </div>
  );
}

export interface AiReviewShape {
  available: boolean;
  provider: string;
  professional_summary: string;
  workflow_assessment: string;
  top_actions?: string[];
}

export function AiReviewCard({ review, children }: { review: AiReviewShape; children?: ReactNode }) {
  return (
    <Card
      title="AI Evidence Review"
      aside={<Tag tone={review.available ? 'accent' : undefined}>{review.available ? review.provider : 'deterministic'}</Tag>}
    >
      <p className="tz-lead" style={{ color: 'rgb(var(--c-text))' }}>
        {review.professional_summary}
      </p>
      {review.workflow_assessment && (
        <p className="tz-lead" style={{ marginTop: 8 }}>
          {review.workflow_assessment}
        </p>
      )}
      {review.top_actions && review.top_actions.length > 0 && (
        <div className="sk-actions-list">
          <span className="tz-label" style={{ margin: 0 }}>
            Recommended actions
          </span>
          {review.top_actions.map((a, i) => (
            <p key={i} className="sk-action-item">
              {a}
            </p>
          ))}
        </div>
      )}
      {children}
    </Card>
  );
}

/** Label + value block used inside expanded finding rows. */
export function Block({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="sk-block">
      <span className="tz-label">{label}</span>
      {children}
    </div>
  );
}

export function ExtLink({ href }: { href: string }) {
  return (
    <a href={href} target="_blank" rel="noopener noreferrer" className="sk-link tz-mono" style={{ overflowWrap: 'anywhere' }}>
      {href}
    </a>
  );
}

/* ------------------------------------------------------------------ */
/* findings filter bar + expandable table                              */
/* ------------------------------------------------------------------ */

export function FilterBar({
  search,
  onSearch,
  placeholder,
  severities,
  counts,
  severity,
  onSeverity,
  children,
  shown,
  total,
}: {
  search: string;
  onSearch: (v: string) => void;
  placeholder: string;
  severities?: readonly string[];
  counts?: Record<string, number>;
  severity?: string;
  onSeverity?: (v: string) => void;
  children?: ReactNode;
  shown: number;
  total: number;
}) {
  return (
    <div className="sk-filterbar">
      <div className="tz-search" style={{ flex: '1 1 220px', maxWidth: 340 }}>
        <Search aria-hidden />
        <input type="text" placeholder={placeholder} aria-label={placeholder} value={search} onChange={(e) => onSearch(e.target.value)} />
      </div>
      {severities && onSeverity && (
        <div className="tz-group" role="group" aria-label="Severity filter">
          {severities.map((sev) => (
            <button
              key={sev}
              type="button"
              className="tz-chip"
              data-sev={sev}
              aria-pressed={severity === sev}
              onClick={() => onSeverity(severity === sev ? 'all' : sev)}
            >
              <span className="tz-dot" />
              {sev} <span className="tz-n">{counts?.[sev] || 0}</span>
            </button>
          ))}
        </div>
      )}
      {children}
      <span className="sk-count">
        {shown === total ? `${total} finding(s)` : `${shown} of ${total} finding(s)`}
      </span>
    </div>
  );
}

export function ChipGroup<V extends string>({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: V;
  options: { id: V; label: string; n?: number }[];
  onChange: (v: V) => void;
}) {
  return (
    <div className="tz-group" role="group" aria-label={label}>
      {options.map((o) => (
        <button key={o.id} type="button" className="tz-chip" aria-pressed={value === o.id} onClick={() => onChange(o.id)}>
          {o.label}
          {typeof o.n === 'number' && <span className="tz-n">{o.n}</span>}
        </button>
      ))}
    </div>
  );
}

export function CategoryTiles({
  items,
  active,
  onToggle,
}: {
  items: { id: string; label: string; count: number; icon?: React.ComponentType<{ className?: string }>; hint?: string }[];
  active: string | null;
  onToggle: (id: string) => void;
}) {
  return (
    <div className="sk-tiles">
      {items.map((it) => {
        const Icon = it.icon || AlertTriangle;
        return (
          <button key={it.id} type="button" className="sk-tile" aria-pressed={active === it.id} onClick={() => onToggle(it.id)} title={it.hint}>
            <span className="sk-tile-top">
              <Icon />
              <span>{it.label}</span>
            </span>
            <b>{it.count}</b>
            {it.hint && <small>{it.hint}</small>}
          </button>
        );
      })}
    </div>
  );
}

export function ExpandTable<T>({
  rows,
  columns,
  rowKey,
  renderDetail,
  empty = 'No findings match the current filters.',
  minWidth = 760,
  maxHeight,
  label,
}: {
  rows: T[];
  columns: Col<T>[];
  rowKey: (row: T, index: number) => string;
  renderDetail?: (row: T) => ReactNode;
  empty?: ReactNode;
  minWidth?: number;
  maxHeight?: number | string;
  label: string;
}) {
  const [open, setOpen] = useState<string | null>(null);
  const expandable = Boolean(renderDetail);
  const ref = useRef<HTMLDivElement>(null);
  if (rows.length === 0) {
    return (
      <EmptyBlock icon={SearchX} title="No results" text={typeof empty === 'string' ? empty : undefined}>
        {typeof empty === 'string' ? null : empty}
      </EmptyBlock>
    );
  }
  return (
    <div className="tz-scroll" ref={ref} style={maxHeight ? { maxHeight } : undefined}>
      <table className="tz-table sk-table" style={{ ['--sk-min' as string]: `${minWidth}px` }} aria-label={label}>
        <thead>
          <tr>
            {expandable && (
              <th className="sk-col-chev">
                <span className="sr-only">Expand</span>
              </th>
            )}
            {columns.map((c) => (
              <th key={c.key} className={c.num ? 'tz-num' : c.className}>
                {c.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, i) => {
            const k = rowKey(row, i);
            const isOpen = open === k;
            const toggle = () => setOpen(isOpen ? null : k);
            return (
              <Fragment key={k}>
                <tr
                  className="tz-row"
                  style={expandable ? undefined : { cursor: 'default' }}
                  tabIndex={expandable ? 0 : undefined}
                  aria-expanded={expandable ? isOpen : undefined}
                  onClick={expandable ? toggle : undefined}
                  onKeyDown={
                    expandable
                      ? (e) => {
                          if ((e.key === 'Enter' || e.key === ' ') && e.target === e.currentTarget) {
                            e.preventDefault();
                            toggle();
                          }
                        }
                      : undefined
                  }
                >
                  {expandable && (
                    <td className="sk-col-chev">
                      <ChevronRight aria-hidden />
                    </td>
                  )}
                  {columns.map((c) => (
                    <td key={c.key} className={c.num ? 'tz-num' : c.className}>
                      {c.cell(row, i)}
                    </td>
                  ))}
                </tr>
                {expandable && isOpen && (
                  <tr className="sk-detail-row">
                    <td colSpan={columns.length + 1}>
                      <div className="sk-detail">{renderDetail!(row)}</div>
                    </td>
                  </tr>
                )}
              </Fragment>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

/** Compact record table (read-only, no expansion), e.g. workbook sheets or trust scores. */
export function MiniTable({ headers, rows, minWidth = 520 }: { headers: ReactNode[]; rows: ReactNode[][]; minWidth?: number }) {
  return (
    <div className="tz-scroll" style={{ maxHeight: 340 }}>
      <table className="tz-table sk-table" style={{ ['--sk-min' as string]: `${minWidth}px` }}>
        <thead>
          <tr>
            {headers.map((h, i) => (
              <th key={i}>{h}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i}>
              {r.map((c, j) => (
                <td key={j} style={{ verticalAlign: 'top' }}>
                  {c}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Counts per severity for a list of rows, normalised to lower-case keys. */
export function countBy<T>(rows: T[], pick: (r: T) => string | undefined): Record<string, number> {
  const out: Record<string, number> = {};
  rows.forEach((r) => {
    const k = String(pick(r) || 'info').toLowerCase();
    out[k] = (out[k] || 0) + 1;
  });
  return out;
}

export function absTime(value: number | string | undefined) {
  return value === undefined ? '-' : formatDate(value, 'PPpp');
}

/* ------------------------------------------------------------------ */
/* upload pages                                                        */
/* ------------------------------------------------------------------ */

export function UploadLayout({ main, aside }: { main: ReactNode; aside: ReactNode }) {
  return (
    <div className="sk-upload">
      <div className="sk-upload-main">{main}</div>
      <aside className="sk-upload-aside">{aside}</aside>
    </div>
  );
}

export function SegTabs<V extends string>({
  label,
  value,
  options,
  onChange,
  disabled,
}: {
  label: string;
  value: V;
  options: { id: V; label: string; icon?: React.ComponentType<{ className?: string }> }[];
  onChange: (v: V) => void;
  disabled?: boolean;
}) {
  return (
    <div className="sk-seg" role="group" aria-label={label}>
      {options.map((o) => {
        const Icon = o.icon;
        return (
          <button key={o.id} type="button" aria-pressed={value === o.id} disabled={disabled} onClick={() => onChange(o.id)}>
            {Icon && <Icon />}
            {o.label}
          </button>
        );
      })}
    </div>
  );
}

function fmtSize(bytes: number) {
  if (bytes >= 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(2)} MB`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}

export function DropZone({
  file,
  onFile,
  accept,
  prompt,
  hint,
  formats,
  icon: Icon = Upload,
  disabled,
  maxHint,
}: {
  file: File | null;
  onFile: (f: File | null) => void;
  accept?: string;
  prompt: string;
  hint?: string;
  formats?: string[];
  icon?: React.ComponentType<{ className?: string }>;
  disabled?: boolean;
  maxHint?: string;
}) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [over, setOver] = useState(false);
  const pick = () => !disabled && inputRef.current?.click();
  return (
    <div
      className="sk-drop"
      data-over={over}
      data-has-file={Boolean(file)}
      role={file ? undefined : 'button'}
      tabIndex={file ? undefined : 0}
      aria-label={file ? undefined : prompt}
      onClick={file ? undefined : pick}
      onKeyDown={(e) => {
        if (!file && (e.key === 'Enter' || e.key === ' ')) {
          e.preventDefault();
          pick();
        }
      }}
      onDrop={(e) => {
        e.preventDefault();
        setOver(false);
        const dropped = e.dataTransfer.files[0];
        if (dropped && !disabled) onFile(dropped);
      }}
      onDragOver={(e) => {
        e.preventDefault();
        setOver(true);
      }}
      onDragLeave={() => setOver(false)}
    >
      <span className="sk-drop-ico">{file ? <FileIcon /> : <Icon />}</span>
      {file ? (
        <>
          <h3 title={file.name}>{file.name}</h3>
          <p>{fmtSize(file.size)} - ready to scan</p>
          <button type="button" className="tz-btn" onClick={() => onFile(null)} disabled={disabled}>
            <X /> Remove file
          </button>
        </>
      ) : (
        <>
          <h3>{prompt}</h3>
          <p>
            or <span className="sk-link">browse files</span>
            {maxHint ? ` - ${maxHint}` : ''}
          </p>
          {hint && <p>{hint}</p>}
          {formats && formats.length > 0 && (
            <div className="sk-formats">
              {formats.map((f) => (
                <Tag key={f}>{f}</Tag>
              ))}
            </div>
          )}
        </>
      )}
      <input
        ref={inputRef}
        type="file"
        className="hidden"
        style={{ display: 'none' }}
        accept={accept}
        onChange={(e) => {
          const f = e.target.files?.[0];
          if (f) onFile(f);
          e.target.value = '';
        }}
      />
    </div>
  );
}

export function UploadProgress({ value }: { value: number }) {
  return (
    <div className="tz-note" data-tone="accent" aria-live="polite">
      <div className="sk-progress-top" style={{ marginBottom: 8 }}>
        <span>Uploading...</span>
        <b>{Math.round(value)}%</b>
      </div>
      <div className="tz-meter sk-meter-lg" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(value)}>
        <i style={{ width: `${Math.max(0, Math.min(100, value))}%`, background: 'var(--accent)' }} />
      </div>
    </div>
  );
}

export function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return (
    <label className="tz-field" style={{ marginBottom: 0 }}>
      <span>{label}</span>
      {children}
      {hint && <p className="sk-hint">{hint}</p>}
    </label>
  );
}

export function CheckRow({
  checked,
  onChange,
  disabled,
  title,
  text,
}: {
  checked: boolean;
  onChange: (v: boolean) => void;
  disabled?: boolean;
  title: string;
  text: ReactNode;
}) {
  return (
    <label className="sk-check">
      <input type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
      <div>
        <b>{title}</b>
        <span>{text}</span>
      </div>
    </label>
  );
}

export function WhatItChecks({ title = 'What this checks', children }: { title?: string; children: ReactNode }) {
  return (
    <Card title={title}>
      {typeof children === 'string' ? <p className="tz-lead" style={{ fontSize: 13 }}>{children}</p> : children}
    </Card>
  );
}

export function Points({ items }: { items: ReactNode[] }) {
  return (
    <ul className="sk-points">
      {items.map((it, i) => (
        <li key={i}>
          <span>{it}</span>
        </li>
      ))}
    </ul>
  );
}

interface RecentItem {
  status?: string | null;
  created_at?: number | string;
  file_path?: string;
  [k: string]: unknown;
}

/** Recent scans of the same family, from the same cached query the old history hero used. */
export function RecentScans({
  queryKey,
  fetcher,
  hrefFor,
  nameFor,
}: {
  queryKey: string;
  fetcher: () => Promise<unknown>;
  hrefFor: (row: RecentItem) => string;
  nameFor?: (row: RecentItem) => string;
}) {
  const { data, isLoading } = useQuery({ queryKey: ['history-hero', queryKey], queryFn: fetcher, staleTime: 15_000, retry: 0 });
  const list = (Array.isArray(data) ? (data as RecentItem[]) : []).slice(0, 6);
  return (
    <Card title="Recent scans" bodyClass="">
      {isLoading ? (
        <div className="sk-side-empty">
          <span className="tz-skel" style={{ width: '70%', marginBottom: 10 }} />
          <span className="tz-skel" style={{ width: '50%' }} />
        </div>
      ) : list.length === 0 ? (
        <div className="sk-side-empty">Nothing scanned yet. Your first result will appear here.</div>
      ) : (
        <div className="sk-side-list">
          {list.map((r, i) => {
            const name = nameFor ? nameFor(r) : String(r.file_path || 'scan');
            return (
              <Link key={i} href={hrefFor(r)} className="sk-side-row">
                <div>
                  <span className="tz-cell-title tz-mono" style={{ fontSize: 12.5 }} title={name}>
                    {name}
                  </span>
                  <span className="tz-cell-sub">
                    <RelTime value={r.created_at as number} />
                  </span>
                </div>
                <StatusDot status={r.status} />
              </Link>
            );
          })}
        </div>
      )}
    </Card>
  );
}
