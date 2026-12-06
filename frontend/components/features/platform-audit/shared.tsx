'use client';

import { ReactNode, useEffect, useRef, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { GlassCard } from '@/components/ui/GlassCard';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Page, PLATFORM_AUDIT_PERMISSIONS, platformAuditApi } from '@/lib/api/platform-audit';
import { downloadBlob, ExportColumn, fetchAllPages, toCsv } from '@/lib/platform-audit/export';
import { useUIStore } from '@/lib/store/uiStore';

export const PAGE_SIZE = 25;

export const SEV: Record<string, string> = {
  critical: 'text-red-300 border-red-400/35 bg-red-500/10',
  high: 'text-orange-300 border-orange-400/35 bg-orange-500/10',
  medium: 'text-amber-300 border-amber-400/35 bg-amber-500/10',
  low: 'text-cyan-300 border-cyan-400/35 bg-cyan-500/10',
  info: 'text-text-secondary border-veil/15 bg-veil/5',
};

const NEUTRAL = 'text-text-secondary border-veil/15 bg-veil/5';
const GOOD = 'text-emerald-300 border-emerald-400/35 bg-emerald-500/10';
const WARN = 'text-amber-300 border-amber-400/35 bg-amber-500/10';
const BAD = 'text-red-300 border-red-400/35 bg-red-500/10';

/** Colour by status/verification vocabulary used by the audit backend. */
export function toneFor(value: string | null | undefined): string {
  const v = (value || '').toUpperCase();
  if (['IMPLEMENTED_AND_VERIFIED', 'VERIFIED_MANUAL', 'VERIFIED_STATIC', 'VERIFIED_RELATIONSHIP', 'COMPLETED', 'CURRENT', 'RESOLVED'].includes(v)) return GOOD;
  if (['BROKEN', 'FAILED', 'MISSING', 'STALE_REVIEW', 'STALE', 'SIMULATED_RELATIONSHIP'].includes(v)) return BAD;
  if (['PARTIALLY_IMPLEMENTED', 'INFERRED', 'INFERRED_RELATIONSHIP', 'UNVERIFIED', 'UNVERIFIED_RELATIONSHIP', 'UI_ONLY', 'IMPLEMENTED_UNVERIFIED', 'RUNNING', 'PARTIALLY_COMPLETED', 'ACCEPTED_RISK'].includes(v)) return WARN;
  return NEUTRAL;
}

export function Badge({ children, tone }: { children: ReactNode; tone?: string }) {
  return <span className={`inline-block whitespace-nowrap rounded-full border px-2 py-0.5 text-xs ${tone || NEUTRAL}`}>{children}</span>;
}

export function StatusBadge({ value }: { value: string | null | undefined }) {
  return value ? <Badge tone={toneFor(value)}>{value.replace(/_/g, ' ')}</Badge> : <span className="text-text-secondary">-</span>;
}

export function ErrorBox({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  return (
    <GlassCard>
      <div role="alert">
        <p className="text-sm text-red-300">Failed to load: {(error as Error)?.message || 'unknown error'}</p>
        {onRetry && (
          <button type="button" className="mt-2 text-xs text-accent hover:underline" onClick={onRetry}>
            Retry
          </button>
        )}
      </div>
    </GlassCard>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="text-sm text-text-secondary">{children}</p>;
}

/** Permissions as reported by the server; used only to enable/disable controls (the API enforces them regardless). */
export function usePermissions(): { has: (p: string) => boolean; loading: boolean } {
  const { data, isLoading } = useQuery({ queryKey: ['pa', 'permissions'], queryFn: () => platformAuditApi.permissions(), staleTime: 60_000 });
  return { has: (p: string) => (data ?? []).includes(p), loading: isLoading };
}
export const canRun = PLATFORM_AUDIT_PERMISSIONS.run;
export const canManage = PLATFORM_AUDIT_PERMISSIONS.manage;

/** Right-hand detail panel. Closes on Escape and moves focus into itself when opened. */
export function Drawer({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    ref.current?.focus();
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && onClose();
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);
  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-black/40" onClick={onClose}>
      <aside
        ref={ref}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-label={title}
        onClick={(e) => e.stopPropagation()}
        className="h-full w-full max-w-xl overflow-y-auto border-l border-veil/15 bg-deep-space p-5 outline-none"
      >
        <div className="mb-4 flex items-start justify-between gap-3">
          <h2 className="break-all font-heading text-lg text-text-primary">{title}</h2>
          <button type="button" onClick={onClose} className="text-sm text-text-secondary hover:text-text-primary" aria-label="Close details">
            Close
          </button>
        </div>
        {children}
      </aside>
    </div>
  );
}

export function KV({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="mb-2 grid grid-cols-3 gap-2 text-sm">
      <dt className="text-text-secondary">{label}</dt>
      <dd className="col-span-2 break-words text-text-primary">{children ?? '-'}</dd>
    </div>
  );
}

export function EvidenceList({ items }: { items?: { path: string; line_start?: number | null; line_end?: number | null; sha256?: string | null; verification_status?: string; type?: string; state?: string }[] }) {
  if (!items || items.length === 0) return <Empty>No evidence references recorded.</Empty>;
  return (
    <ul className="space-y-1 text-xs">
      {items.map((e, i) => (
        <li key={i} className="rounded border border-veil/10 p-2">
          <code className="break-all text-text-primary">
            {e.path}
            {e.line_start ? `:${e.line_start}${e.line_end && e.line_end !== e.line_start ? `-${e.line_end}` : ''}` : ''}
          </code>
          <div className="mt-1 flex flex-wrap items-center gap-2 text-text-secondary">
            {e.type && <span>{e.type}</span>}
            {(e.verification_status || e.state) && <StatusBadge value={e.verification_status || e.state} />}
            {e.sha256 && <span title={e.sha256}>sha256 {e.sha256.slice(0, 12)}</span>}
          </div>
        </li>
      ))}
    </ul>
  );
}

export interface Col<T> {
  header: string;
  cell: (r: T) => ReactNode;
  /** Server-side sort key (must be whitelisted by the API); omit for non-sortable columns. */
  sort?: string;
  /** Plain value used for CSV/JSON export; defaults to omitting the column. */
  exportValue?: (r: T) => unknown;
  /** Included in exports but not rendered in the table (e.g. long text). */
  exportOnly?: boolean;
}

interface PagedListProps<T> {
  queryKey: unknown[];
  fetcher: (p: { q?: string; limit: number; offset: number; sort?: string; desc?: boolean; extra?: Record<string, string> }) => Promise<Page<T>>;
  columns: Col<T>[];
  onSelect?: (r: T) => void;
  filters?: { key: string; label: string; options: { value: string; label: string }[] }[];
  searchable?: boolean;
  exportName?: string;
  emptyHint?: string;
  defaultSort?: string;
  /** Lets the user hide/show columns (exports still include every exportable column). */
  columnToggle?: boolean;
  /** Row selection + actions applied to the selected rows on the current page. Requires rowId. */
  rowId?: (r: T) => string;
  bulkActions?: { label: string; run: (rows: T[]) => Promise<string | void>; disabled?: boolean; hint?: string }[];
  /** Saved views: persists search/filters/sort server-side per user. */
  views?: { load: () => Promise<{ id: string; name: string; definition: any }[]>; save: (name: string, definition: any) => Promise<unknown>; remove: (id: string) => Promise<unknown> };
}

/** Search + filters + server-side sorting & pagination + explicit loading/error/empty states + full-result export. */
export function PagedList<T>({ queryKey, fetcher, columns, onSelect, filters = [], searchable = true, exportName, emptyHint, defaultSort, columnToggle, rowId, bulkActions, views }: PagedListProps<T>) {
  const toast = useUIStore((s) => s.addToast);
  const qc = useQueryClient();
  const [hidden, setHidden] = useState<Set<string>>(new Set());
  const [picked, setPicked] = useState<Record<string, T>>({});
  const [busy, setBusy] = useState(false);
  const viewsQ = useQuery({ queryKey: [...queryKey, 'views'], queryFn: () => views!.load(), enabled: !!views });
  const [q, setQ] = useState('');
  const [offset, setOffset] = useState(0);
  const [extra, setExtra] = useState<Record<string, string>>({});
  const [sort, setSort] = useState<string | undefined>(defaultSort);
  const [desc, setDesc] = useState(false);
  const [exporting, setExporting] = useState(false);
  const params = { q: q || undefined, sort, desc, extra };
  const { data, isLoading, error, refetch, isFetching } = useQuery({
    queryKey: [...queryKey, q, offset, sort, desc, extra],
    queryFn: () => fetcher({ ...params, limit: PAGE_SIZE, offset }),
    placeholderData: (prev) => prev,
  });
  if (error) return <ErrorBox error={error} onRetry={() => refetch()} />;
  const items = data?.items ?? [];
  const total = data?.total ?? 0;
  const exportable = columns.filter((c) => c.exportValue);
  const shownColumns = columns.filter((c) => !c.exportOnly && !hidden.has(c.header));
  const selectable = !!(rowId && bulkActions?.length);
  const pickedRows = Object.values(picked);
  const applyView = (d: any) => { setQ(d?.q ?? ''); setExtra(d?.extra ?? {}); setSort(d?.sort ?? defaultSort); setDesc(!!d?.desc); setOffset(0); };
  const saveView = async () => {
    const name = window.prompt('Name for this view');
    if (!name?.trim()) return;
    try { await views!.save(name.trim(), { q, extra, sort, desc }); await qc.invalidateQueries({ queryKey: [...queryKey, 'views'] }); toast('View saved', 'success'); }
    catch (e) { toast((e as Error).message || 'Could not save view', 'error'); }
  };
  const runBulk = async (a: NonNullable<typeof bulkActions>[number]) => {
    setBusy(true);
    try { const msg = await a.run(pickedRows); setPicked({}); await qc.invalidateQueries({ queryKey }); toast(msg || `${a.label}: done for ${pickedRows.length} item(s)`, 'success'); }
    catch (e) { toast((e as Error).message || `${a.label} failed`, 'error'); }
    finally { setBusy(false); }
  };

  const runExport = async (format: 'csv' | 'json') => {
    setExporting(true);
    try {
      const { rows, total: t, truncated } = await fetchAllPages((limit, off) => fetcher({ ...params, limit, offset: off }));
      const cols: ExportColumn<T>[] = exportable.map((c) => ({ header: c.header, value: c.exportValue! }));
      const name = exportName || 'platform-audit';
      if (format === 'csv') downloadBlob(toCsv(rows, cols), `${name}.csv`, 'text/csv;charset=utf-8');
      else downloadBlob(JSON.stringify(rows.map((r) => Object.fromEntries(cols.map((c) => [c.header, c.value(r)]))), null, 2), `${name}.json`, 'application/json');
      toast(truncated ? `Exported first ${rows.length} of ${t} rows (export cap)` : `Exported ${rows.length} rows`, truncated ? 'error' : 'success');
    } catch (e) {
      toast((e as Error).message || 'Export failed', 'error');
    } finally {
      setExporting(false);
    }
  };

  return (
    <GlassCard>
      <div className="mb-3 flex flex-wrap items-end gap-3">
        {searchable && (
          <input
            aria-label="Search"
            placeholder="Search…"
            value={q}
            onChange={(e) => {
              setQ(e.target.value);
              setOffset(0);
            }}
            className="w-full max-w-xs rounded border border-veil/15 bg-transparent px-3 py-1.5 text-sm"
          />
        )}
        {filters.map((f) => (
          <label key={f.key} className="text-xs text-text-secondary">
            {f.label}
            <select
              value={extra[f.key] ?? ''}
              onChange={(e) => {
                setExtra((prev) => ({ ...prev, [f.key]: e.target.value }));
                setOffset(0);
              }}
              className="ml-2 rounded border border-veil/15 bg-transparent px-2 py-1 text-sm"
            >
              <option value="">All</option>
              {f.options.map((o) => (
                <option key={o.value} value={o.value}>
                  {o.label}
                </option>
              ))}
            </select>
          </label>
        ))}
        {columnToggle && (
          <details className="relative text-xs text-text-secondary">
            <summary className="cursor-pointer">Columns</summary>
            <div className="absolute z-10 mt-1 rounded border border-veil/15 bg-surface p-2 shadow">
              {columns.filter((c) => !c.exportOnly).map((c) => (
                <label key={c.header} className="flex items-center gap-2 whitespace-nowrap py-0.5">
                  <input type="checkbox" checked={!hidden.has(c.header)} onChange={(e) => setHidden((prev) => { const n = new Set(prev); if (e.target.checked) n.delete(c.header); else n.add(c.header); return n; })} />{c.header}
                </label>
              ))}
            </div>
          </details>
        )}
        {views && (
          <span className="flex items-center gap-2 text-xs text-text-secondary">
            <select aria-label="Saved views" value="" onChange={(e) => { const v = viewsQ.data?.find((x) => x.id === e.target.value); if (v) applyView(v.definition); }} className="rounded border border-veil/15 bg-transparent px-2 py-1">
              <option value="">Saved views{viewsQ.data?.length ? ` (${viewsQ.data.length})` : ''}</option>
              {(viewsQ.data ?? []).map((v) => <option key={v.id} value={v.id}>{v.name}</option>)}
            </select>
            <button type="button" className="text-accent hover:underline" onClick={saveView}>Save view</button>
            {(viewsQ.data ?? []).length > 0 && <button type="button" className="hover:underline" onClick={async () => {
              const name = window.prompt('Delete which view? Type its exact name');
              const v = viewsQ.data?.find((x) => x.name === name);
              if (!v) { if (name) toast('No view with that name', 'error'); return; }
              try { await views.remove(v.id); await qc.invalidateQueries({ queryKey: [...queryKey, 'views'] }); toast('View deleted', 'success'); } catch (e) { toast((e as Error).message || 'Delete failed', 'error'); }
            }}>Delete view</button>}
          </span>
        )}
        {selectable && pickedRows.length > 0 && (
          <span className="flex items-center gap-2 text-xs" role="group" aria-label="Bulk actions">
            <span className="text-text-secondary">{pickedRows.length} selected</span>
            {bulkActions!.map((a) => <button key={a.label} type="button" disabled={busy || a.disabled} title={a.hint} onClick={() => runBulk(a)} className="rounded border border-veil/20 px-2 py-1 disabled:opacity-40">{a.label}</button>)}
          </span>
        )}
        {exportName && exportable.length > 0 && (
          <span className="ml-auto flex gap-3 text-xs">
            <button type="button" disabled={exporting || total === 0} onClick={() => runExport('csv')} className="text-accent hover:underline disabled:opacity-40">
              Export CSV
            </button>
            <button type="button" disabled={exporting || total === 0} onClick={() => runExport('json')} className="text-accent hover:underline disabled:opacity-40">
              Export JSON
            </button>
          </span>
        )}
      </div>
      {isLoading ? (
        <LoadingSpinner />
      ) : items.length === 0 ? (
        <Empty>{data?.run_id === null ? 'No completed audit run yet. Start one from the Audit Runs section.' : emptyHint || 'No matching records.'}</Empty>
      ) : (
        <div className={`overflow-x-auto ${isFetching ? 'opacity-70' : ''}`}>
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-text-secondary">
                {selectable && <th className="w-6 py-2 pr-2"><input type="checkbox" aria-label="Select all on this page" checked={items.length > 0 && items.every((r) => picked[rowId!(r)])} onChange={(e) => setPicked(e.target.checked ? Object.fromEntries(items.map((r) => [rowId!(r), r])) : {})} /></th>}
                {shownColumns.map((c) => (
                  <th key={c.header} className="py-2 pr-4 font-medium" aria-sort={c.sort && sort === c.sort ? (desc ? 'descending' : 'ascending') : undefined}>
                    {c.sort ? (
                      <button
                        type="button"
                        className="hover:text-text-primary"
                        onClick={() => {
                          if (sort === c.sort) setDesc(!desc);
                          else {
                            setSort(c.sort);
                            setDesc(false);
                          }
                          setOffset(0);
                        }}
                      >
                        {c.header}
                        {sort === c.sort ? (desc ? ' ▼' : ' ▲') : ''}
                      </button>
                    ) : (
                      c.header
                    )}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {items.map((r, i) => (
                <tr
                  key={i}
                  tabIndex={onSelect ? 0 : undefined}
                  onClick={() => onSelect?.(r)}
                  onKeyDown={(e) => onSelect && e.key === 'Enter' && onSelect(r)}
                  className={`border-t border-veil/10 ${onSelect ? 'cursor-pointer hover:bg-veil/5 focus:bg-veil/5 focus:outline-none' : ''}`}
                >
                  {selectable && <td className="py-2 pr-2 align-top" onClick={(e) => e.stopPropagation()}><input type="checkbox" aria-label="Select row" checked={!!picked[rowId!(r)]} onChange={(e) => setPicked((p) => { const n = { ...p }; if (e.target.checked) n[rowId!(r)] = r; else delete n[rowId!(r)]; return n; })} /></td>}
                  {shownColumns.map((c) => (
                    <td key={c.header} className="py-2 pr-4 align-top">
                      {c.cell(r)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="mt-3 flex items-center justify-between text-xs text-text-secondary">
        <span>
          {total === 0 ? '0' : `${offset + 1}-${Math.min(offset + PAGE_SIZE, total)}`} of {total}
        </span>
        <span className="space-x-3">
          <button type="button" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))} className="disabled:opacity-40">
            Prev
          </button>
          <button type="button" disabled={offset + PAGE_SIZE >= total} onClick={() => setOffset(offset + PAGE_SIZE)} className="disabled:opacity-40">
            Next
          </button>
        </span>
      </div>
    </GlassCard>
  );
}
