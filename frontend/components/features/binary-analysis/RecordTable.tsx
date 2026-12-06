'use client';

import { useMemo, useState } from 'react';
import { EmptyBlock, Pager, SearchBox } from '@/components/features/analysis-kit';
import type { LucideIcon } from 'lucide-react';

function cell(v: unknown): string {
  if (v == null) return '-';
  if (typeof v === 'string') return v || '-';
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  try {
    return JSON.stringify(v);
  } catch {
    return String(v);
  }
}

const PAGE = 50;

/**
 * Table over loosely-typed server records (the re/* endpoints return free-form dicts).
 * Columns come from `columns` when given, otherwise from the keys of the first rows.
 */
export function RecordTable({
  rows,
  columns,
  icon,
  emptyTitle,
  emptyText,
  searchable = true,
}: {
  rows: Array<Record<string, unknown>>;
  columns?: string[];
  icon: LucideIcon;
  emptyTitle: string;
  emptyText?: string;
  searchable?: boolean;
}) {
  const [q, setQ] = useState('');
  const [offset, setOffset] = useState(0);

  const cols = useMemo(() => {
    if (columns?.length) return columns;
    const keys: string[] = [];
    for (const r of rows.slice(0, 20)) for (const k of Object.keys(r)) if (!keys.includes(k)) keys.push(k);
    return keys.slice(0, 7);
  }, [rows, columns]);

  const filtered = useMemo(() => {
    const s = q.trim().toLowerCase();
    if (!s) return rows;
    return rows.filter((r) => cols.some((c) => cell(r[c]).toLowerCase().includes(s)));
  }, [rows, cols, q]);

  if (rows.length === 0) return <EmptyBlock icon={icon} title={emptyTitle} text={emptyText} />;

  return (
    <>
      {searchable && rows.length > 8 && (
        <div className="tz-toolbar">
          <SearchBox
            value={q}
            onChange={(v) => {
              setQ(v);
              setOffset(0);
            }}
            placeholder="Filter rows"
          />
        </div>
      )}
      <div className="an-table-wrap">
        <table className="tz-table is-min-640">
          <thead>
            <tr>
              {cols.map((c) => (
                <th key={c}>{c.replace(/_/g, ' ')}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {filtered.slice(offset, offset + PAGE).map((r, i) => (
              <tr key={offset + i} className="tz-row-static">
                {cols.map((c) => (
                  <td key={c} className="tz-mono" style={{ maxWidth: 360 }}>
                    <span className="tz-ellipsis" title={cell(r[c])}>
                      {cell(r[c])}
                    </span>
                  </td>
                ))}
              </tr>
            ))}
            {filtered.length === 0 && (
              <tr>
                <td colSpan={cols.length} className="tz-muted" style={{ textAlign: 'center', padding: 24 }}>
                  No rows match &quot;{q}&quot;.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      {filtered.length > PAGE && <Pager offset={offset} pageSize={PAGE} total={filtered.length} onOffset={setOffset} />}
    </>
  );
}
