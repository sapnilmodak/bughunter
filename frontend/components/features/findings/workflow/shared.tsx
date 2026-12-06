'use client';

import { useId } from 'react';
import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import { AlertTriangle, RefreshCw, Wifi, WifiOff } from 'lucide-react';
import { EmptyBlock, SeverityChip, SkeletonRows, StatusDot } from '@/components/features/scans/TriageKit';
import { usersApi } from '@/lib/api/users';
import type { FindingRow } from '@/lib/api/findings';
import { useAuthStore } from '@/lib/store/authStore';
import { errorText, parseFindingId, permissionGate } from '@/lib/findings/workflow';
import type { LiveState } from '@/lib/hooks/useFindingsLive';
import { formatDate } from '@/lib/utils/formatters';

/** Why the signed-in user cannot do this, or null. */
export function useGate(permission: string): string | null {
  return permissionGate(useAuthStore((s) => s.user), permission);
}

export function QueryError({ title, error, onRetry }: { title: string; error: unknown; onRetry: () => void }) {
  return (
    <EmptyBlock icon={AlertTriangle} tone="red" title={title} text={errorText(error)}>
      <button type="button" className="tz-btn" data-tone="primary" onClick={onRetry}>
        <RefreshCw /> Try again
      </button>
    </EmptyBlock>
  );
}

const LIVE_LABEL: Record<LiveState, string> = {
  connecting: 'Connecting',
  live: 'Live',
  reconnecting: 'Reconnecting',
  offline: 'Live updates off',
};

export function LiveBadge({
  state,
  detail,
  lastEventAt,
  onReconnect,
}: {
  state: LiveState;
  detail: string;
  lastEventAt: number | null;
  onReconnect: () => void;
}) {
  const Icon = state === 'offline' ? WifiOff : Wifi;
  const tone = state === 'live' ? 'green' : state === 'offline' ? 'red' : 'amber';
  const hint =
    detail ||
    (lastEventAt ? `Last change received ${formatDate(lastEventAt, 'pp')}` : 'Refreshes when findings are changed through the API.');
  return (
    <span className="tz-group" role="status" aria-live="polite" title={hint}>
      <span className="tz-tag" data-tone={tone}>
        <Icon style={{ width: 12, height: 12, marginRight: 4 }} />
        {LIVE_LABEL[state]}
      </span>
      {state === 'offline' && (
        <button type="button" className="tz-btn" onClick={onReconnect}>
          <RefreshCw /> Reconnect
        </button>
      )}
    </span>
  );
}

/** User id input with suggestions from /users (only offered to accounts that may read users). */
export function AssigneeInput({ value, onChange, label = 'Assignee (user id)' }: { value: string; onChange: (v: string) => void; label?: string }) {
  const me = useAuthStore((s) => s.user);
  const listId = useId();
  const cannotList = useGate('users:read');
  const users = useQuery({ queryKey: ['users', 'assignee-picker'], queryFn: () => usersApi.list(), enabled: !cannotList, retry: false });
  return (
    <label className="tz-field">
      <span>{label}</span>
      <span className="tz-group" style={{ flexWrap: 'nowrap' }}>
        <input list={listId} value={value} onChange={(e) => onChange(e.target.value)} placeholder="user id" style={{ flex: 1, minWidth: 0 }} />
        {me?.user_id && (
          <button type="button" className="tz-btn" onClick={() => onChange(me.user_id)}>
            Me
          </button>
        )}
      </span>
      <datalist id={listId}>
        {(users.data || []).map((u: any) => (
          <option key={u.user_id || u.id} value={u.user_id || u.id}>
            {u.username}
          </option>
        ))}
      </datalist>
      {(cannotList || users.isError) && (
        <span className="tz-muted" style={{ fontSize: 11.5 }}>
          User list unavailable ({cannotList || errorText(users.error)}). Enter the user id.
        </span>
      )}
    </label>
  );
}

/** Rows from /findings/search, /findings/status and /findings/assigned. */
export function FindingRowsTable({
  rows,
  isLoading,
  selection,
  onToggle,
  extra,
}: {
  rows: FindingRow[];
  isLoading: boolean;
  selection: string[];
  onToggle: (id: string) => void;
  extra?: { header: string; cell: (row: FindingRow) => React.ReactNode };
}) {
  return (
    <div className="tz-scroll">
      <table className="tz-table">
        <thead>
          <tr>
            <th className="tz-col-check">
              <span className="sr-only">Select</span>
            </th>
            <th>Severity</th>
            <th>Vulnerability</th>
            <th>Status</th>
            {extra && <th>{extra.header}</th>}
          </tr>
        </thead>
        {isLoading ? (
          <SkeletonRows rows={6} cols={extra ? 5 : 4} />
        ) : (
          <tbody>
            {rows.map((row) => {
              const ref = parseFindingId(row.finding_id);
              return (
                <tr key={row.finding_id}>
                  <td className="tz-col-check">
                    <input
                      type="checkbox"
                      checked={selection.includes(row.finding_id)}
                      onChange={() => onToggle(row.finding_id)}
                      aria-label={`Select finding ${row.vulnerability}`}
                    />
                  </td>
                  <td>
                    <SeverityChip severity={row.severity} />
                  </td>
                  <td style={{ maxWidth: 0, width: '50%' }}>
                    {ref ? (
                      <Link className="tz-cell-title" href={`/findings/${encodeURIComponent(ref.scanId)}/${ref.index}`}>
                        {row.vulnerability}
                      </Link>
                    ) : (
                      <span className="tz-cell-title">{row.vulnerability}</span>
                    )}
                    <span className="tz-cell-sub tz-mono" title={row.endpoint || undefined}>
                      {row.endpoint || '-'}
                    </span>
                  </td>
                  <td>{row.status ? <StatusDot status={row.status} /> : <span className="tz-muted">-</span>}</td>
                  {extra && <td>{extra.cell(row)}</td>}
                </tr>
              );
            })}
          </tbody>
        )}
      </table>
    </div>
  );
}

export function OffsetPager({
  offset,
  limit,
  count,
  hasMore,
  onChange,
}: {
  offset: number;
  limit: number;
  count: number;
  hasMore: boolean;
  onChange: (offset: number) => void;
}) {
  return (
    <div className="tz-foot">
      <span>{count ? `Rows ${offset + 1}-${offset + count}` : 'No rows on this page'}</span>
      <span className="tz-pager">
        <button type="button" className="tz-btn" disabled={offset <= 0} onClick={() => onChange(Math.max(0, offset - limit))}>
          Previous
        </button>
        <button type="button" className="tz-btn" disabled={!hasMore} onClick={() => onChange(offset + limit)}>
          Next
        </button>
      </span>
    </div>
  );
}
