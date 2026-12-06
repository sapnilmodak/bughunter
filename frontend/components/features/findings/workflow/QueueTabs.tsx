'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { BarChart3, ListChecks, UserCheck } from 'lucide-react';
import { Card, EmptyBlock, RelTime, StripCell, statusText } from '@/components/features/scans/TriageKit';
import { findingsApi } from '@/lib/api/findings';
import { useAuthStore } from '@/lib/store/authStore';
import { RECORD_STATUSES } from '@/lib/findings/workflow';
import { formatDate } from '@/lib/utils/formatters';
import { AssigneeInput, FindingRowsTable, OffsetPager, QueryError } from './shared';

const PAGE = 50;
type Selectable = { selection: string[]; onToggle: (id: string) => void };

export function AssignedTab({ selection, onToggle }: Selectable) {
  const me = useAuthStore((s) => s.user?.user_id);
  const [draft, setDraft] = useState('');
  const [user, setUser] = useState('');
  const [offset, setOffset] = useState(0);
  const list = useQuery({
    queryKey: ['findings-workflow', 'assigned', user, offset],
    queryFn: () => findingsApi.assigned(user, PAGE, offset),
  });
  return (
    <Card title={user && user !== me ? `Assigned to ${user}` : 'Assigned to me'} icon={UserCheck} sub="Findings with an assignment record. Only scans you can see are listed." bodyClass="">
      <form
        className="tz-card-body"
        onSubmit={(e) => {
          e.preventDefault();
          setUser(draft.trim());
          setOffset(0);
        }}
      >
        <AssigneeInput value={draft} onChange={setDraft} label="Show another user's queue (blank = mine)" />
        <button type="submit" className="tz-btn">Show queue</button>
      </form>
      {list.isError ? (
        <QueryError title="Unable to load assigned findings" error={list.error} onRetry={() => void list.refetch()} />
      ) : !list.isLoading && !list.data?.length ? (
        <>
          <EmptyBlock icon={UserCheck} title="Nothing assigned" text="Assign findings from the list or a finding's page." />
          {offset > 0 && <OffsetPager offset={offset} limit={PAGE} count={0} hasMore={false} onChange={setOffset} />}
        </>
      ) : (
        <>
          <FindingRowsTable rows={list.data || []} isLoading={list.isLoading} selection={selection} onToggle={onToggle} extra={{ header: 'Assigned', cell: (r) => <RelTime value={r.assigned_at} seconds /> }} />
          <OffsetPager offset={offset} limit={PAGE} count={list.data?.length || 0} hasMore={(list.data?.length || 0) >= PAGE} onChange={setOffset} />
        </>
      )}
    </Card>
  );
}

export function StatusRecordsTab({ selection, onToggle, initial = 'open' }: Selectable & { initial?: string }) {
  const [status, setStatus] = useState(initial);
  const [offset, setOffset] = useState(0);
  const list = useQuery({
    queryKey: ['findings-workflow', 'by-status', status, offset],
    queryFn: () => findingsApi.byStatus(status, PAGE, offset),
  });
  const rows = list.data || [];
  return (
    <Card
      title="Status queue"
      icon={ListChecks}
      sub="Findings whose status was set with the status action. Findings never triaged that way (including untouched open ones) are not recorded here; use All findings for those."
      bodyClass=""
    >
      <div className="tz-toolbar" role="group" aria-label="Recorded status" style={{ flexWrap: 'wrap' }}>
        {RECORD_STATUSES.map((s) => (
          <button key={s} type="button" className="tz-chip" data-st={s} aria-pressed={status === s} onClick={() => { setStatus(s); setOffset(0); }}>
            <span className="tz-dot" />
            {statusText(s)}
          </button>
        ))}
      </div>
      {list.isError ? (
        <QueryError title="Unable to load this status" error={list.error} onRetry={() => void list.refetch()} />
      ) : !list.isLoading && rows.length === 0 ? (
        <>
          <EmptyBlock icon={ListChecks} title={`No "${statusText(status)}" records`} />
          {offset > 0 && <OffsetPager offset={offset} limit={PAGE} count={0} hasMore={false} onChange={setOffset} />}
        </>
      ) : (
        <>
          <FindingRowsTable rows={rows} isLoading={list.isLoading} selection={selection} onToggle={onToggle} extra={{ header: 'Owner', cell: (r) => r.owner || <span className="tz-muted">-</span> }} />
          {/* The server pages status records before hiding scans you cannot see, so a short page is not proof of the end. */}
          <OffsetPager offset={offset} limit={PAGE} count={rows.length} hasMore={rows.length > 0} onChange={setOffset} />
        </>
      )}
    </Card>
  );
}

function Breakdown({ title, data, onPick }: { title: string; data: Record<string, number>; onPick?: (key: string) => void }) {
  const entries = Object.entries(data || {}).sort((a, b) => b[1] - a[1]);
  return (
    <Card title={title} icon={BarChart3} bodyClass="">
      {entries.length === 0 ? (
        <EmptyBlock icon={BarChart3} title="No findings" />
      ) : (
        <div className="tz-scroll">
          <table className="tz-table">
            <thead>
              <tr><th>{title.replace('By ', '')}</th><th>Findings</th></tr>
            </thead>
            <tbody>
              {entries.map(([key, count]) => (
                <tr key={key}>
                  <td>
                    {onPick ? (
                      <button type="button" className="tz-btn" onClick={() => onPick(key)}>{statusText(key)}</button>
                    ) : (
                      key
                    )}
                  </td>
                  <td className="tz-mono">{count}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

export function LifecycleTab({ onPickStatus }: { onPickStatus: (status: string) => void }) {
  const [draft, setDraft] = useState('');
  const [scanId, setScanId] = useState('');
  const summary = useQuery({
    queryKey: ['findings-workflow', 'summary', scanId],
    queryFn: () => findingsApi.lifecycleSummary(scanId || undefined),
  });
  const data = summary.data;
  const num = (v: number | undefined) => (v === undefined ? '-' : v);
  return (
    <div className="tz-stack">
      <section className="tz-card">
        <form
          className="tz-toolbar"
          onSubmit={(e) => {
            e.preventDefault();
            setScanId(draft.trim());
          }}
        >
          <div className="tz-search">
            <input value={draft} onChange={(e) => setDraft(e.target.value)} placeholder="Scan id (blank = all scans)" aria-label="Scan id" />
          </div>
          <button type="submit" className="tz-btn">Show summary</button>
          {data && <span className="tz-muted" style={{ fontSize: 12 }}>Generated {formatDate(data.generated_at * 1000, 'PPpp')}</span>}
        </form>
      </section>
      {summary.isError ? (
        <section className="tz-card">
          <QueryError title="Unable to load the lifecycle summary" error={summary.error} onRetry={() => void summary.refetch()} />
        </section>
      ) : (
        <>
          <div className="tz-strip" aria-label="Lifecycle summary" aria-busy={summary.isLoading}>
            <StripCell label="Findings">{num(data?.total)}</StripCell>
            <StripCell label="Overdue" sub="Open, past due date">{num(data?.overdue)}</StripCell>
            <StripCell label="Due in 7 days">{num(data?.due_next_7_days)}</StripCell>
            <StripCell label="Accepted risk">{num(data?.accepted_risk)}</StripCell>
            <StripCell label="Retest needed">{num(data?.retest_needed)}</StripCell>
          </div>
          {data && (
            <div className="tz-grid2">
              <Breakdown title="By status" data={data.by_status} onPick={onPickStatus} />
              <Breakdown title="By owner" data={data.by_owner} />
              <Breakdown title="By SLA policy" data={data.by_sla_policy} />
            </div>
          )}
        </>
      )}
    </div>
  );
}
