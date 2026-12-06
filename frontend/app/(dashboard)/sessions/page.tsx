'use client';

import { ConsoleHeader } from '@/components/console';
import { useMemo, useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { sessionsApi, Session } from '@/lib/api/sessions';
import { EmptyBlock } from '@/components/features/scans/TriageKit';
import { Monitor, Trash2, LogOut, Smartphone, Terminal, Eye } from 'lucide-react';
import { RecordDrawer, when } from '@/components/features/records/RecordDrawer';
import { errorText } from '@/lib/admin/areaLogic';
import { useUIStore } from '@/lib/store/uiStore';
import {
  Avatar, Btn, Cell, ConfirmDialog, Dot, ErrorBlock, FilterChips, LoadingBlock, Rel, RowMenu, SearchBox, Strip,
  TableFoot, usePending,
} from '@/components/admin/AdminKit';

type Filter = 'all' | 'active' | 'idle';

/** Best-effort browser / OS label from a user-agent string. */
function describeAgent(ua?: string): { label: string; mobile: boolean; cli: boolean } {
  const s = ua || '';
  if (!s) return { label: 'Unknown client', mobile: false, cli: false };
  const cli = /curl|python|requests|httpx|axios|node-fetch|go-http|postman|insomnia/i.test(s);
  const browser = /edg\//i.test(s) ? 'Edge' : /chrome\//i.test(s) ? 'Chrome' : /firefox\//i.test(s) ? 'Firefox' : /safari\//i.test(s) ? 'Safari' : cli ? (s.split(/[\s/]/)[0] || 'API client') : 'Browser';
  const os = /windows/i.test(s) ? 'Windows' : /android/i.test(s) ? 'Android' : /iphone|ipad|ios/i.test(s) ? 'iOS' : /mac os|macintosh/i.test(s) ? 'macOS' : /linux/i.test(s) ? 'Linux' : '';
  return { label: os ? `${browser} on ${os}` : browser, mobile: /android|iphone|ipad/i.test(s), cli };
}

export default function SessionsPage() {
  const queryClient = useQueryClient();
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState<Filter>('all');
  const revoke = usePending<Session>();
  const [confirmAll, setConfirmAll] = useState(false);
  const [viewing, setViewing] = useState<string | null>(null);
  const addToast = useUIStore((s) => s.addToast);

  const { data: sessions, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['sessions'],
    queryFn: () => sessionsApi.list(),
  });

  const revokeMutation = useMutation({
    mutationFn: (sessionId: string) => sessionsApi.revoke(sessionId),
    onError: (e) => addToast(errorText(e, 'Could not revoke the session'), 'error'),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['sessions'] });
    },
  });

  const revokeAllMutation = useMutation({
    mutationFn: () => sessionsApi.revokeAll(),
    onError: (e) => addToast(errorText(e, 'Could not revoke sessions'), 'error'),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['sessions'] });
    },
  });

  const rows = sessions ?? [];
  const nowSec = Math.floor(Date.now() / 1000);
  const isActive = (s: Session) => nowSec - (s.last_activity || 0) < 15 * 60;
  const stats = useMemo(
    () => ({
      active: rows.filter(isActive).length,
      ips: new Set(rows.map((s) => s.ip_address).filter(Boolean)).size,
      oldest: rows.reduce((m, s) => (s.created_at && (!m || s.created_at < m) ? s.created_at : m), 0),
    }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [rows],
  );
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return rows.filter(
      (s) =>
        (filter === 'all' || (filter === 'active') === isActive(s)) &&
        (!q || [s.session_id, s.ip_address, s.user_agent, s.user_id].some((v) => (v || '').toLowerCase().includes(q))),
    );
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rows, query, filter]);

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Account', 'Active Sessions']}
        title="Active Sessions"
        icon={Monitor}
        subtitle="Manage your active sessions and devices"
        actions={
          <Btn tone="danger" icon={LogOut} onClick={() => setConfirmAll(true)} loading={revokeAllMutation.isPending}>
            Revoke All
          </Btn>
        }
      />

      {isLoading ? (
        <LoadingBlock cells={4} rows={5} cols={6} />
      ) : isError ? (
        <ErrorBlock title="Could not load sessions" error={errorText(error)} onRetry={() => refetch()} />
      ) : rows.length === 0 ? (
        <div className="adm-panel">
          <EmptyBlock icon={Monitor} title="No active sessions" text="No sign-in with a live refresh token is recorded for your account. A sign-in made before session recording appears after its next token refresh." />
        </div>
      ) : (
        <>
          <Strip>
            <Cell label="Sessions">{rows.length}</Cell>
            <Cell label="Active now" sub="Activity in last 15 min">{stats.active}</Cell>
            <Cell label="Distinct IPs">{stats.ips}</Cell>
            <Cell label="Oldest session">{stats.oldest ? <Rel value={stats.oldest} /> : '-'}</Cell>
          </Strip>

          <div className="adm-panel">
            <div className="tz-toolbar">
              <SearchBox value={query} onChange={setQuery} placeholder="Search by IP, client or session ID" />
              <FilterChips<Filter>
                label="Activity"
                value={filter}
                onChange={setFilter}
                options={[
                  { key: 'all', label: 'All', count: rows.length },
                  { key: 'active', label: 'Active', count: stats.active },
                  { key: 'idle', label: 'Idle', count: rows.length - stats.active },
                ]}
              />
            </div>
            <div className="adm-tablewrap">
              <table className="tz-table" style={{ ['--min-w' as string]: '860px' }}>
                <thead>
                  <tr>
                    <th>Client</th>
                    <th>IP address</th>
                    <th>Status</th>
                    <th>Created</th>
                    <th>Last activity</th>
                    <th>Expires</th>
                    <th className="tz-col-act" aria-label="Actions" />
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((session) => {
                    const agent = describeAgent(session.user_agent);
                    return (
                      <tr key={session.session_id}>
                        <td>
                          <div className="adm-ident">
                            <Avatar name={agent.label} square icon={agent.cli ? Terminal : agent.mobile ? Smartphone : Monitor} />
                            <div>
                              <span className="tz-cell-title" style={{ maxWidth: 280 }} title={session.user_agent || 'Unknown'}>{agent.label}</span>
                              <span className="tz-cell-sub tz-mono" title={session.session_id}>{session.session_id.substring(0, 8)}...</span>
                            </div>
                          </div>
                        </td>
                        <td className="tz-mono">{session.ip_address || 'Unknown'}</td>
                        <td>
                          <Dot tone={isActive(session) ? 'green' : 'neutral'} pulse={isActive(session)}>{isActive(session) ? 'Active' : 'Idle'}</Dot>
                        </td>
                        <td><Rel value={session.created_at} /></td>
                        <td><Rel value={session.last_activity} /></td>
                        <td><Rel value={session.expires_at} /></td>
                        <td className="tz-col-act">
                          <RowMenu
                            label={`Actions for session ${session.session_id.substring(0, 8)}`}
                            items={[
                              { label: 'View details', icon: Eye, onClick: () => setViewing(session.session_id) },
                              { label: 'Revoke session', icon: Trash2, tone: 'danger', onClick: () => revoke.ask(session) },
                            ]}
                          />
                        </td>
                      </tr>
                    );
                  })}
                  {filtered.length === 0 && (
                    <tr>
                      <td colSpan={7}>
                        <EmptyBlock icon={Monitor} title="No matching sessions" text="Adjust the search or filter." />
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
            <TableFoot shown={filtered.length} total={rows.length} noun="sessions" />
          </div>
        </>
      )}

      <RecordDrawer
        id={viewing}
        queryKey="sessions"
        fetcher={() => sessionsApi.get(viewing!)}
        title="Session"
        onClose={() => setViewing(null)}
        rows={(s) => [
          { label: 'Session ID', value: s.session_id, mono: true },
          { label: 'User ID', value: s.user_id, mono: true },
          { label: 'IP address', value: s.ip_address || 'Not recorded', mono: true },
          { label: 'Client', value: s.user_agent || 'Not recorded' },
          { label: 'Created', value: when(s.created_at) },
          { label: 'Last activity', value: when(s.last_activity) },
          { label: 'Expires', value: when(s.expires_at) },
        ]}
      />
      <ConfirmDialog
        open={Boolean(revoke.pending)}
        title="Revoke session"
        confirmLabel="Revoke session"
        busy={revokeMutation.isPending}
        onCancel={revoke.clear}
        onConfirm={() => {
          if (revoke.pending) revokeMutation.mutate(revoke.pending.session_id, { onSettled: revoke.clear });
        }}
      >
        Revoke this session? The device cannot get new access tokens; one it already holds keeps working until it expires (up to 15 minutes).
      </ConfirmDialog>
      <ConfirmDialog
        open={confirmAll}
        title="Revoke all sessions"
        confirmLabel="Revoke all"
        busy={revokeAllMutation.isPending}
        onCancel={() => setConfirmAll(false)}
        onConfirm={() => revokeAllMutation.mutate(undefined, { onSettled: () => setConfirmAll(false) })}
      >
        Are you sure you want to revoke all sessions? <b>You will be logged out</b> on every device, including this one.
      </ConfirmDialog>
    </div>
  );
}
