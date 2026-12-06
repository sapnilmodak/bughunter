'use client';

/** Heartbeat history and sessions of one agent, and the detail of one signed release. */
import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Empty, ErrorBox } from '@/components/features/platform-audit/shared';
import { fmt } from '@/components/features/campaigns/common';
import { fleetApi as api } from '@/lib/api/agent-fleet';
import { Drawer, Pager, St, Table, errMsg, short } from './ui';

const SESSIONS = 10;
const value = (v: unknown) => (v === null || v === undefined ? '-' : typeof v === 'object' ? JSON.stringify(v) : String(v));

export function AgentHealthHistory({ ws, id }: { ws: string; id: string }) {
  const q = useQuery({ queryKey: ['af', ws, 'agent-health', id], queryFn: () => api.agentHealth(ws, id, 100), refetchInterval: 20000 });
  return (
    <section>
      <h4 className="font-medium">Heartbeat history</h4>
      {q.isLoading ? <LoadingSpinner /> : q.error || !q.data ? <ErrorBox error={new Error(errMsg(q.error))} onRetry={() => q.refetch()} /> : (
        <>
          {q.data.history.length === 0 ? <Empty>No heartbeat has been received.</Empty> : (
            <div className="max-h-64 overflow-auto"><Table head={['Observed', 'Status', 'Connection', 'Version', 'Resources']}>
              {q.data.history.map((o) => <tr key={o.obs_id}><td className="text-xs">{fmt(o.observed_at)}</td><td><St v={o.status} /></td><td className="text-xs">{o.connection_status ?? '-'}</td><td className="text-xs">{o.agent_version ?? '-'}</td><td className="text-xs">{Object.entries(o.resources ?? {}).map(([k, v]) => `${k.replace(/_/g, ' ')} ${value(v)}`).join(' · ') || 'not reported'}</td></tr>)}
            </Table></div>
          )}
          <p className="text-xs text-text-secondary">{q.data.note}</p>
        </>
      )}
    </section>
  );
}

export function AgentSessions({ ws, id }: { ws: string; id: string }) {
  const [offset, setOffset] = useState(0);
  const q = useQuery({ queryKey: ['af', ws, 'agent-sessions', id, offset], queryFn: () => api.agentSessions(ws, id, { limit: SESSIONS, offset }), refetchInterval: 20000 });
  return (
    <section>
      <h4 className="font-medium">Sessions</h4>
      {q.isLoading ? <LoadingSpinner /> : q.error || !q.data ? <ErrorBox error={new Error(errMsg(q.error))} onRetry={() => q.refetch()} /> : q.data.items.length === 0 ? <Empty>No sessions.</Empty> : (
        <>
          {q.data.items.map((s) => (
            <details key={s.session_id} className="text-xs">
              <summary><St v={s.connection_status} /> {short(s.session_id)} · {fmt(s.connected_at)} {s.termination_reason ? `· ${s.termination_reason}` : ''}</summary>
              <p className="ml-4 break-all text-text-secondary">identity {s.authenticated_identity} · certificate {s.cert_serial}<br />last activity {fmt(s.last_seen_at)} · disconnected {fmt(s.disconnected_at)} · expires {fmt(s.expiration_time)}{s.remote_addr ? ` · from ${s.remote_addr}` : ''}</p>
            </details>
          ))}
          <Pager total={q.data.total} limit={SESSIONS} offset={offset} onChange={setOffset} />
          <p className="text-xs text-text-secondary">Sessions are terminated under Red Team Operations.</p>
        </>
      )}
    </section>
  );
}

export function ReleaseDrawer({ ws, id, onClose }: { ws: string; id: string; onClose: () => void }) {
  const q = useQuery({ queryKey: ['af', ws, 'release', id], queryFn: () => api.release(ws, id) });
  const r = q.data;
  return (
    <Drawer title={r ? `Release ${r.version}` : `Release ${short(id)}`} onClose={onClose}>
      {q.isLoading ? <LoadingSpinner /> : q.error || !r ? <ErrorBox error={new Error(errMsg(q.error))} onRetry={() => q.refetch()} /> : (
        <div className="space-y-2 text-sm">
          <p><St v={r.status} /> <St v={r.channel} /> {r.platform} · {r.artifact_size.toLocaleString()} bytes</p>
          <p className="break-all text-xs">Artifact sha256 <code>{r.artifact_sha256}</code></p>
          <p className="break-all text-xs text-text-secondary">Release id {r.release_id} · publisher {r.publisher_id} · minimum agent version {r.min_agent_version ?? 'none'}</p>
          <p className="text-xs text-text-secondary">Registered by {r.created_by} on {fmt(r.created_at)}{r.revoked_at ? ` · revoked ${fmt(r.revoked_at)}: ${r.revoke_reason ?? ''}` : ''}</p>
          <h4 className="font-medium">Verification now</h4>
          {r.verification.ok ? <p className="text-xs"><St v="ok" /> The server verified this release.</p> : <ul className="list-disc pl-5 text-xs text-red-700 dark:text-red-300">{r.verification.problems.map((p) => <li key={p}>{p}</li>)}</ul>}
        </div>
      )}
    </Drawer>
  );
}
