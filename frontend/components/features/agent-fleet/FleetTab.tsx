'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Empty, ErrorBox } from '@/components/features/platform-audit/shared';
import { Panel } from '@/components/console';
import { fmt } from '@/components/features/campaigns/common';
import { FLEET_PERMISSIONS as P, fleetApi as api } from '@/lib/api/agent-fleet';
import { Drawer, Field, Json, Pager, Perm, ReasonAction, St, Table, errMsg, inputCls, isAdmin, short } from './ui';
import { AgentHealthHistory, AgentSessions } from './Details';

export function FleetTab({ ws, perm }: { ws: string; perm: Perm }) {
  const qc = useQueryClient();
  const [q, setQ] = useState(''); const [health, setHealth] = useState(''); const [status, setStatus] = useState(''); const [os, setOs] = useState(''); const [offset, setOffset] = useState(0);
  const [open, setOpen] = useState<string | null>(null); const [msg, setMsg] = useState<string | null>(null);
  const compatibility = useQuery({
    queryKey: ['af', ws, 'diagnostic-compatibility', open],
    queryFn: () => api.compatibleValidations(ws, open as string),
    enabled: false,
    gcTime: 0,
  });
  const list = useQuery({ queryKey: ['af', ws, 'agents', q, health, status, os, offset], queryFn: () => api.agents(ws, { q: q || undefined, health: health || undefined, status: status || undefined, operating_system: os || undefined, limit: 25, offset }), refetchInterval: 20000 });
  const detail = useQuery({ queryKey: ['af', ws, 'agent', open], queryFn: () => api.agent(ws, open as string), enabled: !!open });
  const inv = useQuery({ queryKey: ['af', ws, 'agent-inv', open], queryFn: () => api.inventory(ws, open as string), enabled: !!open });
  const intelligence = useQuery({
    queryKey: ['af', ws, 'intelligence', open],
    queryFn: () => api.relevantIntelligence(ws, open as string),
    enabled: Boolean(open && perm.has('intelligence:read')),
  });
  const revoke = useMutation({
    mutationFn: ({ id, reason }: { id: string; reason: string }) => api.revokeAgent(ws, id, reason),
    onSuccess: () => { setMsg(null); qc.invalidateQueries({ queryKey: ['af', ws] }); }, onError: (e) => setMsg(errMsg(e)),
  });
  return (
    <Panel title="Fleet inventory" subtitle="Registered agents with the health observed from their signed heartbeats (never inferred from registration), the policy they hold and the release they run.">
      <div className="mb-3 grid gap-3 md:grid-cols-5">
        <Field label="Search"><input aria-label="Search agents" value={q} onChange={(e) => { setQ(e.target.value); setOffset(0); }} placeholder="name, host or asset" className={inputCls} /></Field>
        <Field label="Health"><select aria-label="Filter health" value={health} onChange={(e) => { setHealth(e.target.value); setOffset(0); }} className={inputCls}><option value="">Any</option>{['online', 'degraded', 'stale', 'offline', 'never_seen', 'revoked'].map((h) => <option key={h} value={h}>{h.replace('_', ' ')}</option>)}</select></Field>
        <Field label="Enrollment"><select aria-label="Filter enrollment status" value={status} onChange={(e) => { setStatus(e.target.value); setOffset(0); }} className={inputCls}><option value="">Any</option>{['pending', 'enrolled', 'revoked', 'expired'].map((h) => <option key={h} value={h}>{h}</option>)}</select></Field>
        <Field label="Platform"><input aria-label="Filter platform" value={os} onChange={(e) => { setOs(e.target.value); setOffset(0); }} placeholder="linux" className={inputCls} /></Field>
      </div>
      {msg && <p role="alert" className="mb-2 text-sm text-red-700 dark:text-red-300">{msg}</p>}
      {list.isLoading ? <LoadingSpinner /> : list.error || !list.data ? <ErrorBox error={list.error} onRetry={() => list.refetch()} /> : list.data.items.length === 0 ? <Empty>No agents match.</Empty> : (
        <>
          <Table head={['Agent', 'Host', 'Platform', 'Health', 'Enrollment', 'Policy', 'Release', 'Last seen', '']}>
            {list.data.items.map((a) => (
              <tr key={a.agent_id}>
                <td><button type="button" className="underline" onClick={() => setOpen(a.agent_id)}>{a.agent_name}</button></td><td className="text-xs">{a.hostname ?? '-'}</td><td className="text-xs">{a.fleet?.platform ?? a.operating_system ?? '-'}</td>
                <td><St v={a.health.state} /></td><td><St v={a.enrollment_status} /></td><td><St v={a.fleet?.policy_state ?? 'none'} /></td><td className="text-xs">{a.fleet?.release_version ?? a.agent_version ?? '-'}</td>
                <td className="text-xs">{fmt(a.last_seen_at)}</td><td><button type="button" className="text-xs underline" onClick={() => setOpen(a.agent_id)}>Details</button></td>
              </tr>
            ))}
          </Table>
          <Pager total={list.data.total} limit={list.data.limit} offset={list.data.offset} onChange={setOffset} />
        </>
      )}
      {open && (
        <Drawer title={`Agent ${detail.data?.agent_name ?? short(open)}`} onClose={() => setOpen(null)}>
          {detail.isLoading ? <LoadingSpinner /> : detail.error || !detail.data ? <ErrorBox error={detail.error} onRetry={() => detail.refetch()} /> : (
            <div className="space-y-3 text-sm">
              <p><St v={detail.data.health.state} /> <St v={detail.data.enrollment_status} /> {detail.data.certificate && <span className="text-xs">certificate {detail.data.certificate.days_remaining} d left</span>}</p>
              <dl className="grid grid-cols-2 gap-x-3 gap-y-1 text-xs">
                <dt className="text-text-secondary">Host</dt><dd>{detail.data.hostname ?? '-'}</dd><dt className="text-text-secondary">Asset</dt><dd className="font-mono">{short(detail.data.asset_id, 14)}</dd>
                <dt className="text-text-secondary">Platform</dt><dd>{detail.data.fleet.platform ?? '-'}</dd><dt className="text-text-secondary">Version</dt><dd>{detail.data.fleet.release_version ?? detail.data.agent_version ?? '-'}</dd>
                <dt className="text-text-secondary">Last sync</dt><dd>{fmt(detail.data.fleet.last_sync_at)}</dd><dt className="text-text-secondary">Inventory</dt><dd>{fmt(detail.data.fleet.inventory_at)}</dd>
              </dl>
              <section><h4 className="font-medium">Policy</h4>{detail.data.policy ? <p className="text-xs">{detail.data.policy.name} v{detail.data.policy.assigned_version} <St v={detail.data.policy.status} /> (assigned to {detail.data.policy.assignment}) · agent holds {detail.data.fleet.policy_id ? <>v{detail.data.fleet.policy_version} until {fmt(detail.data.fleet.policy_valid_until)}</> : 'none yet'}</p> : <p className="text-xs text-text-secondary">No policy assigned: the agent performs no operation without a signed policy.</p>}</section>
              <section><h4 className="font-medium">Recent diagnostics</h4>{detail.data.recent_tasks.length ? <Table head={['Capability', 'Status', 'Created']}>{detail.data.recent_tasks.map((t) => <tr key={t.task_id}><td className="text-xs">{t.capability_id}@{t.capability_version}</td><td><St v={t.status} /></td><td className="text-xs">{fmt(t.created_at)}</td></tr>)}</Table> : <p className="text-xs text-text-secondary">None.</p>}</section>
              <section><h4 className="font-medium">Updates</h4>{detail.data.updates.length ? detail.data.updates.map((u) => <p key={u.deployment_id} className="text-xs">{u.version} <St v={u.status} /> {u.detail}</p>) : <p className="text-xs text-text-secondary">None.</p>}</section>
              <section><h4 className="font-medium">Reported inventory</h4>
                {inv.isLoading ? <LoadingSpinner /> : inv.data ? (inv.data.snapshots.os || inv.data.snapshots.software ? <><p className="text-xs text-text-secondary">{inv.data.note}</p><Json v={{ os: inv.data.snapshots.os?.data ?? null, software: inv.data.snapshots.software ? { packages: (inv.data.snapshots.software.data as any).count ?? undefined, collected_at: inv.data.snapshots.software.collected_at } : null }} /></> : <p className="text-xs text-text-secondary">{inv.data.note}</p>) : null}
              </section>
              {perm.has('intelligence:read') && <section>
                <h4 className="font-medium">Recorded CVE findings for this asset</h4>
                {intelligence.isLoading && <LoadingSpinner />}
                {intelligence.isError && <ErrorBox error={intelligence.error} onRetry={() => intelligence.refetch()} />}
                {intelligence.data?.items.length === 0 && <p>No recorded CVE findings for this asset.</p>}
                <ul className="list-inside list-disc">
                  {intelligence.data?.items.map((row) => <li key={`${row.finding_id}:${row.cve_id}`}>
                    {row.cve_id} · {row.title} · {row.severity} · {row.verification_status}
                  </li>)}
                </ul>
                {intelligence.data?.has_more && <p>Showing the 50 most recent CVE findings.</p>}
              </section>}
              <section><h4 className="font-medium">Last heartbeat report</h4><Json v={detail.data.last_report} /></section>
              <AgentHealthHistory key={`h${detail.data.agent_id}`} ws={ws} id={detail.data.agent_id} />
              <AgentSessions key={`s${detail.data.agent_id}`} ws={ws} id={detail.data.agent_id} />
              {perm.has(P.operate) && <section className="space-y-2">
                <h4 className="font-medium">Local diagnostic compatibility</h4>
                <button type="button" className="rounded border px-2 py-1"
                  disabled={compatibility.isFetching} onClick={() => void compatibility.refetch()}>
                  {compatibility.isFetching ? 'Checking…' : 'Check compatibility'}
                </button>
                {compatibility.isError && <p role="alert">{errMsg(compatibility.error)}</p>}
                {compatibility.data && <ul className="list-inside list-disc">
                  {compatibility.data.items.map((item) => <li key={item.capability_id}>
                    {item.capability_id} v{item.version} · {item.compatible ? `Compatible with policy v${item.policy_version}` : item.reason}
                  </li>)}
                </ul>}
              </section>}
              {perm.has(P.admin) && detail.data.enrollment_status !== 'revoked' && <ReasonAction label="Revoke agent" onSubmit={(reason) => revoke.mutate({ id: detail.data!.agent_id, reason })} hint="why (recorded in the audit trail)" />}
              {!isAdmin(perm) && <p className="text-xs text-text-secondary">Revocation needs {P.admin}.</p>}
            </div>
          )}
        </Drawer>
      )}
    </Panel>
  );
}
