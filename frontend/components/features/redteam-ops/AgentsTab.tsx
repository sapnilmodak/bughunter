'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Drawer, Empty, ErrorBox, KV } from '@/components/features/platform-audit/shared';
import { Panel } from '@/components/console';
import { campaignsApi } from '@/lib/api/campaigns';
import { intelligenceApi } from '@/lib/api/intelligence';
import { OPS_PERMISSIONS as P, opsApi } from '@/lib/api/redteam-ops';
import { useUIStore } from '@/lib/store/uiStore';
import { Need, Section, fmt } from '@/components/features/campaigns/common';
import { Field, Pager, ReasonAction, RevocationResult, St, Table, btn, canOperate, errMsg, inputCls } from './ui';
import { ttlOptions } from './patches';

type Perm = { has: (p: string) => boolean };
const LIMIT = 15;

export function AgentsTab({ ws, perm }: { ws: string; perm: Perm }) {
  const [q, setQ] = useState(''); const [status, setStatus] = useState(''); const [health, setHealth] = useState(''); const [os, setOs] = useState('');
  const [sort, setSort] = useState('registered_at'); const [order, setOrder] = useState('desc'); const [offset, setOffset] = useState(0); const [open, setOpen] = useState<string | null>(null);
  const list = useQuery({
    queryKey: ['ro', ws, 'agents', q, status, health, os, sort, order, offset],
    queryFn: () => opsApi.agents(ws, { q: q || undefined, status: status || undefined, health: health || undefined, operating_system: os || undefined, sort, order, limit: LIMIT, offset }), refetchInterval: 15000,
  });
  const reset = <T,>(set: (v: T) => void) => (v: T) => { set(v); setOffset(0); };
  return (
    <>
      <Panel title="Agent inventory" aside={<span>{list.data?.total ?? 0} agents</span>} subtitle="Health is derived from authenticated heartbeats only. Registration alone never counts as healthy.">
        <div className="mb-3 flex flex-wrap gap-2 text-sm">
          <input aria-label="Search agents" placeholder="Search name, host or asset" value={q} onChange={(e) => reset(setQ)(e.target.value)} className={`${inputCls} w-64`} />
          <select aria-label="Filter enrollment status" className={inputCls} value={status} onChange={(e) => reset(setStatus)(e.target.value)}><option value="">any enrollment</option>{['pending', 'enrolled', 'revoked'].map((x) => <option key={x}>{x}</option>)}</select>
          <select aria-label="Filter health" className={inputCls} value={health} onChange={(e) => reset(setHealth)(e.target.value)}><option value="">any health</option>{['online', 'degraded', 'stale', 'offline', 'never_seen', 'awaiting_enrollment', 'revoked'].map((x) => <option key={x}>{x}</option>)}</select>
          <input aria-label="Filter operating system" placeholder="OS" value={os} onChange={(e) => reset(setOs)(e.target.value)} className={`${inputCls} w-28`} />
          <select aria-label="Sort by" className={inputCls} value={sort} onChange={(e) => setSort(e.target.value)}>{[['registered_at', 'Registered'], ['last_seen_at', 'Last seen'], ['agent_name', 'Name'], ['expiration_time', 'Certificate end']].map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>
          <select aria-label="Sort order" className={inputCls} value={order} onChange={(e) => setOrder(e.target.value)}><option value="desc">newest first</option><option value="asc">oldest first</option></select>
        </div>
        {list.isLoading ? <LoadingSpinner /> : list.error ? <ErrorBox error={list.error} onRetry={() => list.refetch()} /> : !list.data?.items.length ? <Empty>No agents match.</Empty> : (
          <>
            <Table head={['Name', 'Enrollment', 'Health', 'Host / OS', 'Version', 'Asset', 'Last seen', 'Certificate', '']}>
              {list.data.items.map((a) => (
                <tr key={a.agent_id}><td>{a.agent_name}</td><td><St v={a.enrollment_status} /></td><td><St v={a.health.state} />{a.last_health_status && <div className="text-xs text-text-secondary">reports {a.last_health_status}</div>}</td>
                  <td>{a.hostname ?? '-'}<div className="text-xs text-text-secondary">{a.operating_system ?? ''} {a.architecture ?? ''}</div></td><td>{a.agent_version ?? '-'}</td><td className="font-mono text-xs">{a.asset_id}</td><td className="text-xs">{fmt(a.last_seen_at)}</td>
                  <td className="text-xs">{a.certificate ? <><St v={a.certificate.state} /> {a.certificate.days_remaining}d</> : '-'}</td><td><button type="button" className="text-accent underline" onClick={() => setOpen(a.agent_id)}>Open</button></td></tr>
              ))}
            </Table>
            <Pager total={list.data.total} limit={LIMIT} offset={offset} onChange={setOffset} />
          </>
        )}
      </Panel>
      {open && <AgentDrawer ws={ws} id={open} perm={perm} onClose={() => setOpen(null)} />}
    </>
  );
}

function AgentDrawer({ ws, id, perm, onClose }: { ws: string; id: string; perm: Perm; onClose: () => void }) {
  const qc = useQueryClient(); const toast = useUIStore((s) => s.addToast);
  const a = useQuery({ queryKey: ['ro', ws, 'agent', id], queryFn: () => opsApi.agent(ws, id) });
  const h = useQuery({ queryKey: ['ro', ws, 'agent-health', id], queryFn: () => opsApi.agentHealth(ws, id) });
  const [rev, setRev] = useState<any>(null); const [token, setToken] = useState<string | null>(null); const [sesOffset, setSesOffset] = useState(0);
  const certs = useQuery({ queryKey: ['ro', ws, 'agent-certs', id], queryFn: () => opsApi.agentCertificates(ws, id) });
  const sessions = useQuery({ queryKey: ['ro', ws, 'agent-sessions', id, sesOffset], queryFn: () => opsApi.agentSessions(ws, id, { limit: LIMIT, offset: sesOffset }) });
  const inv = () => qc.invalidateQueries({ queryKey: ['ro', ws] });
  const revoke = useMutation({ mutationFn: (r: string) => opsApi.revokeAgent(ws, id, r), onSuccess: (r) => { setRev(r); inv(); }, onError: (e) => toast(errMsg(e), 'error') });
  const rotate = useMutation({ mutationFn: () => opsApi.rotateCertificate(ws, id, 3600), onSuccess: (r) => { setToken(r.enrollment_token); inv(); }, onError: (e) => toast(errMsg(e), 'error') });
  const d = a.data; const admin = perm.has(P.admin); const op = canOperate(perm);
  return (
    <Drawer title={d?.agent_name ?? 'Agent'} onClose={onClose}>
      {a.isLoading ? <LoadingSpinner /> : a.error || !d ? <ErrorBox error={a.error} onRetry={() => a.refetch()} /> : (
        <>
          <dl><KV label="Enrollment"><St v={d.enrollment_status} /></KV><KV label="Health"><St v={d.health.state} /> <span className="text-xs text-text-secondary">last seen {fmt(d.last_seen_at)}</span></KV><KV label="Asset"><span className="font-mono text-xs">{d.asset_id}</span></KV>
            <KV label="Campaign"><span className="font-mono text-xs">{d.campaign_id}</span></KV><KV label="Controller / endpoint"><span className="font-mono text-xs">{d.controller_id} / {d.endpoint_id ?? '-'}</span></KV>
            <KV label="Host">{d.hostname ?? '-'} · {d.operating_system ?? '-'} {d.architecture ?? ''}</KV><KV label="Version">{d.agent_version ?? '-'}</KV><KV label="Identity ends">{fmt(d.expiration_time)}</KV></dl>
          {!admin && <Need perm={P.admin} />}
          <div className="mt-2 flex flex-col gap-2">
            <button type="button" className={btn} disabled={!op || d.enrollment_status !== 'enrolled' || rotate.isPending} onClick={() => rotate.mutate()}>Rotate certificate (issue renewal token)</button>
            <ReasonAction label="Revoke agent" disabled={!admin || d.enrollment_status === 'revoked'} onSubmit={(r) => revoke.mutate(r)} />
          </div>
          {token && <div role="status" className="mt-2 rounded border border-amber-400/40 p-2 text-xs">One-time renewal token (shown once): <code className="break-all">{token}</code><button type="button" className="ml-2 underline" onClick={() => setToken(null)}>Dismiss</button></div>}
          {rev && <RevocationResult r={rev} />}
          <Section>Certificates</Section>
          {certs.isLoading ? <LoadingSpinner /> : certs.error ? <ErrorBox error={new Error(errMsg(certs.error))} onRetry={() => certs.refetch()} /> : !certs.data?.items.length ? <Empty>No certificate has been issued to this agent.</Empty> : (
            <Table head={['Serial', 'State', 'Valid from', 'Valid until', 'Days left', 'Issued by']}>{certs.data.items.map((c) => <tr key={c.serial}><td className="font-mono text-xs"><details><summary>{c.serial.slice(0, 12)}…</summary><span className="break-all">serial {c.serial}<br />sha256 {c.fingerprint}</span></details></td><td><St v={c.state} />{c.revoked_at ? <div className="text-xs text-text-secondary">{fmt(c.revoked_at)} {c.revoke_reason}</div> : null}</td><td className="text-xs">{fmt(c.not_before)}</td><td className="text-xs">{fmt(c.not_after)}</td><td>{c.days_remaining}</td><td className="text-xs">{c.issued_by}</td></tr>)}</Table>
          )}
          <Section>Enrollment history</Section>
          {d.enrollment_history.map((e) => <div key={e.enrollment_id} className="text-xs"><St v={e.status} /> requested by {e.requested_by} · {fmt(e.created_at)} {e.enrolled_at ? `· enrolled ${fmt(e.enrolled_at)}` : ''}</div>)}
          <Section>Sessions</Section>
          {sessions.isLoading ? <LoadingSpinner /> : sessions.error ? <ErrorBox error={new Error(errMsg(sessions.error))} onRetry={() => sessions.refetch()} /> : !sessions.data?.items.length ? <Empty>No sessions.</Empty> : (
            <>
              {sessions.data.items.map((s) => <details key={s.session_id} className="text-xs"><summary><St v={s.connection_status} /> {fmt(s.connected_at)} {s.termination_reason ? `· ${s.termination_reason}` : ''}</summary>
                <div className="ml-4 break-all text-text-secondary">identity {s.authenticated_identity} · certificate {s.cert_serial}<br />last activity {fmt(s.last_seen_at)} · disconnected {fmt(s.disconnected_at)} · expires {fmt(s.expiration_time)}{s.remote_addr ? ` · from ${s.remote_addr}` : ''}</div></details>)}
              <Pager total={sessions.data.total} limit={LIMIT} offset={sesOffset} onChange={setSesOffset} />
            </>
          )}
          <Section>Health observations</Section>
          {h.data?.history?.length ? h.data.history.slice(0, 8).map((o) => <div key={o.obs_id} className="text-xs"><St v={o.status} /> {fmt(o.observed_at)} · {JSON.stringify(o.resources)}</div>) : <Empty>No heartbeats received.</Empty>}
          {h.data?.note && <p className="mt-1 text-xs text-text-secondary">{h.data.note}</p>}
          <Section>Revocations</Section>
          {d.revocations.length ? d.revocations.map((r) => <div key={r.revocation_id} className="text-xs"><St v={r.state} /> {r.reason} · {fmt(r.requested_at)}</div>) : <Empty>None.</Empty>}
        </>
      )}
    </Drawer>
  );
}

export function SessionsTab({ ws, perm }: { ws: string; perm: Perm }) {
  const qc = useQueryClient(); const toast = useUIStore((s) => s.addToast);
  const [state, setState] = useState(''); const [offset, setOffset] = useState(0); const [open, setOpen] = useState<string | null>(null); const [rev, setRev] = useState<any>(null);
  const list = useQuery({ queryKey: ['ro', ws, 'sessions', state, offset], queryFn: () => opsApi.sessions(ws, { state: state || undefined, limit: LIMIT, offset }), refetchInterval: 10000 });
  const detail = useQuery({ queryKey: ['ro', ws, 'session', open], queryFn: () => opsApi.session(ws, open as string), enabled: !!open });
  const term = useMutation({ mutationFn: ({ id, reason }: { id: string; reason: string }) => opsApi.terminateSession(ws, id, reason), onSuccess: (r) => { setRev(r); qc.invalidateQueries({ queryKey: ['ro', ws] }); }, onError: (e) => toast(errMsg(e), 'error') });
  const admin = perm.has(P.admin);
  return (
    <Panel title="Session explorer" aside={<span>{list.data?.total ?? 0} sessions</span>} subtitle="A session is a verified identity (certificate-bound) that is currently reporting. Terminating a session ends this connection; the agent may open a new one unless it, its certificate, its endpoint or its campaign is revoked or suspended.">
      <select aria-label="Filter session state" className={`${inputCls} mb-3 text-sm`} value={state} onChange={(e) => { setState(e.target.value); setOffset(0); }}><option value="">all states</option>{['CONNECTED', 'IDLE', 'DISCONNECTED', 'EXPIRED', 'REVOKED', 'FAILED'].map((x) => <option key={x}>{x}</option>)}</select>
      {!admin && <Need perm={P.admin} />}
      {rev && <RevocationResult r={rev} />}
      {list.isLoading ? <LoadingSpinner /> : list.error ? <ErrorBox error={list.error} onRetry={() => list.refetch()} /> : !list.data?.items.length ? <Empty>No sessions.</Empty> : (
        <>
          <Table head={['State', 'Agent', 'Identity', 'Controller', 'Connected', 'Last activity', 'Expires', '']}>
            {list.data.items.map((s) => (
              <tr key={s.session_id}><td><St v={s.connection_status} />{s.termination_reason && <div className="text-xs text-text-secondary">{s.termination_reason}</div>}</td><td className="font-mono text-xs">{s.agent_id.slice(0, 8)}…</td><td className="text-xs">{s.authenticated_identity}</td><td className="font-mono text-xs">{s.controller_id.slice(0, 8)}…</td>
                <td className="text-xs">{fmt(s.connected_at)}</td><td className="text-xs">{fmt(s.last_seen_at)}</td><td className="text-xs">{fmt(s.expiration_time)}</td>
                <td className="whitespace-nowrap"><button type="button" className="text-accent underline" onClick={() => setOpen(open === s.session_id ? null : s.session_id)}>History</button>
                  {['CONNECTED', 'IDLE', 'DISCONNECTED'].includes(s.connection_status) && <span className="ml-2"><ReasonAction label="Terminate" disabled={!admin} onSubmit={(reason) => term.mutate({ id: s.session_id, reason })} /></span>}</td></tr>
            ))}
          </Table>
          <Pager total={list.data.total} limit={LIMIT} offset={offset} onChange={setOffset} />
        </>
      )}
      {open && <div className="mt-3 rounded border border-veil/15 p-2 text-xs"><b>Session history</b>{detail.isLoading ? <LoadingSpinner /> : (detail.data?.history ?? []).map((h) => <div key={h.seq}>{fmt(h.occurred_at)} · {h.event_type} · {h.actor} · {h.result}</div>)}</div>}
    </Panel>
  );
}

export function EnrollmentTab({ ws, perm }: { ws: string; perm: Perm }) {
  const qc = useQueryClient(); const toast = useUIStore((s) => s.addToast);
  const [status, setStatus] = useState(''); const [offset, setOffset] = useState(0); const [rev, setRev] = useState<any>(null);
  const [issued, setIssued] = useState<{ name: string; token: string; expires: number } | null>(null);
  const [payload, setPayload] = useState<{ name: string; controller_endpoint: string | null; ca_pem: string; token: string; expires: number } | null>(null);
  const camps = useQuery({ queryKey: ['ro', ws, 'campaigns'], queryFn: () => campaignsApi.list(ws) });
  const ctls = useQuery({ queryKey: ['ro', ws, 'controllers-all'], queryFn: () => opsApi.controllers(ws, { limit: 200 }) });
  const eps = useQuery({ queryKey: ['ro', ws, 'endpoints-all'], queryFn: () => opsApi.endpoints(ws, { limit: 200 }) });
  const assets = useQuery({ queryKey: ['ro', ws, 'assets'], queryFn: () => intelligenceApi.assets(ws, { limit: 200 }) });
  const [f, setF] = useState({ campaign_id: '', controller_id: '', endpoint_id: '', asset_id: '', agent_name: '', ttl_seconds: '3600' });
  const list = useQuery({ queryKey: ['ro', ws, 'enrollments', status, offset], queryFn: () => opsApi.enrollments(ws, { status: status || undefined, limit: LIMIT, offset }), refetchInterval: 15000 });
  const create = useMutation({
    mutationFn: () => opsApi.createEnrollment(ws, { campaign_id: f.campaign_id, controller_id: f.controller_id, endpoint_id: f.endpoint_id || undefined, asset_id: f.asset_id, agent_name: f.agent_name, ttl_seconds: ttl }),
    onSuccess: (r) => { setIssued({ name: f.agent_name, token: r.enrollment_token, expires: r.expires_at }); setF({ ...f, agent_name: '', asset_id: '' }); qc.invalidateQueries({ queryKey: ['ro', ws] }); }, onError: (e) => toast(errMsg(e), 'error'),
  });
  const revoke = useMutation({ mutationFn: ({ id, reason }: { id: string; reason: string }) => opsApi.revokeEnrollment(ws, id, reason), onSuccess: (r) => { setRev(r); qc.invalidateQueries({ queryKey: ['ro', ws] }); }, onError: (e) => toast(errMsg(e), 'error') });
  const genPayload = useMutation({
    mutationFn: () => opsApi.generatePayload(ws, { campaign_id: f.campaign_id, controller_id: f.controller_id, endpoint_id: f.endpoint_id || undefined, asset_id: f.asset_id, agent_name: f.agent_name, ttl_seconds: ttl }),
    onSuccess: (r) => { setPayload({ name: f.agent_name, controller_endpoint: r.controller_endpoint, ca_pem: r.ca_pem, token: r.enrollment_token, expires: r.token_expires_at }); setF({ ...f, agent_name: '', asset_id: '' }); qc.invalidateQueries({ queryKey: ['ro', ws] }); },
    onError: (e) => toast(errMsg(e), 'error'),
  });
  const admin = perm.has(P.admin); const op = canOperate(perm);
  const campaigns = (camps.data?.items ?? []).filter((c) => c.status === 'active');
  const ctlOpts = (ctls.data?.items ?? []).filter((c) => c.campaign_id === f.campaign_id && ['READY', 'DEGRADED'].includes(c.status));
  const epOpts = (eps.data?.items ?? []).filter((e) => e.controller_id === f.controller_id && e.status === 'active');
  const assetList: any[] = (assets.data as any)?.items ?? [];
  const ttls = ttlOptions(Number(epOpts.find((e) => e.endpoint_id === f.endpoint_id)?.enrollment_policy?.max_token_ttl_seconds ?? 3600));
  const ttl = ttls.some(([s]) => s === Number(f.ttl_seconds)) ? Number(f.ttl_seconds) : ttls[ttls.length - 1][0];
  return (
    <>
      <Panel title="Request an enrollment" subtitle="The campaign must be active, the controller READY or DEGRADED, and the asset registered and inside the campaign scope. The platform issues a short-lived one-time token; the agent exchanges it (with a CSR) for a client certificate.">
        {!op && <Need perm={P.operate} />}
        <div className="grid gap-3 sm:grid-cols-3">
          <Field label="Active campaign"><select aria-label="Enrollment campaign" className={inputCls} value={f.campaign_id} onChange={(e) => setF({ ...f, campaign_id: e.target.value, controller_id: '', endpoint_id: '' })}><option value="">select…</option>{campaigns.map((c) => <option key={c.campaign_id} value={c.campaign_id}>{c.name}</option>)}</select></Field>
          <Field label="Controller"><select aria-label="Enrollment controller" className={inputCls} value={f.controller_id} onChange={(e) => setF({ ...f, controller_id: e.target.value, endpoint_id: '' })}><option value="">select…</option>{ctlOpts.map((c) => <option key={c.controller_id} value={c.controller_id}>{c.controller_name}</option>)}</select></Field>
          <Field label="Endpoint (optional)"><select aria-label="Enrollment endpoint" className={inputCls} value={f.endpoint_id} onChange={(e) => setF({ ...f, endpoint_id: e.target.value })}><option value="">none</option>{epOpts.map((e) => <option key={e.endpoint_id} value={e.endpoint_id}>{e.endpoint_name}</option>)}</select></Field>
          <Field label="Registered asset"><input aria-label="Asset id" list="ro-assets" className={inputCls} value={f.asset_id} onChange={(e) => setF({ ...f, asset_id: e.target.value })} /><datalist id="ro-assets">{assetList.map((x) => <option key={x.asset_id} value={x.asset_id}>{x.display_name}</option>)}</datalist></Field>
          <Field label="Agent name"><input aria-label="Agent name" className={inputCls} value={f.agent_name} onChange={(e) => setF({ ...f, agent_name: e.target.value })} /></Field>
          <Field label="Token valid for"><select aria-label="Token lifetime" className={inputCls} value={String(ttl)} onChange={(e) => setF({ ...f, ttl_seconds: e.target.value })}>{ttls.map(([s, l]) => <option key={s} value={s}>{l}</option>)}</select></Field>
        </div>
        <div className="mt-3 flex flex-wrap gap-2">
          <button type="button" className={btn} disabled={!op || !f.campaign_id || !f.controller_id || !f.asset_id.trim() || !f.agent_name.trim() || create.isPending} onClick={() => create.mutate()}>Issue enrollment authorization</button>
          <button type="button" className={btn} disabled={!admin || !f.campaign_id || !f.controller_id || !f.asset_id.trim() || !f.agent_name.trim() || genPayload.isPending} onClick={() => genPayload.mutate()} title="Requires agents:admin and an approved, in-window rules of engagement document">Generate full payload bundle (admin + ROE)</button>
        </div>
        {!admin && <p className="mt-1 text-xs text-text-secondary">Generating a ready-to-use payload bundle (controller endpoint + CA + token together) needs {P.admin} and an approved rules of engagement document; a plain enrollment token above only needs {P.operate}.</p>}
        {issued && <div role="status" className="mt-3 rounded border border-amber-400/40 p-3 text-sm"><b>Enrollment token for {issued.name}</b> (expires {fmt(issued.expires)}). Copy it now; it cannot be shown again.
          <div className="mt-1 flex items-center gap-2"><code className="break-all rounded bg-black/30 px-2 py-1 text-xs">{issued.token}</code><button type="button" className={btn} onClick={() => navigator.clipboard?.writeText(issued.token)}>Copy</button><button type="button" className="underline" onClick={() => setIssued(null)}>Dismiss</button></div></div>}
        {payload && (
          <div role="status" className="mt-3 rounded border border-amber-400/40 p-3 text-sm">
            <b>Agent payload bundle for {payload.name}</b> (token expires {fmt(payload.expires)}). Copy it now; the token cannot be shown again.
            <dl className="mt-2 grid gap-1 text-xs">
              <div><dt className="inline font-medium">Controller endpoint: </dt><dd className="inline font-mono">{payload.controller_endpoint ?? '(platform-internal; use the gateway base URL)'}</dd></div>
            </dl>
            <div className="mt-1 flex items-center gap-2"><code className="break-all rounded bg-black/30 px-2 py-1 text-xs">{payload.token}</code><button type="button" className={btn} onClick={() => navigator.clipboard?.writeText(payload.token)}>Copy token</button></div>
            <div className="mt-1 flex items-center gap-2"><button type="button" className={btn} onClick={() => navigator.clipboard?.writeText(JSON.stringify({ controller_endpoint: payload.controller_endpoint, ca_pem: payload.ca_pem, enrollment_token: payload.token, token_expires_at: payload.expires }, null, 2))}>Copy full bundle (JSON)</button><button type="button" className="underline" onClick={() => setPayload(null)}>Dismiss</button></div>
          </div>
        )}
      </Panel>
      <Panel title="Enrollment center" aside={<span>{list.data?.total ?? 0} requests</span>}>
        <select aria-label="Filter enrollment status" className={`${inputCls} mb-3 text-sm`} value={status} onChange={(e) => { setStatus(e.target.value); setOffset(0); }}><option value="">all</option>{['pending', 'enrolled', 'expired', 'revoked', 'failed'].map((x) => <option key={x}>{x}</option>)}</select>
        {rev && <RevocationResult r={rev} />}
        {list.isLoading ? <LoadingSpinner /> : list.error ? <ErrorBox error={list.error} onRetry={() => list.refetch()} /> : !list.data?.items.length ? <Empty>No enrollment requests.</Empty> : (
          <>
            <Table head={['Agent', 'Status', 'Asset', 'Scope decision', 'Requested by', 'Expires', 'Enrolled', '']}>
              {list.data.items.map((e) => (
                <tr key={e.enrollment_id}><td>{e.agent_name}</td><td><St v={e.status} /></td><td className="font-mono text-xs">{e.asset_id}</td><td className="text-xs">{e.scope_decision?.reason ?? '-'}</td><td className="text-xs">{e.requested_by}</td><td className="text-xs">{fmt(e.expires_at)}</td><td className="text-xs">{fmt(e.enrolled_at)}</td>
                  <td>{['pending', 'enrolled'].includes(e.status) && <ReasonAction label="Revoke" disabled={!admin} onSubmit={(reason) => revoke.mutate({ id: e.enrollment_id, reason })} />}</td></tr>
              ))}
            </Table>
            <Pager total={list.data.total} limit={LIMIT} offset={offset} onChange={setOffset} />
          </>
        )}
      </Panel>
    </>
  );
}
