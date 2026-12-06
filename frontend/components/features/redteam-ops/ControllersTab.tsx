'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { GlassCard } from '@/components/ui/GlassCard';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Drawer, Empty, ErrorBox, KV } from '@/components/features/platform-audit/shared';
import { Panel } from '@/components/console';
import { campaignsApi } from '@/lib/api/campaigns';
import { Controller, Endpoint, OPS_PERMISSIONS as P, opsApi } from '@/lib/api/redteam-ops';
import { useUIStore } from '@/lib/store/uiStore';
import { Need, Section, fmt } from '@/components/features/campaigns/common';
import { Field, Pager, ReasonAction, RevocationResult, St, Table, btn, canOperate, errMsg, inputCls } from './ui';
import { ControllerEdit, EndpointEdit } from './EditForms';

type Perm = { has: (p: string) => boolean };
const LIMIT = 15;

export function ControllersTab({ ws, perm }: { ws: string; perm: Perm }) {
  const qc = useQueryClient(); const toast = useUIStore((s) => s.addToast);
  const [q, setQ] = useState(''); const [status, setStatus] = useState(''); const [offset, setOffset] = useState(0); const [open, setOpen] = useState<string | null>(null);
  const list = useQuery({ queryKey: ['ro', ws, 'controllers', q, status, offset], queryFn: () => opsApi.controllers(ws, { q: q || undefined, status: status || undefined, limit: LIMIT, offset }), refetchInterval: 20000 });
  const camps = useQuery({ queryKey: ['ro', ws, 'campaigns'], queryFn: () => campaignsApi.list(ws) });
  const [f, setF] = useState({ campaign_id: '', controller_name: '', controller_type: 'internal', deployment_environment: 'lab', version: '', endpoint_reference: '' });
  const create = useMutation({
    mutationFn: () => opsApi.createController(ws, { ...f, version: f.version || undefined, endpoint_reference: f.endpoint_reference || undefined }),
    onSuccess: () => { toast('Controller registered', 'success'); setF({ ...f, controller_name: '', endpoint_reference: '' }); qc.invalidateQueries({ queryKey: ['ro', ws] }); }, onError: (e) => toast(errMsg(e), 'error'),
  });
  const campaigns = (camps.data?.items ?? []).filter((c) => !['completed', 'expired', 'cancelled'].includes(c.status));   // the server refuses ended campaigns
  return (
    <>
      <Panel title="Register a controller" subtitle="Registering records an administrator's declaration; it never starts a listener. Starting a controller runs a real health check that decides READY / DEGRADED / FAILED.">
        {!canOperate(perm) && <Need perm={P.operate} />}
        <div className="grid gap-3 sm:grid-cols-3">
          <Field label="Campaign"><select aria-label="Campaign" className={inputCls} value={f.campaign_id} onChange={(e) => setF({ ...f, campaign_id: e.target.value })}><option value="">select…</option>{campaigns.map((c) => <option key={c.campaign_id} value={c.campaign_id}>{c.name} ({c.status})</option>)}</select></Field>
          <Field label="Name"><input aria-label="Controller name" className={inputCls} value={f.controller_name} onChange={(e) => setF({ ...f, controller_name: e.target.value })} /></Field>
          <Field label="Type"><select aria-label="Controller type" className={inputCls} value={f.controller_type} onChange={(e) => setF({ ...f, controller_type: e.target.value })}><option value="internal">internal (platform-managed)</option><option value="remote">remote</option></select></Field>
          <Field label="Environment"><select aria-label="Environment" className={inputCls} value={f.deployment_environment} onChange={(e) => setF({ ...f, deployment_environment: e.target.value })}>{['lab', 'development', 'staging', 'production'].map((x) => <option key={x}>{x}</option>)}</select></Field>
          <Field label="Version"><input aria-label="Version" className={inputCls} value={f.version} onChange={(e) => setF({ ...f, version: e.target.value })} /></Field>
          <Field label="Endpoint reference (https, remote only)"><input aria-label="Endpoint reference" placeholder="https://controller.example.com" className={inputCls} value={f.endpoint_reference} onChange={(e) => setF({ ...f, endpoint_reference: e.target.value })} /></Field>
        </div>
        <button type="button" className={`${btn} mt-3`} disabled={!canOperate(perm) || !f.campaign_id || !f.controller_name.trim() || create.isPending} onClick={() => create.mutate()}>Register controller</button>
      </Panel>
      <Panel title="Controller explorer" aside={<span>{list.data?.total ?? 0} controllers</span>}>
        <div className="mb-3 flex flex-wrap gap-2 text-sm">
          <input aria-label="Search controllers" placeholder="Search name or endpoint" value={q} onChange={(e) => { setQ(e.target.value); setOffset(0); }} className={`${inputCls} w-64`} />
          <select aria-label="Filter status" className={inputCls} value={status} onChange={(e) => { setStatus(e.target.value); setOffset(0); }}><option value="">all statuses</option>{['REGISTERED', 'INITIALIZING', 'READY', 'DEGRADED', 'MAINTENANCE', 'STOPPING', 'STOPPED', 'FAILED', 'REVOKED'].map((x) => <option key={x}>{x}</option>)}</select>
        </div>
        {list.isLoading ? <LoadingSpinner /> : list.error ? <ErrorBox error={list.error} onRetry={() => list.refetch()} /> : !list.data?.items.length ? <Empty>No controllers match.</Empty> : (
          <>
            <Table head={['Name', 'Type', 'Lifecycle', 'Observed', 'Health', 'Last check', '']}>
              {list.data.items.map((c) => (
                <tr key={c.controller_id}><td>{c.controller_name}<div className="text-xs text-text-secondary">{c.deployment_environment} {c.version ? `· v${c.version}` : ''}</div></td><td>{c.controller_type}</td><td><St v={c.status} /></td><td><St v={c.observed_state} /></td><td><St v={c.health_status} /></td>
                  <td className="text-xs">{fmt(c.last_health_check)}</td><td><button type="button" className="text-accent underline" onClick={() => setOpen(c.controller_id)}>Open</button></td></tr>
              ))}
            </Table>
            <Pager total={list.data.total} limit={LIMIT} offset={offset} onChange={setOffset} />
          </>
        )}
      </Panel>
      {open && <ControllerDrawer ws={ws} id={open} perm={perm} onClose={() => setOpen(null)} />}
    </>
  );
}

function ControllerDrawer({ ws, id, perm, onClose }: { ws: string; id: string; perm: Perm; onClose: () => void }) {
  const qc = useQueryClient(); const toast = useUIStore((s) => s.addToast);
  const c = useQuery({ queryKey: ['ro', ws, 'controller', id], queryFn: () => opsApi.controller(ws, id) });
  const h = useQuery({ queryKey: ['ro', ws, 'controller-health', id], queryFn: () => opsApi.controllerHealth(ws, id) });
  const [result, setResult] = useState<any>(null);
  const inv = () => qc.invalidateQueries({ queryKey: ['ro', ws] });
  const act = useMutation({ mutationFn: (fn: () => Promise<any>) => fn(), onSuccess: (r) => { setResult(r?.state?.startsWith?.('REVOCATION') ? r : null); toast('Done', 'success'); inv(); }, onError: (e) => toast(errMsg(e), 'error') });
  const d = c.data as Controller | undefined; const admin = perm.has(P.admin); const op = canOperate(perm); const live = !!d && d.status !== 'REVOKED';
  return (
    <Drawer title={d?.controller_name ?? 'Controller'} onClose={onClose}>
      {c.isLoading ? <LoadingSpinner /> : c.error || !d ? <ErrorBox error={c.error} onRetry={() => c.refetch()} /> : (
        <>
          <dl><KV label="Lifecycle (requested)"><St v={d.status} /></KV><KV label="Observed state"><St v={d.observed_state} /> <span className="text-xs text-text-secondary">{d.state_note}</span></KV><KV label="Health"><St v={d.health_status} /></KV>
            <KV label="Type / environment">{d.controller_type} · {d.deployment_environment}</KV><KV label="Endpoint reference">{d.endpoint_reference ?? '-'}</KV><KV label="Certificate">{d.certificate_reference ?? '-'}</KV>
            <KV label="Campaign"><span className="font-mono text-xs">{d.campaign_id}</span></KV><KV label="Agents / live sessions">{d.agents ?? 0} / {d.live_sessions ?? 0}</KV><KV label="Last healthy">{fmt(d.last_healthy_at)}</KV>
            {d.revoke_reason && <KV label="Revoked">{d.revoke_reason}</KV>}</dl>
          {!admin && <Need perm={P.admin} />}
          <div className="mt-3 flex flex-wrap gap-2">
            <button type="button" className={btn} disabled={!op || !live} onClick={() => act.mutate(() => opsApi.checkController(ws, id))}>Run health check</button>
            <button type="button" className={btn} disabled={!op || !['REGISTERED', 'STOPPED', 'FAILED'].includes(d.status)} onClick={() => act.mutate(() => opsApi.startController(ws, id))}>Start</button>
            <button type="button" className={btn} disabled={!op || !['READY', 'DEGRADED'].includes(d.status)} onClick={() => act.mutate(() => opsApi.maintenance(ws, id, true))}>Maintenance on</button>
            <button type="button" className={btn} disabled={!op || d.status !== 'MAINTENANCE'} onClick={() => act.mutate(() => opsApi.maintenance(ws, id, false))}>Maintenance off</button>
          </div>
          <div className="mt-2 flex flex-col gap-2">
            <ReasonAction label="Deactivate" disabled={!admin || !['READY', 'DEGRADED', 'MAINTENANCE', 'INITIALIZING', 'FAILED'].includes(d.status)} onSubmit={(r) => act.mutate(() => opsApi.deactivateController(ws, id, r))} />
            <ReasonAction label="Revoke controller" disabled={!admin || !live} onSubmit={(r) => act.mutate(() => opsApi.revokeController(ws, id, r))} />
          </div>
          {result && <RevocationResult r={result} />}
          {live && <ControllerEdit key={d.row_version} ws={ws} c={d} disabled={!op} busy={act.isPending} onSave={(body) => act.mutate(() => opsApi.patchController(ws, id, body))} />}
          <Section>Endpoints</Section>
          {d.endpoints?.length ? <ul className="text-sm">{d.endpoints.map((e) => <li key={e.endpoint_id}>{e.endpoint_name} · {e.hostname}:{e.port} <St v={e.status} /></li>)}</ul> : <Empty>No endpoints.</Empty>}
          <Section>Health history</Section>
          {h.data?.degradation_reasons?.length ? <ul className="mb-2 list-disc pl-5 text-xs text-amber-300">{h.data.degradation_reasons.map((x) => <li key={x}>{x}</li>)}</ul> : null}
          {h.data?.history?.length ? h.data.history.slice(0, 8).map((o) => (
            <details key={o.obs_id} className="mb-1 text-xs"><summary><St v={o.overall} /> {fmt(o.checked_at)} · {o.duration_ms ?? '-'} ms</summary>
              <ul className="ml-4 mt-1">{Object.entries(o.checks).map(([k, v]) => <li key={k}><b>{k}</b>: <St v={v.status} /> {v.detail}</li>)}</ul></details>
          )) : <Empty>No health observations yet.</Empty>}
        </>
      )}
    </Drawer>
  );
}
export function EndpointsTab({ ws, perm }: { ws: string; perm: Perm }) {
  const qc = useQueryClient(); const toast = useUIStore((s) => s.addToast);
  const [offset, setOffset] = useState(0); const [status, setStatus] = useState(''); const [open, setOpen] = useState<string | null>(null);
  const list = useQuery({ queryKey: ['ro', ws, 'endpoints', status, offset], queryFn: () => opsApi.endpoints(ws, { status: status || undefined, limit: LIMIT, offset }), refetchInterval: 20000 });
  const ctls = useQuery({ queryKey: ['ro', ws, 'controllers-all'], queryFn: () => opsApi.controllers(ws, { limit: 200 }) });
  const [f, setF] = useState({ controller_id: '', endpoint_name: '', protocol: 'https', hostname: '', port: '8443', allowed_networks: '', connection_limit: '100' });
  const create = useMutation({
    mutationFn: () => opsApi.createEndpoint(ws, { controller_id: f.controller_id, endpoint_name: f.endpoint_name, protocol: f.protocol, hostname: f.hostname, port: Number(f.port), connection_limit: Number(f.connection_limit),
      allowed_networks: f.allowed_networks.split(/[\s,]+/).filter(Boolean) }),
    onSuccess: () => { toast('Endpoint registered', 'success'); setF({ ...f, endpoint_name: '', hostname: '' }); qc.invalidateQueries({ queryKey: ['ro', ws] }); }, onError: (e) => toast(errMsg(e), 'error'),
  });
  return (
    <>
      <Panel title="Register a communication endpoint" subtitle="HTTPS or mutually-authenticated TLS only. An endpoint is an admission rule (allowed networks, enrollment policy, connection limit); the platform does not open a socket for it.">
        {!canOperate(perm) && <Need perm={P.operate} />}
        <div className="grid gap-3 sm:grid-cols-3">
          <Field label="Controller"><select aria-label="Endpoint controller" className={inputCls} value={f.controller_id} onChange={(e) => setF({ ...f, controller_id: e.target.value })}><option value="">select…</option>{(ctls.data?.items ?? []).filter((c) => c.status !== 'REVOKED').map((c) => <option key={c.controller_id} value={c.controller_id}>{c.controller_name}</option>)}</select></Field>
          <Field label="Name"><input aria-label="Endpoint name" className={inputCls} value={f.endpoint_name} onChange={(e) => setF({ ...f, endpoint_name: e.target.value })} /></Field>
          <Field label="Protocol"><select aria-label="Protocol" className={inputCls} value={f.protocol} onChange={(e) => setF({ ...f, protocol: e.target.value })}><option value="https">https (TLS)</option><option value="mtls">mtls (mutual TLS)</option></select></Field>
          <Field label="Hostname"><input aria-label="Hostname" className={inputCls} value={f.hostname} onChange={(e) => setF({ ...f, hostname: e.target.value })} /></Field>
          <Field label="Port"><input aria-label="Port" type="number" min={1} max={65535} className={inputCls} value={f.port} onChange={(e) => setF({ ...f, port: e.target.value })} /></Field>
          <Field label="Allowed networks (CIDR, comma separated; empty = any)"><input aria-label="Allowed networks" placeholder="10.0.0.0/24, 192.168.1.0/24" className={inputCls} value={f.allowed_networks} onChange={(e) => setF({ ...f, allowed_networks: e.target.value })} /></Field>
        </div>
        <button type="button" className={`${btn} mt-3`} disabled={!canOperate(perm) || !f.controller_id || !f.endpoint_name.trim() || !f.hostname.trim() || create.isPending} onClick={() => create.mutate()}>Register endpoint</button>
      </Panel>
      <Panel title="Endpoint inventory" aside={<span>{list.data?.total ?? 0} endpoints</span>}>
        <select aria-label="Filter endpoint status" className={`${inputCls} mb-3 text-sm`} value={status} onChange={(e) => { setStatus(e.target.value); setOffset(0); }}><option value="">all statuses</option>{['registered', 'active', 'inactive', 'expired', 'revoked'].map((x) => <option key={x}>{x}</option>)}</select>
        {list.isLoading ? <LoadingSpinner /> : list.error ? <ErrorBox error={list.error} onRetry={() => list.refetch()} /> : !list.data?.items.length ? <Empty>No endpoints.</Empty> : (
          <>
            <Table head={['Name', 'Address', 'Protocol', 'Status', 'Health', 'Networks', 'Expires', '']}>
              {list.data.items.map((e) => <tr key={e.endpoint_id}><td>{e.endpoint_name}</td><td className="font-mono text-xs">{e.hostname}:{e.port}</td><td>{e.protocol}</td><td><St v={e.status} /></td><td><St v={e.health_status} /></td>
                <td className="text-xs">{e.allowed_networks.length ? e.allowed_networks.join(', ') : 'any'}</td><td className="text-xs">{fmt(e.expires_at)}</td><td><button type="button" className="text-accent underline" onClick={() => setOpen(e.endpoint_id)}>Open</button></td></tr>)}
            </Table>
            <Pager total={list.data.total} limit={LIMIT} offset={offset} onChange={setOffset} />
          </>
        )}
      </Panel>
      {open && <EndpointDrawer ws={ws} id={open} perm={perm} onClose={() => setOpen(null)} />}
    </>
  );
}

function EndpointDrawer({ ws, id, perm, onClose }: { ws: string; id: string; perm: Perm; onClose: () => void }) {
  const qc = useQueryClient(); const toast = useUIStore((s) => s.addToast);
  const e = useQuery({ queryKey: ['ro', ws, 'endpoint', id], queryFn: () => opsApi.endpoint(ws, id) });
  const h = useQuery({ queryKey: ['ro', ws, 'endpoint-health', id], queryFn: () => opsApi.endpointHealth(ws, id) });
  const [result, setResult] = useState<any>(null);
  const act = useMutation({ mutationFn: (fn: () => Promise<any>) => fn(), onSuccess: (r) => { setResult(r?.state?.startsWith?.('REVOCATION') ? r : null); toast('Done', 'success'); qc.invalidateQueries({ queryKey: ['ro', ws] }); }, onError: (er) => toast(errMsg(er), 'error') });
  const d = e.data as Endpoint | undefined; const admin = perm.has(P.admin); const op = canOperate(perm);
  return (
    <Drawer title={d?.endpoint_name ?? 'Endpoint'} onClose={onClose}>
      {e.isLoading ? <LoadingSpinner /> : e.error || !d ? <ErrorBox error={e.error} onRetry={() => e.refetch()} /> : (
        <>
          <dl><KV label="Status"><St v={d.status} /></KV><KV label="Health"><St v={d.health_status} /></KV><KV label="Address">{d.hostname}:{d.port} ({d.protocol})</KV><KV label="Certificate">{d.certificate_reference ?? '-'}</KV>
            <KV label="Allowed networks">{d.allowed_networks.length ? d.allowed_networks.join(', ') : 'any address'}</KV><KV label="Connection limit">{d.connection_limit} ({d.live_sessions ?? 0} live)</KV><KV label="Enrollment policy"><code className="text-xs">{JSON.stringify(d.enrollment_policy)}</code></KV>
            <KV label="Expires">{fmt(d.expires_at)}</KV><KV label="Platform listener">{d.listener_started_by_platform ? 'started' : 'none (admission rule only)'}</KV></dl>
          {d.validation?.length ? <ul className="my-2 text-xs">{d.validation.map((v) => <li key={v.message} className={v.level === 'error' ? 'text-red-300' : 'text-amber-300'}>{v.level}: {v.message}</li>)}</ul> : <p className="my-2 text-xs text-emerald-300">Configuration valid.</p>}
          {!admin && <Need perm={P.admin} />}
          <div className="flex flex-wrap gap-2">
            <button type="button" className={btn} disabled={!op || d.status === 'revoked'} onClick={() => act.mutate(() => opsApi.checkEndpoint(ws, id))}>Run health check</button>
            <button type="button" className={btn} disabled={!op || !['registered', 'inactive', 'expired'].includes(d.status)} onClick={() => act.mutate(() => opsApi.activateEndpoint(ws, id))}>Activate</button>
          </div>
          <div className="mt-2 flex flex-col gap-2">
            <ReasonAction label="Deactivate" disabled={!admin || !['registered', 'active'].includes(d.status)} onSubmit={(r) => act.mutate(() => opsApi.deactivateEndpoint(ws, id, r))} />
            <ReasonAction label="Revoke endpoint" disabled={!admin || d.status === 'revoked'} onSubmit={(r) => act.mutate(() => opsApi.revokeEndpoint(ws, id, r))} />
          </div>
          {result && <RevocationResult r={result} />}
          {d.status !== 'revoked' && <EndpointEdit key={d.row_version} ws={ws} e={d} disabled={!op} busy={act.isPending} onSave={(body) => act.mutate(() => opsApi.patchEndpoint(ws, id, body))} />}
          <Section>Health history</Section>
          {h.data?.history?.length ? h.data.history.slice(0, 8).map((o) => <div key={o.obs_id} className="text-xs"><St v={o.overall} /> {fmt(o.checked_at)} {o.error ? `· ${o.error}` : ''}</div>) : <Empty>No observations yet.</Empty>}
        </>
      )}
    </Drawer>
  );
}
