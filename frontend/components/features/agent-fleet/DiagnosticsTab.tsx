'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Empty, ErrorBox } from '@/components/features/platform-audit/shared';
import { Panel } from '@/components/console';
import { fmt } from '@/components/features/campaigns/common';
import { FLEET_PERMISSIONS as P, fleetApi as api } from '@/lib/api/agent-fleet';
import { Drawer, Field, Json, Pager, Perm, ReasonAction, St, Table, btn, canOperate, errMsg, inputCls, short } from './ui';

type Schema = { properties?: Record<string, { type?: string; enum?: string[]; items?: { enum?: string[]; type?: string }; minimum?: number; maximum?: number; default?: any; pattern?: string; maxLength?: number }>; required?: string[]; minProperties?: number };

/** Parameter form generated ONLY from the capability's own input schema: there is no free-form field, so no command, script or path can be entered. */
function ParamFields({ schema, value, onChange }: { schema: Schema; value: Record<string, any>; onChange: (v: Record<string, any>) => void }) {
  const props = Object.entries(schema.properties ?? {});
  if (!props.length) return <p className="text-xs text-text-secondary md:col-span-3">This capability takes no parameters.</p>;
  return (
    <>
      {props.map(([k, s]) => {
        const req = schema.required?.includes(k);
        if (s.type === 'array' && s.items?.enum) {
          const cur: string[] = value[k] ?? [];
          return <fieldset key={k} className="md:col-span-3"><legend className="text-xs text-text-secondary">{k}{req ? ' *' : ''}</legend><div className="flex flex-wrap gap-3 text-sm">{s.items.enum.map((o) => <label key={o} className="flex items-center gap-1"><input type="checkbox" aria-label={`${k} ${o}`} checked={cur.includes(o)} onChange={(e) => onChange({ ...value, [k]: e.target.checked ? [...cur, o] : cur.filter((x) => x !== o) })} />{o}</label>)}</div></fieldset>;
        }
        if (s.type === 'array') {
          const itemsNum = s.items?.type === 'integer' || s.items?.type === 'number';
          const raw: string = Array.isArray(value[k]) ? value[k].join(', ') : '';
          return <Field key={k} label={`${k}${req ? ' *' : ''} (comma-separated${itemsNum ? ' numbers' : ''})`}>
            <input aria-label={k} value={raw} placeholder={itemsNum ? '80, 443, 8080' : 'a, b, c'} onChange={(e) => {
              const parts = e.target.value.split(',').map((p) => p.trim()).filter(Boolean);
              const next = { ...value };
              if (!parts.length) delete next[k]; else next[k] = itemsNum ? parts.map(Number).filter((n) => !Number.isNaN(n)) : parts;
              onChange(next);
            }} className={inputCls} />
          </Field>;
        }
        if (s.enum) return <Field key={k} label={`${k}${req ? ' *' : ''}`}><select aria-label={k} value={value[k] ?? ''} onChange={(e) => onChange({ ...value, [k]: e.target.value })} className={inputCls}><option value="">Select</option>{s.enum.map((o) => <option key={o} value={o}>{o}</option>)}</select></Field>;
        const num = s.type === 'integer' || s.type === 'number';
        return <Field key={k} label={`${k}${req ? ' *' : ''}${num && s.minimum !== undefined ? ` (${s.minimum}-${s.maximum ?? ''})` : ''}`}><input aria-label={k} value={value[k] ?? ''} inputMode={num ? 'numeric' : undefined} maxLength={s.maxLength} onChange={(e) => { const raw = e.target.value; const next = { ...value }; if (raw === '') delete next[k]; else next[k] = num ? Number(raw) : raw; onChange(next); }} className={inputCls} /></Field>;
      })}
    </>
  );
}

export function DiagnosticsTab({ ws, perm }: { ws: string; perm: Perm }) {
  const qc = useQueryClient();
  const agents = useQuery({ queryKey: ['af', ws, 'agents', 'enrolled'], queryFn: () => api.agents(ws, { status: 'enrolled', limit: 200 }) });
  const caps = useQuery({ queryKey: ['af', ws, 'capabilities', 'active'], queryFn: () => api.capabilities(ws, { status: 'active' }) });
  const [agent, setAgent] = useState(''); const [capKey, setCapKey] = useState(''); const [params, setParams] = useState<Record<string, any>>({}); const [ttl, setTtl] = useState('600');
  const [status, setStatus] = useState(''); const [offset, setOffset] = useState(0); const [open, setOpen] = useState<string | null>(null); const [msg, setMsg] = useState<string | null>(null);
  const list = useQuery({
    queryKey: ['af', ws, 'diagnostics', status, offset], queryFn: () => api.diagnostics(ws, { status: status || undefined, limit: 25, offset }),
    refetchInterval: (q) => ((q.state.data as { items: { status: string }[] } | undefined)?.items.some((t) => ['queued', 'delivered', 'cancel_requested'].includes(t.status)) ? 4000 : false),
  });
  const detail = useQuery({ queryKey: ['af', ws, 'diagnostic', open], queryFn: () => api.diagnostic(ws, open as string), enabled: !!open, refetchInterval: 4000 });
  const scopeWarnings = useQuery({ queryKey: ['af', ws, 'diagnostics', 'scope-warnings'], queryFn: () => api.audit(ws, { event_type: 'fleet.task.scope_checked', limit: 20 }), refetchInterval: 15000 });
  const roeWarnings = useQuery({ queryKey: ['af', ws, 'diagnostics', 'roe-warnings'], queryFn: () => api.audit(ws, { event_type: 'fleet.task.roe_warning', limit: 10 }), refetchInterval: 15000 });
  const outOfScope = (scopeWarnings.data?.items ?? []).filter((e) => e.result === 'warning');
  const cap = caps.data?.items.find((c) => `${c.capability_id}@${c.version}` === capKey);
  const create = useMutation({
    mutationFn: () => api.createDiagnostic(ws, { agent_id: agent, capability_id: cap!.capability_id, version: cap!.version, params, ttl_seconds: Math.max(30, Number(ttl) || 600) }),
    onSuccess: (t) => { setMsg(null); setOpen(t.task_id); qc.invalidateQueries({ queryKey: ['af', ws, 'diagnostics'] }); }, onError: (e) => setMsg(errMsg(e)),
  });
  const cancel = useMutation({ mutationFn: ({ id, reason }: { id: string; reason: string }) => api.cancelDiagnostic(ws, id, reason), onSuccess: () => { setMsg(null); qc.invalidateQueries({ queryKey: ['af', ws] }); }, onError: (e) => setMsg(errMsg(e)) });
  const d = detail.data;
  return (
    <>
      {(outOfScope.length > 0 || (roeWarnings.data?.items.length ?? 0) > 0) && (
        <Panel title="Governance warnings" aside={<span>{outOfScope.length + (roeWarnings.data?.items.length ?? 0)}</span>} subtitle="A net.reachability/net.port_scan target left the campaign's declared scope, or the rules of engagement were not met. Both are recorded, never blocking, so the operator is trusted to choose the right target and timing; review these to see who ran what and why.">
          <ul className="space-y-1 text-xs">
            {outOfScope.map((e) => <li key={e.seq} className="rounded border border-amber-400/30 p-2"><span className="text-text-secondary">{fmt(e.occurred_at)}</span> · <b>{e.actor}</b> · target <span className="font-mono">{String(e.payload?.target ?? '')}</span> · {String(e.payload?.reason ?? '')}</li>)}
            {(roeWarnings.data?.items ?? []).map((e) => <li key={e.seq} className="rounded border border-amber-400/30 p-2"><span className="text-text-secondary">{fmt(e.occurred_at)}</span> · <b>{e.actor}</b> · {(e.payload?.violations ?? []).join('; ')}</li>)}
          </ul>
        </Panel>
      )}
      <Panel title="Request a diagnostic" subtitle="Read-only, non-destructive checks from the signed registry. The request is authorized now (policy, capability, signature) and finally by the agent against its own signed policy. Campaign scope for a net.* target and the rules of engagement are recorded, not blocking (see Governance warnings above).">
        {canOperate(perm) ? (
          <form className="grid gap-3 md:grid-cols-3" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
            <Field label="Agent"><select aria-label="Diagnostic agent" value={agent} onChange={(e) => setAgent(e.target.value)} className={inputCls}><option value="">Select</option>{(agents.data?.items ?? []).map((a) => <option key={a.agent_id} value={a.agent_id}>{a.agent_name}</option>)}</select></Field>
            <Field label="Capability"><select aria-label="Diagnostic capability" value={capKey} onChange={(e) => { setCapKey(e.target.value); setParams({}); }} className={inputCls}><option value="">Select</option>{(caps.data?.items ?? []).map((c) => <option key={`${c.capability_id}@${c.version}`} value={`${c.capability_id}@${c.version}`}>{c.name} ({c.capability_id})</option>)}</select></Field>
            <Field label="Request valid for (seconds)"><input aria-label="Diagnostic ttl" value={ttl} onChange={(e) => setTtl(e.target.value)} inputMode="numeric" className={`${inputCls} w-28`} /></Field>
            {cap && <><p className="text-xs text-text-secondary md:col-span-3">{cap.description}</p><ParamFields schema={cap.input_schema as Schema} value={params} onChange={setParams} /></>}
            <div className="md:col-span-3"><button type="submit" className={btn} disabled={create.isPending || !agent || !cap}>Request diagnostic</button></div>
          </form>
        ) : <p className="text-xs text-text-secondary">Requesting diagnostics needs {P.operate}.</p>}
        {msg && <p role="alert" className="mt-2 text-sm text-red-700 dark:text-red-300">{msg}</p>}
      </Panel>
      <Panel title="Diagnostics" aside={<select aria-label="Filter diagnostic status" value={status} onChange={(e) => { setStatus(e.target.value); setOffset(0); }} className={inputCls}><option value="">All</option>{['queued', 'delivered', 'succeeded', 'failed', 'rejected', 'cancelled', 'expired'].map((s) => <option key={s} value={s}>{s}</option>)}</select>}>
        {list.isLoading ? <LoadingSpinner /> : list.error || !list.data ? <ErrorBox error={list.error} onRetry={() => list.refetch()} /> : list.data.items.length === 0 ? <Empty>No diagnostics yet.</Empty> : (
          <>
            <Table head={['Created', 'Capability', 'Agent', 'Status', 'By', '']}>
              {list.data.items.map((t) => <tr key={t.task_id}><td className="text-xs">{fmt(t.created_at)}</td><td>{t.capability_id}<span className="text-xs text-text-secondary">@{t.capability_version}</span></td><td className="font-mono text-xs">{short(t.agent_id)}</td><td><St v={t.status} /></td><td className="text-xs">{t.requested_by}</td><td><button type="button" className="text-xs underline" onClick={() => setOpen(t.task_id)}>Details</button></td></tr>)}
            </Table>
            <Pager total={list.data.total} limit={list.data.limit} offset={list.data.offset} onChange={setOffset} />
          </>
        )}
      </Panel>
      {open && (
        <Drawer title={`Diagnostic ${short(open)}`} onClose={() => setOpen(null)}>
          {!d ? <LoadingSpinner /> : (
            <div className="space-y-3 text-sm">
              <p><St v={d.status} /> {d.capability_id}@{d.capability_version} on agent {short(d.agent_id)} · requested by {d.requested_by} {fmt(d.created_at)}</p>
              {d.error && <p className="text-xs text-red-700 dark:text-red-300">{d.error}</p>}
              <section><h4 className="font-medium">Authorization recorded at request time</h4><Json v={d.authorization} /></section>
              <section><h4 className="font-medium">Parameters</h4><Json v={d.params} /></section>
              {d.result ? <section><h4 className="font-medium">Result (signed by the agent)</h4><p className="text-xs">stored as evidence {short(d.result.evidence_artifact_id, 10)} · output sha256 <span className="font-mono">{short(d.result.output_sha256, 12)}</span></p><Json v={d.result.output} /></section> : <p className="text-xs text-text-secondary">No result yet.</p>}
              {canOperate(perm) && ['queued', 'delivered'].includes(d.status) && <ReasonAction label="Cancel" onSubmit={(reason) => cancel.mutate({ id: d.task_id, reason })} />}
            </div>
          )}
        </Drawer>
      )}
    </>
  );
}
