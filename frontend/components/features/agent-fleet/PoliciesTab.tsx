'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Empty, ErrorBox } from '@/components/features/platform-audit/shared';
import { Panel } from '@/components/console';
import { fmt } from '@/components/features/campaigns/common';
import { campaignsApi } from '@/lib/api/campaigns';
import { FLEET_PERMISSIONS as P, PolicyBody, fleetApi as api } from '@/lib/api/agent-fleet';
import { Drawer, Field, Json, Pager, Perm, ReasonAction, St, Table, btn, errMsg, inputCls, isAdmin, short } from './ui';

const DEFAULTS = { max_concurrent: 2, max_timeout_seconds: 60, max_output_bytes: 262144, heartbeat_seconds: 60, sync_seconds: 60, inventory_seconds: 86400 };

/** Signed, versioned policies. Published versions are immutable; a change is a new version. The agent applies a policy only when it verifies against the control-plane key it pinned at enrollment. */
export function PoliciesTab({ ws, perm }: { ws: string; perm: Perm }) {
  const qc = useQueryClient();
  const camps = useQuery({ queryKey: ['af', ws, 'campaigns'], queryFn: () => campaignsApi.list(ws) });
  const caps = useQuery({ queryKey: ['af', ws, 'capabilities', 'active'], queryFn: () => api.capabilities(ws, { status: 'active' }) });
  const [offset, setOffset] = useState(0); const [open, setOpen] = useState<string | null>(null); const [msg, setMsg] = useState<string | null>(null);
  const [cid, setCid] = useState(''); const [name, setName] = useState(''); const [chosen, setChosen] = useState<Record<string, boolean>>({}); const [lim, setLim] = useState(DEFAULTS);
  const [allow, setAllow] = useState(''); const [channel, setChannel] = useState<'stable' | 'canary'>('stable'); const [downgrade, setDowngrade] = useState(false); const [vdays, setVdays] = useState('30');
  const [newVersionOf, setNewVersionOf] = useState<string | null>(null); const [assignAgent, setAssignAgent] = useState('');
  const list = useQuery({ queryKey: ['af', ws, 'policies', offset], queryFn: () => api.policies(ws, { limit: 20, offset }) });
  const detail = useQuery({ queryKey: ['af', ws, 'policy', open], queryFn: () => api.policy(ws, open as string), enabled: !!open });
  const body = (): PolicyBody => ({
    allowed_capabilities: Object.entries(chosen).filter(([, v]) => v).map(([k]) => { const [capability_id, version] = k.split('@'); return { capability_id, version }; }),
    limits: { max_concurrent: lim.max_concurrent, max_timeout_seconds: lim.max_timeout_seconds, max_output_bytes: lim.max_output_bytes },
    intervals: { heartbeat_seconds: lim.heartbeat_seconds, sync_seconds: lim.sync_seconds, inventory_seconds: lim.inventory_seconds },
    network_allowlist: allow.split(/[\s,]+/).filter(Boolean), config: { log_level: 'INFO', update_channel: channel, allow_downgrade: downgrade, offline_grace_seconds: 0 },
  });
  const done = () => { setMsg(null); qc.invalidateQueries({ queryKey: ['af', ws] }); };
  const create = useMutation({
    mutationFn: () => (newVersionOf ? api.newPolicyVersion(ws, newVersionOf, body(), Number(vdays) || 30) : api.createPolicy(ws, { campaign_id: cid, name: name.trim(), body: body(), valid_days: Number(vdays) || 30 })),
    onSuccess: () => { done(); setNewVersionOf(null); setName(''); }, onError: (e) => setMsg(errMsg(e)),
  });
  const assign = useMutation({ mutationFn: ({ id, version }: { id: string; version: number }) => api.assignPolicy(ws, id, { version, agent_id: assignAgent.trim() || undefined }), onSuccess: done, onError: (e) => setMsg(errMsg(e)) });
  const revoke = useMutation({ mutationFn: ({ id, reason }: { id: string; reason: string }) => api.revokePolicy(ws, id, reason), onSuccess: done, onError: (e) => setMsg(errMsg(e)) });
  const prefill = (p: PolicyBody, id: string) => {
    setNewVersionOf(id); setChosen(Object.fromEntries(p.allowed_capabilities.map((c) => [`${c.capability_id}@${c.version}`, true])));
    setLim({ ...p.limits, ...p.intervals }); setAllow(p.network_allowlist.join('\n')); setChannel(p.config.update_channel); setDowngrade(p.config.allow_downgrade); setOpen(null);
  };
  const admin = isAdmin(perm);
  return (
    <>
      <Panel title={newVersionOf ? 'New policy version' : 'Create a policy'} subtitle="A policy lists exactly which signed capabilities an agent may run, with hard limits, reporting intervals and a network allowlist for reachability checks. Nothing outside it is ever executed.">
        {admin ? (
          <form className="grid gap-3 md:grid-cols-3" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
            {!newVersionOf && <>
              <Field label="Campaign"><select aria-label="Policy campaign" value={cid} onChange={(e) => setCid(e.target.value)} className={inputCls}><option value="">Select</option>{(camps.data?.items ?? []).map((c) => <option key={c.campaign_id} value={c.campaign_id}>{c.name}</option>)}</select></Field>
              <Field label="Name"><input aria-label="Policy name" value={name} onChange={(e) => setName(e.target.value)} className={inputCls} /></Field>
            </>}
            <Field label="Valid for (days, max 90)"><input aria-label="Policy validity days" value={vdays} onChange={(e) => setVdays(e.target.value)} inputMode="numeric" className={`${inputCls} w-24`} /></Field>
            <fieldset className="md:col-span-3"><legend className="text-xs text-text-secondary">Allowed capabilities (only signed, active ones are offered)</legend>
              <div className="mt-1 flex flex-wrap gap-3 text-sm">{(caps.data?.items ?? []).map((c) => { const k = `${c.capability_id}@${c.version}`; return <label key={k} className="flex items-center gap-1"><input type="checkbox" aria-label={`Allow ${c.capability_id}`} checked={!!chosen[k]} onChange={(e) => setChosen({ ...chosen, [k]: e.target.checked })} />{c.capability_id}<span className="text-xs text-text-secondary">@{c.version}</span></label>; })}{caps.data && caps.data.items.length === 0 && <span className="text-xs text-text-secondary">No active capabilities: register them on the Capabilities tab first.</span>}</div></fieldset>
            {([['max_concurrent', 'Max concurrent (1-5)'], ['max_timeout_seconds', 'Max timeout s (1-120)'], ['max_output_bytes', 'Max output bytes'], ['heartbeat_seconds', 'Heartbeat s (15-3600)'], ['sync_seconds', 'Sync s (15-3600)'], ['inventory_seconds', 'Inventory s (300+)']] as const).map(([k, label]) => (
              <Field key={k} label={label}><input aria-label={label} value={lim[k]} inputMode="numeric" onChange={(e) => setLim({ ...lim, [k]: Number(e.target.value) || 0 })} className={`${inputCls} w-32`} /></Field>
            ))}
            <Field label="Network allowlist for reachability checks (host, *.domain, IP or CIDR, optional :port)"><textarea aria-label="Network allowlist" rows={2} value={allow} onChange={(e) => setAllow(e.target.value)} className={`${inputCls} font-mono text-xs`} /></Field>
            <Field label="Update channel"><select aria-label="Update channel" value={channel} onChange={(e) => setChannel(e.target.value as 'stable' | 'canary')} className={inputCls}><option value="stable">stable</option><option value="canary">canary</option></select></Field>
            <label className="flex items-end gap-2 text-xs"><input type="checkbox" checked={downgrade} onChange={(e) => setDowngrade(e.target.checked)} /> allow signed downgrades (off by default)</label>
            <div className="flex gap-2 md:col-span-3"><button type="submit" className={btn} disabled={create.isPending || (!newVersionOf && (!cid || !name.trim()))}>{newVersionOf ? 'Publish new version' : 'Create policy'}</button>{newVersionOf && <button type="button" className="text-xs underline" onClick={() => setNewVersionOf(null)}>Cancel new version</button>}</div>
          </form>
        ) : <p className="text-xs text-text-secondary">Defining policy needs {P.admin}.</p>}
        {msg && <p role="alert" className="mt-2 text-sm text-red-700 dark:text-red-300">{msg}</p>}
      </Panel>
      <Panel title="Policies">
        {list.isLoading ? <LoadingSpinner /> : list.error || !list.data ? <ErrorBox error={list.error} onRetry={() => list.refetch()} /> : list.data.items.length === 0 ? <Empty>No policies yet: agents hold no authorization and run nothing.</Empty> : (
          <>
            <Table head={['Name', 'Status', 'Current version', 'Assignments', 'Created', '']}>
              {list.data.items.map((p) => <tr key={p.policy_id}><td><button type="button" className="underline" onClick={() => setOpen(p.policy_id)}>{p.name}</button></td><td><St v={p.status} /></td><td>v{p.current_version}</td><td>{p.active_assignments ?? 0}</td><td className="text-xs">{fmt(p.created_at)}</td><td><button type="button" className="text-xs underline" onClick={() => setOpen(p.policy_id)}>Details</button></td></tr>)}
            </Table>
            <Pager total={list.data.total} limit={list.data.limit} offset={list.data.offset} onChange={setOffset} />
          </>
        )}
      </Panel>
      {open && (
        <Drawer title={`Policy ${detail.data?.name ?? short(open)}`} onClose={() => setOpen(null)}>
          {detail.isLoading ? <LoadingSpinner /> : detail.error || !detail.data ? <ErrorBox error={detail.error} onRetry={() => detail.refetch()} /> : (
            <div className="space-y-3 text-sm">
              <p><St v={detail.data.status} /> {detail.data.revoke_reason && <span className="text-xs">revoked: {detail.data.revoke_reason}</span>}</p>
              <section><h4 className="font-medium">Assignments</h4>
                {detail.data.assignments?.length ? <Table head={['Version', 'Scope', 'Status', 'By']}>{detail.data.assignments.map((a) => <tr key={a.assignment_id}><td>v{a.version}</td><td className="text-xs">{a.agent_id ? `agent ${short(a.agent_id)}` : 'whole campaign'}</td><td><St v={a.status} /></td><td className="text-xs">{a.assigned_by}</td></tr>)}</Table> : <p className="text-xs text-text-secondary">Not assigned: no agent runs under this policy.</p>}
              </section>
              {admin && detail.data.status === 'active' && (
                <section className="flex flex-wrap items-end gap-2"><Field label="Assign to one agent (blank = whole campaign)"><input aria-label="Assign agent id" value={assignAgent} onChange={(e) => setAssignAgent(e.target.value)} className={`${inputCls} font-mono text-xs`} /></Field>
                  <button type="button" className={btn} disabled={assign.isPending} onClick={() => assign.mutate({ id: detail.data!.policy_id, version: detail.data!.current_version })}>Assign v{detail.data.current_version}</button>
                  <ReasonAction label="Revoke policy" onSubmit={(reason) => revoke.mutate({ id: detail.data!.policy_id, reason })} /></section>
              )}
              <section><h4 className="font-medium">Versions (immutable)</h4>
                {detail.data.versions?.map((v) => (
                  <div key={v.version} className="mb-2 rounded border border-veil/15 p-2"><p className="text-xs">v{v.version} · valid {fmt(v.valid_from)} to {fmt(v.valid_until)} {v.expired && <St v="expired" />} · sha256 <span className="font-mono">{short(v.body_sha256, 12)}</span></p><Json v={v.body} />
                    {admin && v.version === detail.data!.current_version && detail.data!.status === 'active' && <button type="button" className="mt-1 text-xs underline" onClick={() => prefill(v.body, detail.data!.policy_id)}>Use as the basis of a new version</button>}</div>
                ))}
              </section>
            </div>
          )}
        </Drawer>
      )}
    </>
  );
}
