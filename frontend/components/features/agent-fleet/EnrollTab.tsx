'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Empty, ErrorBox } from '@/components/features/platform-audit/shared';
import { Panel } from '@/components/console';
import { fmt } from '@/components/features/campaigns/common';
import { campaignsApi } from '@/lib/api/campaigns';
import { FLEET_PERMISSIONS as P, fleetApi as api } from '@/lib/api/agent-fleet';
import { opsApi } from '@/lib/api/redteam-ops';
import { Field, Pager, Perm, ReasonAction, St, Table, btn, canOperate, errMsg, inputCls, short } from './ui';

/** Enrollment: an operator issues a ONE-TIME token bound to one asset; the agent generates its own key and sends only a CSR. Shown once, never stored in the browser. */
export function EnrollTab({ ws, perm }: { ws: string; perm: Perm }) {
  const qc = useQueryClient();
  const camps = useQuery({ queryKey: ['af', ws, 'campaigns'], queryFn: () => campaignsApi.list(ws) });
  const [cid, setCid] = useState(''); const [ctl, setCtl] = useState(''); const [ep, setEp] = useState(''); const [asset, setAsset] = useState(''); const [name, setName] = useState(''); const [ttl, setTtl] = useState('3600');
  const [issued, setIssued] = useState<{ token: string; agent_id: string; expires_at: number } | null>(null); const [msg, setMsg] = useState<string | null>(null); const [offset, setOffset] = useState(0);
  const ctls = useQuery({ queryKey: ['af', ws, 'controllers', cid], queryFn: () => opsApi.controllers(ws, { campaign_id: cid, limit: 100 }), enabled: !!cid });
  const eps = useQuery({ queryKey: ['af', ws, 'endpoints', ctl], queryFn: () => opsApi.endpoints(ws, { controller_id: ctl, limit: 100 }), enabled: !!ctl });
  const list = useQuery({ queryKey: ['af', ws, 'enrollments', offset], queryFn: () => api.enrollments(ws, { limit: 20, offset }), refetchInterval: 20000 });
  const create = useMutation({
    mutationFn: () => api.createEnrollment(ws, { campaign_id: cid, controller_id: ctl, asset_id: asset.trim(), agent_name: name.trim(), endpoint_id: ep || undefined, ttl_seconds: Math.max(60, Number(ttl) || 3600) }),
    onSuccess: (r) => { setIssued({ token: r.enrollment_token, agent_id: r.agent_id, expires_at: r.expires_at }); setMsg(null); qc.invalidateQueries({ queryKey: ['af', ws] }); }, onError: (e) => setMsg(errMsg(e)),
  });
  const revoke = useMutation({ mutationFn: ({ id, reason }: { id: string; reason: string }) => api.revokeEnrollment(ws, id, reason), onSuccess: () => { setMsg(null); qc.invalidateQueries({ queryKey: ['af', ws] }); }, onError: (e) => setMsg(errMsg(e)) });
  return (
    <>
      <Panel title="Enroll an agent" subtitle="Installation is an explicit administrator action on the host. Issue a one-time token here, install the agent, then run on Linux: sudo -u anaveshak anaveshak-agent enroll --token <token> (on Windows use the command printed by install.ps1). Nothing enrolls by itself.">
        {canOperate(perm) ? (
          <form className="grid gap-3 md:grid-cols-3" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
            <Field label="Campaign"><select aria-label="Enrollment campaign" value={cid} onChange={(e) => { setCid(e.target.value); setCtl(''); setEp(''); }} className={inputCls}><option value="">Select</option>{(camps.data?.items ?? []).map((c) => <option key={c.campaign_id} value={c.campaign_id}>{c.name}</option>)}</select></Field>
            <Field label="Controller"><select aria-label="Enrollment controller" value={ctl} onChange={(e) => { setCtl(e.target.value); setEp(''); }} className={inputCls}><option value="">Select</option>{(ctls.data?.items ?? []).map((c) => <option key={c.controller_id} value={c.controller_id}>{c.controller_name}</option>)}</select></Field>
            <Field label="Endpoint (optional)"><select aria-label="Enrollment endpoint" value={ep} onChange={(e) => setEp(e.target.value)} className={inputCls}><option value="">Any allowed</option>{(eps.data?.items ?? []).map((c) => <option key={c.endpoint_id} value={c.endpoint_id}>{c.endpoint_name}</option>)}</select></Field>
            <Field label="Asset id (must be in campaign scope)"><input aria-label="Enrollment asset" value={asset} onChange={(e) => setAsset(e.target.value)} className={`${inputCls} font-mono text-xs`} /></Field>
            <Field label="Agent name"><input aria-label="Enrollment agent name" value={name} onChange={(e) => setName(e.target.value)} className={inputCls} /></Field>
            <Field label="Token valid for (seconds)"><input aria-label="Enrollment ttl" value={ttl} onChange={(e) => setTtl(e.target.value)} inputMode="numeric" className={`${inputCls} w-28`} /></Field>
            <div className="md:col-span-3"><button type="submit" className={btn} disabled={create.isPending || !cid || !ctl || !asset.trim() || !name.trim()}>Issue one-time token</button></div>
          </form>
        ) : <p className="text-xs text-text-secondary">Enrolling needs {P.operate}.</p>}
        {msg && <p role="alert" className="mt-2 text-sm text-red-700 dark:text-red-300">{msg}</p>}
        {issued && (
          <div role="status" className="mt-3 rounded border border-amber-400/40 p-3 text-sm">
            <p className="font-medium text-amber-700 dark:text-amber-300">Shown once. Copy it now; it is not stored in the browser and cannot be displayed again.</p>
            <p className="mt-1 break-all font-mono text-xs" data-testid="enrollment-token">{issued.token}</p>
            <p className="mt-1 text-xs text-text-secondary">agent {short(issued.agent_id, 8)} · expires {fmt(issued.expires_at)} · single use</p>
            <button type="button" className="mt-2 text-xs underline" onClick={() => setIssued(null)}>I have copied it, hide</button>
          </div>
        )}
      </Panel>
      <Panel title="Enrollment requests">
        {list.isLoading ? <LoadingSpinner /> : list.error || !list.data ? <ErrorBox error={list.error} onRetry={() => list.refetch()} /> : list.data.items.length === 0 ? <Empty>No enrollment requests.</Empty> : (
          <>
            <Table head={['Agent', 'Asset', 'Status', 'Requested by', 'Created', 'Expires', '']}>
              {list.data.items.map((e) => (
                <tr key={e.enrollment_id}><td>{e.agent_name}</td><td className="font-mono text-xs">{short(e.asset_id, 14)}</td><td><St v={e.status} /></td><td className="text-xs">{e.requested_by}</td><td className="text-xs">{fmt(e.created_at)}</td><td className="text-xs">{fmt(e.expires_at)}</td>
                  <td>{perm.has(P.admin) && e.status === 'pending' && <ReasonAction label="Revoke" onSubmit={(reason) => revoke.mutate({ id: e.enrollment_id, reason })} />}</td></tr>
              ))}
            </Table>
            <Pager total={list.data.total} limit={list.data.limit} offset={list.data.offset} onChange={setOffset} />
          </>
        )}
      </Panel>
    </>
  );
}
