'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Empty, ErrorBox } from '@/components/features/platform-audit/shared';
import { Panel } from '@/components/console';
import { fmt } from '@/components/features/campaigns/common';
import { campaignsApi } from '@/lib/api/campaigns';
import { FLEET_PERMISSIONS as P, Deployment, fleetApi as api } from '@/lib/api/agent-fleet';
import { Drawer, Field, Perm, ReasonAction, St, Table, btn, errMsg, inputCls, isAdmin, short } from './ui';
import { ReleaseDrawer } from './Details';

const bytes = (n: number) => (n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);

/** Signed releases and staged rollout. A deployment moves stage by stage (the first stage is the canary); a failed target pauses it; rollback is one action with a recorded reason. */
export function UpdatesTab({ ws, perm }: { ws: string; perm: Perm }) {
  const qc = useQueryClient();
  const camps = useQuery({ queryKey: ['af', ws, 'campaigns'], queryFn: () => campaignsApi.list(ws) });
  const pubs = useQuery({ queryKey: ['af', ws, 'publishers'], queryFn: () => api.publishers(ws) });
  const data = useQuery({ queryKey: ['af', ws, 'updates'], queryFn: () => api.updates(ws, { limit: 50 }), refetchInterval: 15000 });
  const [msg, setMsg] = useState<string | null>(null); const [open, setOpen] = useState<string | null>(null); const [rel, setRel] = useState<string | null>(null);
  const [version, setVersion] = useState(''); const [channel, setChannel] = useState<'stable' | 'canary'>('stable'); const [platform, setPlatform] = useState<'linux' | 'windows' | 'container'>('linux'); const [pub, setPub] = useState('');
  const [sig, setSig] = useState(''); const [minV, setMinV] = useState(''); const [file, setFile] = useState<File | null>(null);
  const [relFor, setRelFor] = useState(''); const [cid, setCid] = useState(''); const [stages, setStages] = useState('10,50,100'); const [dname, setDname] = useState('');
  const detail = useQuery({ queryKey: ['af', ws, 'deployment', open], queryFn: () => api.deployment(ws, open as string), enabled: !!open, refetchInterval: 8000 });
  const done = () => { setMsg(null); qc.invalidateQueries({ queryKey: ['af', ws] }); };
  const register = useMutation({
    mutationFn: async () => {
      if (!file) throw new Error('choose the release archive');
      const buf = new Uint8Array(await file.arrayBuffer()); let bin = ''; buf.forEach((b) => { bin += String.fromCharCode(b); });
      return api.registerRelease(ws, { version: version.trim(), channel, platform, artifact_b64: btoa(bin), signature: sig.trim(), publisher: pub, min_agent_version: minV.trim() || undefined });
    },
    onSuccess: () => { done(); setVersion(''); setSig(''); setFile(null); }, onError: (e) => setMsg(errMsg(e)),
  });
  const revokeRel = useMutation({ mutationFn: ({ id, reason }: { id: string; reason: string }) => api.revokeRelease(ws, id, reason), onSuccess: done, onError: (e) => setMsg(errMsg(e)) });
  const deploy = useMutation({
    mutationFn: () => api.createDeployment(ws, relFor, { campaign_id: cid, name: dname.trim() || undefined, stages: stages.split(/[\s,]+/).filter(Boolean).map(Number) }),
    onSuccess: (d) => { done(); setOpen(d.deployment_id); }, onError: (e) => setMsg(errMsg(e)),
  });
  const act = useMutation({ mutationFn: ({ id, action, reason }: { id: string; action: 'promote' | 'pause' | 'resume' | 'rollback'; reason: string }) => api.deploymentAction(ws, id, action, reason), onSuccess: done, onError: (e) => setMsg(errMsg(e)) });
  const admin = isAdmin(perm);
  const relPubs = (pubs.data?.items ?? []).filter((p) => p.purpose === 'release' && p.status === 'trusted');
  const d: Deployment | undefined = detail.data;
  return (
    <>
      <Panel title="Releases" subtitle="A release is an archive of the agent package plus a manifest (version, channel, platform, SHA-256) signed by a trusted release publisher. Agents verify the signature against a key they pinned, check the digest, refuse downgrades and keep the previous version for rollback.">
        {msg && <p role="alert" className="mb-2 text-sm text-red-700 dark:text-red-300">{msg}</p>}
        {data.isLoading ? <LoadingSpinner /> : data.error || !data.data ? <ErrorBox error={data.error} onRetry={() => data.refetch()} /> : data.data.releases.items.length === 0 ? <Empty>No releases registered.</Empty> : (
          <Table head={['Version', 'Channel', 'Platform', 'Size', 'SHA-256', 'Status', 'Signature', 'Registered', '']}>
            {data.data.releases.items.map((r) => (
              <tr key={r.release_id}><td><button type="button" className="underline" onClick={() => { setOpen(null); setRel(r.release_id); }}>{r.version}</button></td><td><St v={r.channel} /></td><td className="text-xs">{r.platform}</td><td className="text-xs">{bytes(r.artifact_size)}</td><td className="font-mono text-xs">{short(r.artifact_sha256, 12)}</td><td><St v={r.status} /></td><td><St v={r.verification.ok ? 'ok' : 'failed'} /></td><td className="text-xs">{fmt(r.created_at)}</td>
                <td>{admin && r.status === 'active' && <ReasonAction label="Revoke" onSubmit={(reason) => revokeRel.mutate({ id: r.release_id, reason })} />}</td></tr>
            ))}
          </Table>
        )}
        {admin ? (
          <form className="mt-3 grid gap-3 md:grid-cols-3" onSubmit={(e) => { e.preventDefault(); register.mutate(); }}>
            <Field label="Version (MAJOR.MINOR.PATCH)"><input aria-label="Release version" value={version} onChange={(e) => setVersion(e.target.value)} className={inputCls} /></Field>
            <Field label="Channel"><select aria-label="Release channel" value={channel} onChange={(e) => setChannel(e.target.value as 'stable' | 'canary')} className={inputCls}><option value="stable">stable</option><option value="canary">canary</option></select></Field>
            <Field label="Platform"><select aria-label="Release platform" value={platform} onChange={(e) => setPlatform(e.target.value as 'linux' | 'windows' | 'container')} className={inputCls}><option value="linux">linux</option><option value="container">container</option><option value="windows">windows (untested)</option></select></Field>
            <Field label="Release publisher"><select aria-label="Release publisher" value={pub} onChange={(e) => setPub(e.target.value)} className={inputCls}><option value="">Select</option>{relPubs.map((p) => <option key={p.publisher_id} value={p.name}>{p.name}</option>)}</select></Field>
            <Field label="Archive (.tar.gz built by build_release.py)"><input aria-label="Release archive" type="file" accept=".gz,.tgz" onChange={(e) => setFile(e.target.files?.[0] ?? null)} /></Field>
            <Field label="Signature (base64)"><input aria-label="Release signature" value={sig} onChange={(e) => setSig(e.target.value)} className={`${inputCls} font-mono text-xs`} /></Field>
            <Field label="Minimum agent version (optional)"><input aria-label="Minimum agent version" value={minV} onChange={(e) => setMinV(e.target.value)} className={inputCls} /></Field>
            <div className="md:col-span-3"><button type="submit" className={btn} disabled={register.isPending || !version.trim() || !pub || !file || !sig.trim()}>Register release</button></div>
          </form>
        ) : <p className="mt-2 text-xs text-text-secondary">Registering releases needs {P.admin}.</p>}
      </Panel>
      <Panel title="Deployments">
        {admin && (
          <form className="mb-3 grid gap-3 md:grid-cols-4" onSubmit={(e) => { e.preventDefault(); deploy.mutate(); }}>
            <Field label="Release"><select aria-label="Deployment release" value={relFor} onChange={(e) => setRelFor(e.target.value)} className={inputCls}><option value="">Select</option>{(data.data?.releases.items ?? []).filter((r) => r.status === 'active').map((r) => <option key={r.release_id} value={r.release_id}>{r.version} ({r.channel}, {r.platform})</option>)}</select></Field>
            <Field label="Campaign"><select aria-label="Deployment campaign" value={cid} onChange={(e) => setCid(e.target.value)} className={inputCls}><option value="">Select</option>{(camps.data?.items ?? []).map((c) => <option key={c.campaign_id} value={c.campaign_id}>{c.name}</option>)}</select></Field>
            <Field label="Stages (% ending at 100; first = canary)"><input aria-label="Deployment stages" value={stages} onChange={(e) => setStages(e.target.value)} className={inputCls} /></Field>
            <Field label="Name (optional)"><input aria-label="Deployment name" value={dname} onChange={(e) => setDname(e.target.value)} className={inputCls} /></Field>
            <div className="md:col-span-4"><button type="submit" className={btn} disabled={deploy.isPending || !relFor || !cid}>Create deployment</button></div>
          </form>
        )}
        {data.data && (data.data.deployments.items.length === 0 ? <Empty>No deployments.</Empty> : (
          <Table head={['Name', 'Version', 'Status', 'Stage', 'Targets', '']}>
            {data.data.deployments.items.map((x) => <tr key={x.deployment_id}><td><button type="button" className="underline" onClick={() => setOpen(x.deployment_id)}>{x.name}</button></td><td>{x.version}</td><td><St v={x.status} /></td><td>{x.stage + 1}/{x.strategy.stages.length} ({x.strategy.stages[x.stage]}%)</td><td className="text-xs">{Object.entries(x.counts).map(([k, v]) => `${v} ${k}`).join(' · ') || 'none'}</td><td><button type="button" className="text-xs underline" onClick={() => setOpen(x.deployment_id)}>Details</button></td></tr>)}
          </Table>
        ))}
      </Panel>
      {rel && <ReleaseDrawer key={rel} ws={ws} id={rel} onClose={() => setRel(null)} />}
      {open && (
        <Drawer title={`Deployment ${d?.name ?? short(open)}`} onClose={() => setOpen(null)}>
          {!d ? <LoadingSpinner /> : (
            <div className="space-y-3 text-sm">
              {d.release && <button type="button" className="text-xs underline" onClick={() => { setOpen(null); setRel(d.release!.release_id); }}>Release detail</button>}
              <p><St v={d.status} /> release {d.release?.version} ({d.release?.channel}) · stage {d.stage + 1} of {d.strategy.stages.length}: {d.strategy.stages.join('% → ')}%</p>
              {admin && (
                <div className="flex flex-wrap gap-2">
                  {d.status === 'running' && <ReasonAction label="Promote to next stage" danger={false} disabled={act.isPending} onSubmit={(reason) => act.mutate({ id: d.deployment_id, action: 'promote', reason })} />}
                  {d.status === 'running' && <ReasonAction label="Pause" danger={false} disabled={act.isPending} onSubmit={(reason) => act.mutate({ id: d.deployment_id, action: 'pause', reason })} />}
                  {d.status === 'paused' && <ReasonAction label="Resume" danger={false} disabled={act.isPending} onSubmit={(reason) => act.mutate({ id: d.deployment_id, action: 'resume', reason })} />}
                  {['running', 'paused', 'completed'].includes(d.status) && <ReasonAction label="Roll back" onSubmit={(reason) => act.mutate({ id: d.deployment_id, action: 'rollback', reason })} />}
                </div>
              )}
              <p className="text-xs text-text-secondary">Promotion is refused until every target of the current stage reports applied. A failed target pauses the rollout. Applied means the agent verified and staged the release (or, after a rollback, selected the previous one): it runs from the next restart of the agent service, and the agent&apos;s release column changes only then. A release that cannot be activated there is reported as failed.</p>
              {d.targets?.length ? <Table head={['Agent', 'Stage', 'Status', 'Detail']}>{d.targets.map((t) => <tr key={t.agent_id}><td className="font-mono text-xs">{short(t.agent_id)}</td><td>{t.stage + 1}</td><td><St v={t.status} /></td><td className="text-xs">{t.detail ?? ''}</td></tr>)}</Table> : <Empty>No agent is a target of this deployment.</Empty>}
            </div>
          )}
        </Drawer>
      )}
    </>
  );
}
