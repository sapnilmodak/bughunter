'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Empty, ErrorBox } from '@/components/features/platform-audit/shared';
import { Panel } from '@/components/console';
import { fmt } from '@/components/features/campaigns/common';
import { campaignsApi } from '@/lib/api/campaigns';
import { EVIDENCE_PERMISSIONS as P, ExportJob, evidenceApi as api } from '@/lib/api/evidence-intel';
import { Field, Pager, St, Table, bytes, btn, errMsg, inputCls, saveBlob, short } from './ui';
import { ExportJobStatus } from './Tools';

type Perm = { has: (p: string) => boolean; loading: boolean };

/** Export center: queue a background job, watch it, download the signed package while its authorization lasts. */
export function ExportsTab({ ws, perm }: { ws: string; perm: Perm }) {
  const qc = useQueryClient();
  const camps = useQuery({ queryKey: ['ei', ws, 'campaigns'], queryFn: () => campaignsApi.list(ws) });
  const [mode, setMode] = useState<'campaign' | 'artifacts'>('campaign'); const [cid, setCid] = useState(''); const [ids, setIds] = useState(''); const [content, setContent] = useState(true); const [ttl, setTtl] = useState('24'); const [offset, setOffset] = useState(0);
  const [msg, setMsg] = useState<string | null>(null); const [open, setOpen] = useState<string | null>(null);
  const list = useQuery({
    queryKey: ['ei', ws, 'exports', offset], queryFn: () => api.exports(ws, { limit: 20, offset }),
    refetchInterval: (q) => ((q.state.data as { items: ExportJob[] } | undefined)?.items.some((e) => e.status === 'queued' || e.status === 'running') ? 3000 : false),
  });
  const create = useMutation({
    mutationFn: () => api.createExport(ws, { ...(mode === 'campaign' ? { campaign_id: cid } : { artifact_ids: ids.split(/[\s,]+/).filter(Boolean) }), include_content: content, ttl_seconds: Math.max(1, Number(ttl) || 24) * 3600 }),
    onSuccess: () => { setMsg(null); qc.invalidateQueries({ queryKey: ['ei', ws, 'exports'] }); }, onError: (e) => setMsg(errMsg(e)),
  });
  const download = async (e: ExportJob) => {
    try { const b = await api.downloadExport(ws, e.export_id); saveBlob(b, `evidence-export-${e.export_id.slice(0, 8)}.${e.include_content ? 'zip' : 'json'}`); setMsg(null); } catch (x) { setMsg(errMsg(x)); qc.invalidateQueries({ queryKey: ['ei', ws, 'exports'] }); }
  };
  const [lookup, setLookup] = useState('');
  return (
    <>
      <Panel title="Evidence export center" subtitle="Packages are built by a background job: the signed bundle (artifacts, manifests, custody history) plus an integrity report, relationships, campaign context and a second signature over every file. Verify offline with the public key, no platform needed.">
        {perm.has(P.export) ? (
          <form className="grid gap-3 md:grid-cols-4" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
            <Field label="What to export"><select aria-label="Export scope" value={mode} onChange={(e) => setMode(e.target.value as 'campaign' | 'artifacts')} className={inputCls}><option value="campaign">A whole campaign</option><option value="artifacts">Selected artifacts</option></select></Field>
            {mode === 'campaign' ? <Field label="Campaign"><select aria-label="Export campaign" value={cid} onChange={(e) => setCid(e.target.value)} className={inputCls}><option value="">Select</option>{(camps.data?.items ?? []).map((c) => <option key={c.campaign_id} value={c.campaign_id}>{c.name}</option>)}</select></Field>
              : <Field label="Artifact ids (space or comma separated, max 500)"><textarea aria-label="Export artifact ids" rows={2} value={ids} onChange={(e) => setIds(e.target.value)} className={`${inputCls} font-mono text-xs`} /></Field>}
            <Field label="Download valid for (hours)"><input aria-label="Export validity hours" value={ttl} onChange={(e) => setTtl(e.target.value)} className={`${inputCls} w-24`} inputMode="numeric" /></Field>
            <label className="flex items-end gap-2 text-xs"><input type="checkbox" checked={content} onChange={(e) => setContent(e.target.checked)} /> include evidence content (ZIP); off = signed manifest only</label>
            <div className="md:col-span-4"><button type="submit" className={btn} disabled={create.isPending || (mode === 'campaign' ? !cid : !ids.trim())}>Queue export</button></div>
          </form>
        ) : <p className="text-xs text-text-secondary">Exporting needs {P.export}.</p>}
        {msg && <p role="alert" className="mt-2 text-sm text-red-700 dark:text-red-300">{msg}</p>}
      </Panel>
      <Panel title="Export jobs and audit history">
        {list.isLoading ? <LoadingSpinner /> : list.error || !list.data ? <ErrorBox error={list.error} onRetry={() => list.refetch()} /> : list.data.items.length === 0 ? <Empty>No exports yet.</Empty> : (
          <>
            <Table head={['Created', 'By', 'Scope', 'Status', 'Size', 'Offline check', 'Expires', '']}>
              {list.data.items.map((e) => (
                <tr key={e.export_id}>
                  <td className="text-xs">{fmt(e.created_at)}</td><td className="text-xs">{e.requested_by}</td><td className="text-xs">{e.campaign_id ? `campaign ${short(e.campaign_id, 8)}` : `${e.artifact_ids?.length ?? 0} artifacts`}</td>
                  <td><St v={e.status} />{e.attempts > 1 ? <span className="text-xs"> ·{e.attempts} attempts</span> : null}</td><td className="text-xs">{bytes(e.size_bytes)}</td>
                  <td>{e.verification ? <St v={e.verification.ok === undefined ? (e.verification.manifest_only ? 'ok' : null) : e.verification.ok ? 'ok' : 'failed'} /> : '-'}</td><td className="text-xs">{fmt(e.expires_at)}</td>
                  <td><button type="button" className="text-xs underline" onClick={() => setOpen(e.export_id)}>Details</button>{e.status === 'done' && perm.has(P.export) && <button type="button" className={`${btn} ml-2`} onClick={() => download(e)}>Download</button>}</td>
                </tr>
              ))}
            </Table>
            <Pager total={list.data.total} limit={list.data.limit} offset={list.data.offset} onChange={setOffset} />
          </>
        )}
        <form className="mt-3 flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); if (lookup.trim()) setOpen(lookup.trim()); }}>
          <Field label="Job id"><input aria-label="Export job id" value={lookup} onChange={(e) => setLookup(e.target.value)} className={`${inputCls} w-80 font-mono text-xs`} /></Field>
          <button type="submit" className={btn} disabled={!lookup.trim()}>Check status</button>
        </form>
        {open && <ExportJobStatus key={open} ws={ws} id={open} canDownload={perm.has(P.export)} onDownload={download} onClose={() => setOpen(null)} />}
      </Panel>
    </>
  );
}
