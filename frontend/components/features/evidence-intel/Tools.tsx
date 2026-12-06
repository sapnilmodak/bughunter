'use client';

/** Manual result linking, asset business impact and single export job status. */
import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Empty, ErrorBox } from '@/components/features/platform-audit/shared';
import { Panel } from '@/components/console';
import { fmt } from '@/components/features/campaigns/common';
import { EVIDENCE_PERMISSIONS as P, ExportJob, Impact, evidenceApi as api } from '@/lib/api/evidence-intel';
import { intelligenceApi } from '@/lib/api/intelligence';
import { validationApi } from '@/lib/api/validation';
import { Field, St, btn, bytes, errMsg, inputCls, saveBlob, short } from './ui';

export function LinkResultForm({ ws, analysis, path, kind, elementId, stepIndex }: { ws: string; analysis: string; path: string; kind: 'node' | 'edge' | 'path'; elementId?: string; stepIndex?: number }) {
  const qc = useQueryClient();
  const [result, setResult] = useState(''); const [note, setNote] = useState('');
  // listing results needs validation:read; without it the id is typed in
  const results = useQuery({ queryKey: ['ei', ws, 'validation-results'], queryFn: () => validationApi.results(ws, { limit: 100 }), retry: false });
  const m = useMutation({
    mutationFn: () => api.linkResult(ws, path, { analysis_id: analysis, element_kind: kind, element_id: elementId, step_index: stepIndex, result_id: result.trim(), note: note.trim() || undefined }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['ei', ws] }); },
  });
  const change = (set: (v: string) => void) => (v: string) => { set(v); m.reset(); };
  const label = `Link a validation result to this ${kind === 'edge' ? 'step' : kind}`;
  return (
    <div className="space-y-2 rounded border border-veil/15 p-2 text-sm" role="group" aria-label={label}>
      <h4 className="font-medium">{label}</h4>
      {results.data?.items.length ? (
        <Field label="Validation result"><select aria-label="Validation result" className={inputCls} value={result} onChange={(e) => change(setResult)(e.target.value)}><option value="">Select</option>{results.data.items.map((r) => <option key={r.result_id} value={r.result_id}>{r.module_id} · {r.status} · asset {short(r.asset_id, 8)} · {fmt(r.ended_at)}</option>)}</select></Field>
      ) : (
        <Field label="Validation result id"><input aria-label="Validation result id" className={inputCls} maxLength={64} value={result} onChange={(e) => change(setResult)(e.target.value)} /></Field>
      )}
      <Field label="Note (optional)"><input aria-label="Link note" className={inputCls} maxLength={500} value={note} onChange={(e) => change(setNote)(e.target.value)} /></Field>
      <p className="text-xs text-text-secondary">The evidence state is derived by the server from the result; it cannot be chosen. A link cannot be removed here.</p>
      <button type="button" className={btn} disabled={!result.trim() || !analysis || m.isPending} onClick={() => m.mutate()}>Link result</button>
      {m.error && <p role="alert" className="text-xs text-red-700 dark:text-red-300">{errMsg(m.error)}</p>}
      {m.data ? <p role="status" className="text-xs">Linked. Derived state <St v={(m.data as { state: string }).state} /></p> : null}
    </div>
  );
}

export function ImpactBody({ i }: { i: Impact }) {
  return (
    <>
      <p className="text-sm">Level <b>{i.level}</b> {i.asset ? `· ${i.asset}` : ''} {i.reason ? `· ${i.reason}` : ''}</p>
      {i.kind && <p className="text-xs text-text-secondary">{i.kind}</p>}
      {i.calculation && <ul className="mt-1 list-disc pl-5 text-xs">{i.calculation.map((c) => <li key={c}>{c}</li>)}</ul>}
      <p className="mt-2 text-xs text-text-secondary">{i.formula}</p>
      <p className="mt-1 text-xs">Inputs: {Object.entries(i.inputs ?? {}).map(([k, v]) => `${k.replace(/_/g, ' ')} ${v ?? 'not recorded'}`).join(' · ') || '-'}</p>
      <p className="mt-1 text-xs">Unknown inputs: {i.missing_inputs.join(', ') || 'none'} · evidence on the asset: {Object.entries(i.evidence_strength ?? {}).map(([k, v]) => `${k.replace(/_/g, ' ')} ${v}`).join(' · ') || '-'}</p>
    </>
  );
}

export function AssetImpactPanel({ ws }: { ws: string }) {
  const [q, setQ] = useState(''); const [asset, setAsset] = useState('');
  const assets = useQuery({ queryKey: ['ei', ws, 'assets', q], queryFn: () => intelligenceApi.assets(ws, { q: q || undefined, limit: 100 }), retry: false });
  const impact = useQuery({ queryKey: ['ei', ws, 'asset-impact', asset], queryFn: () => api.assetImpact(ws, asset), enabled: !!asset, retry: false });
  return (
    <Panel title="Asset business impact" subtitle="Potential impact if one asset were compromised, from its recorded criticality, classification and linked evidence.">
      <div className="flex flex-wrap items-end gap-3">
        <Field label="Search assets"><input aria-label="Search assets" className={inputCls} value={q} onChange={(e) => setQ(e.target.value)} /></Field>
        <Field label="Asset"><select aria-label="Impact asset" className={`${inputCls} max-w-md`} value={asset} onChange={(e) => setAsset(e.target.value)}><option value="">Select</option>{(assets.data?.items ?? []).map((a) => <option key={a.asset_id} value={a.asset_id}>{a.display_name} ({a.asset_type})</option>)}</select></Field>
      </div>
      {assets.error ? <p role="alert" className="mt-2 text-sm text-red-700 dark:text-red-300">Assets unavailable: {errMsg(assets.error)}</p> : null}
      <div className="mt-2">
        {!asset ? <Empty>Select an asset.</Empty> : impact.isLoading ? <LoadingSpinner /> : impact.error || !impact.data ? <ErrorBox error={impact.error} onRetry={() => impact.refetch()} /> : <ImpactBody i={impact.data} />}
      </div>
    </Panel>
  );
}

/** One export job read by id, polled while it is queued or running. */
export function ExportJobStatus({ ws, id, canDownload, onDownload, onClose }: { ws: string; id: string; canDownload: boolean; onDownload: (job: ExportJob) => void; onClose: () => void }) {
  const q = useQuery({
    queryKey: ['ei', ws, 'export', id], queryFn: () => api.exportJob(ws, id), retry: false,
    refetchInterval: (x) => { const s = (x.state.data as ExportJob | undefined)?.status; return s === 'queued' || s === 'running' ? 3000 : false; },
  });
  const e = q.data;
  return (
    <div className="mt-3 space-y-1 rounded border border-veil/15 p-3 text-sm">
      <div className="flex items-center justify-between"><h4 className="font-medium">Export {short(id, 8)}</h4><span className="flex gap-3"><button type="button" className="text-xs underline" onClick={() => q.refetch()}>Refresh</button><button type="button" className="text-xs underline" onClick={onClose}>Close</button></span></div>
      {q.isLoading ? <LoadingSpinner /> : q.error || !e ? <ErrorBox error={q.error} onRetry={() => q.refetch()} /> : (
        <>
          <p><St v={e.status} /> <span className="text-xs text-text-secondary">attempts {e.attempts} · requested by {e.requested_by} · {e.include_content ? 'with content' : 'manifest only'}</span></p>
          <p className="text-xs">Created {fmt(e.created_at)} · started {fmt(e.started_at)} · completed {fmt(e.completed_at)} · download authorization ends {fmt(e.expires_at)}</p>
          <p className="break-all text-xs">{e.campaign_id ? `Campaign ${e.campaign_id}` : `Artifacts: ${(e.artifact_ids ?? []).join(', ') || '-'}`} · size {bytes(e.size_bytes)} · manifest {e.manifest_id ?? '-'}</p>
          {e.error && <p className="text-xs text-red-700 dark:text-red-300">Error: {e.error}</p>}
          {e.verification?.integrity_by_status && <p className="text-xs">Integrity at export time: {Object.entries(e.verification.integrity_by_status).map(([k, v]) => `${v} ${k.toLowerCase().replace(/_/g, ' ')}`).join(' · ')}</p>}
          {e.verification?.offline_verification && <p className="text-xs">Self-verification: {Object.entries(e.verification.offline_verification).map(([k, v]) => `${k.replace(/_/g, ' ')} ${v ? 'ok' : 'FAILED'}`).join(' · ')}</p>}
          {e.file_sha256 && <p className="break-all font-mono text-xs">sha256 {e.file_sha256}</p>}
          {e.status === 'done' && canDownload && <button type="button" className={btn} onClick={() => onDownload(e)}>Download</button>}
          <p className="text-xs text-text-secondary">To verify without the platform: follow VERIFY.txt inside the package, or use siorf.evidence_intel.exports.verify_package with the public key you obtained separately.</p>
        </>
      )}
    </div>
  );
}
