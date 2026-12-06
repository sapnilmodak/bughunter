'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Empty, ErrorBox } from '@/components/features/platform-audit/shared';
import { Panel } from '@/components/console';
import { fmt } from '@/components/features/campaigns/common';
import { apiClient } from '@/lib/api/client';
import { EVIDENCE_PERMISSIONS as P, evidenceApi as api } from '@/lib/api/evidence-intel';
import { Checks, Drawer, Field, Json, Pager, ReasonAction, St, Table, bytes, btn, errMsg, inputCls, saveBlob, short } from './ui';

type Perm = { has: (p: string) => boolean; loading: boolean };
const KINDS = ['http_capture', 'screenshot', 'log', 'scan_output', 'document', 'report', 'other'];
const STATUSES = ['VERIFIED', 'TAMPER_DETECTED', 'MISSING', 'SIGNATURE_INVALID', 'CUSTODY_CHAIN_BROKEN', 'STORAGE_POLICY_UNVERIFIED', 'ANCHOR_UNVERIFIED', 'VERIFICATION_FAILED', 'never_verified'];

export function ExplorerTab({ ws, perm }: { ws: string; perm: Perm }) {
  const [q, setQ] = useState(''); const [kind, setKind] = useState(''); const [integrity, setIntegrity] = useState(''); const [retention, setRetention] = useState(''); const [campaign, setCampaign] = useState('');
  const [finding, setFinding] = useState(''); const [asset, setAsset] = useState(''); const [offset, setOffset] = useState(0); const [open, setOpen] = useState<string | null>(null); const [up, setUp] = useState(false);
  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['ei', ws, 'artifacts', q, kind, integrity, retention, campaign, finding, asset, offset],
    queryFn: () => api.artifacts(ws, { q: q || undefined, kind: kind || undefined, integrity: integrity || undefined, retention: retention || undefined, campaign_id: campaign || undefined, finding_id: finding || undefined, asset_id: asset || undefined, limit: 25, offset }),
  });
  const reset = (f: (v: string) => void) => (e: { target: { value: string } }) => { f(e.target.value); setOffset(0); };
  return (
    <>
      <Panel title="Evidence explorer" subtitle="Every artifact keeps its original bytes untouched. Filters combine; results are limited to campaigns you may see."
        aside={perm.has(P.write) ? <button type="button" className={btn} onClick={() => setUp((v) => !v)}>{up ? 'Close upload' : 'Upload evidence'}</button> : null}>
        {up && <UploadForm ws={ws} onDone={() => { setUp(false); refetch(); }} />}
        <div className="mb-3 flex flex-wrap gap-2">
          <input aria-label="Search evidence" placeholder="Search name" value={q} onChange={reset(setQ)} className={`${inputCls} w-48`} />
          <select aria-label="Artifact type" value={kind} onChange={reset(setKind)} className={inputCls}><option value="">All types</option>{KINDS.map((k) => <option key={k}>{k}</option>)}</select>
          <select aria-label="Integrity status" value={integrity} onChange={reset(setIntegrity)} className={inputCls}><option value="">All integrity</option>{STATUSES.map((k) => <option key={k}>{k}</option>)}</select>
          <select aria-label="Retention status" value={retention} onChange={reset(setRetention)} className={inputCls}><option value="">All retention</option>{['retained', 'expired', 'on_hold', 'none', 'deleted'].map((k) => <option key={k}>{k}</option>)}</select>
          <input aria-label="Campaign id" placeholder="campaign id" value={campaign} onChange={reset(setCampaign)} className={`${inputCls} w-40`} />
          <input aria-label="Finding id" placeholder="finding id" value={finding} onChange={reset(setFinding)} className={`${inputCls} w-36`} />
          <input aria-label="Asset id" placeholder="asset id" value={asset} onChange={reset(setAsset)} className={`${inputCls} w-36`} />
        </div>
        {isLoading ? <LoadingSpinner /> : error || !data ? <ErrorBox error={error} onRetry={() => refetch()} /> : data.items.length === 0 ? <Empty>No evidence matches. Upload an artifact or run a validation to create evidence.</Empty> : (
          <>
            <Table head={['Name', 'Type', 'Size', 'SHA-256', 'Integrity', 'Retention', 'Hold', 'Created']}>
              {data.items.map((a) => (
                <tr key={a.artifact_id} className="cursor-pointer" onClick={() => setOpen(a.artifact_id)}>
                  <td><button type="button" className="underline" onClick={() => setOpen(a.artifact_id)}>{a.name}</button></td><td className="text-xs">{a.kind}</td><td className="text-xs">{bytes(a.size_bytes)}</td>
                  <td className="font-mono text-xs">{short(a.sha256)}</td><td><St v={a.integrity_status} /></td><td><St v={a.retention_state} /></td><td>{a.legal_hold ? <St v="on_hold" /> : '-'}</td><td className="text-xs">{fmt(a.created_at)}</td>
                </tr>
              ))}
            </Table>
            <Pager total={data.total} limit={data.limit} offset={data.offset} onChange={setOffset} />
          </>
        )}
      </Panel>
      {open && <ArtifactDrawer ws={ws} id={open} perm={perm} onClose={() => setOpen(null)} />}
    </>
  );
}

function UploadForm({ ws, onDone }: { ws: string; onDone: () => void }) {
  const [file, setFile] = useState<File | null>(null); const [kind, setKind] = useState('other'); const [campaign, setCampaign] = useState(''); const [findings, setFindings] = useState('');
  const [source, setSource] = useState(''); const [days, setDays] = useState(''); const [derived, setDerived] = useState(''); const [msg, setMsg] = useState<string | null>(null);
  const m = useMutation({
    mutationFn: () => {
      const f = new FormData();
      f.append('file', file as File); f.append('kind', kind);
      if (campaign) f.append('campaign_id', campaign); if (findings) f.append('finding_ids', findings); if (source) f.append('source', source); if (days) f.append('retain_days', days); if (derived) f.append('derived_from', derived);
      return api.upload(ws, f);
    },
    onSuccess: () => { setMsg(null); onDone(); }, onError: (e) => setMsg(errMsg(e)),
  });
  return (
    <form className="mb-4 grid gap-2 rounded border border-veil/15 p-3 md:grid-cols-3" onSubmit={(e) => { e.preventDefault(); m.mutate(); }}>
      <p className="text-xs text-text-secondary md:col-span-3">The server computes the SHA-256 over the original bytes, stores them under a tenant-scoped content-addressed key, signs a manifest and records the custody events. A redacted copy must be uploaded as a separate artifact that names its original.</p>
      <Field label="File"><input type="file" aria-label="Evidence file" onChange={(e) => setFile(e.target.files?.[0] ?? null)} className={inputCls} /></Field>
      <Field label="Type"><select aria-label="Upload type" value={kind} onChange={(e) => setKind(e.target.value)} className={inputCls}>{KINDS.map((k) => <option key={k}>{k}</option>)}</select></Field>
      <Field label="Campaign id (optional)"><input aria-label="Upload campaign" value={campaign} onChange={(e) => setCampaign(e.target.value)} className={inputCls} /></Field>
      <Field label="Finding ids (comma separated)"><input aria-label="Upload findings" value={findings} onChange={(e) => setFindings(e.target.value)} className={inputCls} /></Field>
      <Field label="Collected from"><input aria-label="Upload source" value={source} onChange={(e) => setSource(e.target.value)} className={inputCls} /></Field>
      <Field label="Retention days (default policy if empty)"><input aria-label="Upload retention" value={days} onChange={(e) => setDays(e.target.value)} className={inputCls} inputMode="decimal" /></Field>
      <Field label="Derived from artifact id (for a redacted copy)"><input aria-label="Derived from" value={derived} onChange={(e) => setDerived(e.target.value)} className={inputCls} /></Field>
      <div className="flex items-end gap-3 md:col-span-2"><button type="submit" className={btn} disabled={!file || m.isPending}>Ingest</button>{msg && <span role="alert" className="text-sm text-red-700 dark:text-red-300">{msg}</span>}</div>
    </form>
  );
}

const TABS = ['Overview', 'Original', 'Manifest', 'Integrity', 'Custody', 'Retention', 'Relationships', 'Audit'] as const;

function ArtifactDrawer({ ws, id, perm, onClose }: { ws: string; id: string; perm: Perm; onClose: () => void }) {
  const qc = useQueryClient(); const [tab, setTab] = useState<(typeof TABS)[number]>('Overview'); const [msg, setMsg] = useState<string | null>(null);
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['ei', ws, 'artifact', id], queryFn: () => api.artifact(ws, id) });
  const done = () => { qc.invalidateQueries({ queryKey: ['ei', ws] }); refetch(); };
  const verify = useMutation({ mutationFn: () => api.verify(ws, id), onSuccess: done, onError: (e) => setMsg(errMsg(e)) });
  const policies = useQuery({ queryKey: ['ei', ws, 'policies'], queryFn: () => api.policies(ws), enabled: tab === 'Retention' && perm.has(P.read) });
  const [reason, setReason] = useState(''); const [policy, setPolicy] = useState('');
  const act = (fn: () => Promise<unknown>) => () => { setMsg(null); fn().then(done).catch((e) => setMsg(errMsg(e))); };
  return (
    <Drawer title={data?.name ?? 'Evidence'} onClose={onClose}>
      {isLoading ? <LoadingSpinner /> : error || !data ? <ErrorBox error={error} onRetry={() => refetch()} /> : (
        <div className="space-y-3 text-sm">
          <div role="tablist" aria-label="Evidence sections" className="flex flex-wrap gap-1 border-b border-veil/15">
            {TABS.map((t) => <button key={t} role="tab" aria-selected={tab === t} type="button" onClick={() => setTab(t)} className={`px-2 py-1 text-xs ${tab === t ? 'border-b-2 border-neon-cyan text-neon-cyan' : 'text-text-secondary'}`}>{t}</button>)}
          </div>
          {tab === 'Overview' && (
            <div className="space-y-2">
              <p>Integrity <St v={data.last_verification?.status ?? 'NEVER_VERIFIED'} /> retention <St v={data.legal_holds.length ? 'on_hold' : data.state.status === 'deleted' ? 'deleted' : 'retained'} /> backend <code className="text-xs">{data.storage.backend}</code></p>
              <p className="text-xs text-text-secondary">{data.kind} · created by {data.created_by} · {fmt(data.created_at)} · {data.versions.length} version(s){data.campaign_id ? ` · campaign ${short(data.campaign_id, 8)}` : ''}</p>
              <p className="break-all font-mono text-xs">{data.versions[data.versions.length - 1]?.sha256}</p>
              <div className="flex items-center gap-2"><button type="button" className={btn} disabled={verify.isPending || !perm.has(P.read)} onClick={() => verify.mutate()}>Verify now</button>{verify.data && <St v={verify.data.status} />}</div>
              {!data.storage.immutability_enforced && <p className="text-xs text-amber-700 dark:text-amber-300">This backend does not enforce write-once retention, so this evidence can be tamper-evident but never fully VERIFIED.</p>}
            </div>
          )}
          {tab === 'Original' && (
            <div className="space-y-2">
              {data.versions.map((v) => <p key={v.version} className="text-xs">v{v.version} · {v.media_type} · {bytes(v.size_bytes)} · lock {v.lock_mode ?? 'none'} · <span className="font-mono">{v.sha256}</span></p>)}
              <p className="text-xs text-text-secondary">Content is fetched only on request, re-hashed before it is returned, and every read is a custody event. Redacted copies are separate artifacts.</p>
              <button type="button" className={btn} disabled={data.state.status === 'deleted'} onClick={act(async () => { const b = await apiClient.get<Blob>(`/evidence/artifacts/${id}/content`, { params: { workspace_id: ws }, responseType: 'blob' }); saveBlob(b, data.name); })}>Download original</button>
            </div>
          )}
          {tab === 'Manifest' && <ManifestView ws={ws} id={id} />}
          {tab === 'Integrity' && <IntegrityView ws={ws} id={id} latest={verify.data} />}
          {tab === 'Custody' && <CustodyView ws={ws} id={id} />}
          {tab === 'Retention' && (
            <div className="space-y-3">
              <p>Retain until <b>{fmt(data.state.retain_until)}</b> · storage object: {data.storage.object ? <>{data.storage.object.mode ?? 'no lock'} until {fmt(data.storage.object.retain_until)} · legal hold {data.storage.object.legal_hold ?? 'n/a'}</> : 'not reported by this backend'}</p>
              {data.legal_holds.length ? <ul className="text-xs">{data.legal_holds.map((h) => <li key={h.hold_id} className="flex flex-wrap items-center gap-2">Hold by {h.placed_by}: {h.reason}{data.legal_holds.length > 1 && perm.has(P.admin) && <ReasonAction label="Release this hold" danger={false} onSubmit={(why) => act(() => api.releaseHold(ws, id, why, h.hold_id))()} hint="a different person than the one who placed it" />}</li>)}</ul> : <p className="text-xs text-text-secondary">No legal hold.</p>}
              {perm.has(P.admin) ? (
                <div className="flex flex-wrap items-center gap-2 border-t border-veil/15 pt-3">
                  <input aria-label="Hold reason" placeholder="reason" value={reason} onChange={(e) => setReason(e.target.value)} className={`${inputCls} w-56`} />
                  <button type="button" className={btn} disabled={!reason.trim()} onClick={act(() => api.hold(ws, id, reason.trim()))}>Place legal hold</button>
                  {data.legal_holds.length > 0 && <ReasonAction label={data.legal_holds.length > 1 ? 'Release all holds' : 'Release hold'} danger={false} onSubmit={(why) => act(() => api.releaseHold(ws, id, why))()} hint="a different person than the one who placed it" />}
                  <select aria-label="Retention policy" value={policy} onChange={(e) => setPolicy(e.target.value)} className={inputCls}><option value="">Apply policy…</option>{(policies.data?.items ?? []).map((p) => <option key={p.policy_id} value={p.policy_id}>{p.name} ({p.retain_days} d)</option>)}</select>
                  <button type="button" className={btn} disabled={!policy} onClick={act(() => api.applyPolicy(ws, id, policy))}>Extend retention</button>
                </div>
              ) : <p className="text-xs text-text-secondary">Legal holds and retention changes need {P.admin}. Retention can only be extended, never shortened.</p>}
            </div>
          )}
          {tab === 'Relationships' && (
            <div className="space-y-2">
              <h4 className="font-medium">Findings and campaigns</h4>
              {data.links.length ? <ul className="text-xs">{data.links.map((l, i) => <li key={i}>{l.entity_kind}: <span className="font-mono">{l.entity_id}</span></li>)}</ul> : <Empty>No links.</Empty>}
              <h4 className="font-medium">Validation results</h4>
              {data.validation_results.length ? <Table head={['Module', 'Outcome', 'Level', 'Asset']}>{data.validation_results.map((r) => <tr key={r.result_id}><td>{r.module_id} {r.module_version}</td><td><St v={r.status} /></td><td className="text-xs">{r.verification_level}</td><td className="text-xs">{r.asset_id}</td></tr>)}</Table> : <Empty>Not produced by a validation.</Empty>}
              <h4 className="font-medium">Attack-graph elements</h4>
              {data.graph_links.length ? <Table head={['Path', 'Element', 'State']}>{data.graph_links.map((g, i) => <tr key={i}><td className="font-mono text-xs">{short(g.path_id, 10)}</td><td className="text-xs">{g.element_kind} {g.element_id}</td><td><St v={g.state} /></td></tr>)}</Table> : <Empty>Not linked to any graph element.</Empty>}
              {data.derived_from.length > 0 && <p className="text-xs">Derived from: {data.derived_from.join(', ')}</p>}
            </div>
          )}
          {tab === 'Audit' && <CustodyView ws={ws} id={id} audit />}
          {msg && <p role="alert" className="text-sm text-red-700 dark:text-red-300">{msg}</p>}
        </div>
      )}
    </Drawer>
  );
}

function ManifestView({ ws, id }: { ws: string; id: string }) {
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['ei', ws, 'manifest', id], queryFn: () => api.manifest(ws, id) });
  if (isLoading) return <LoadingSpinner />;
  if (error || !data) return <ErrorBox error={error} onRetry={() => refetch()} />;
  return (
    <div className="space-y-2">
      <p>Signature <St v={data.signature_valid ? 'ok' : 'failed'} /> key <span className="font-mono text-xs">{data.key_id}</span> {data.at_ingestion ? '· produced at ingestion' : '· produced later, at verification time'}</p>
      <p className="break-all text-xs text-text-secondary">manifest sha256 {data.body_sha256}</p>
      <Json v={data.manifest} />
    </div>
  );
}

function IntegrityView({ ws, id, latest }: { ws: string; id: string; latest?: { status: string; checks: Record<string, any> } }) {
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['ei', ws, 'integrity', id, latest?.status], queryFn: () => api.integrity(ws, id) });
  if (isLoading) return <LoadingSpinner />;
  if (error || !data) return <ErrorBox error={error} onRetry={() => refetch()} />;
  if (!data.items.length) return <Empty>This evidence has never been verified. Use “Verify now”.</Empty>;
  return (
    <div className="space-y-3">
      <div><St v={data.items[0].status} /> <span className="text-xs text-text-secondary">{fmt(data.items[0].created_at)} by {data.items[0].verified_by}</span></div>
      <Checks checks={data.items[0].checks} />
      <h4 className="font-medium">History</h4>
      <Table head={['When', 'Status', 'By']}>{data.items.map((v) => <tr key={v.verification_id}><td className="text-xs">{fmt(v.created_at)}</td><td><St v={v.status} /></td><td className="text-xs">{v.verified_by}</td></tr>)}</Table>
    </div>
  );
}

export function CustodyView({ ws, id, audit }: { ws: string; id: string; audit?: boolean }) {
  const [sel, setSel] = useState<number | null>(null);
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['ei', ws, 'custody', id], queryFn: () => api.custody(ws, id) });
  if (isLoading) return <LoadingSpinner />;
  if (error || !data) return <ErrorBox error={error} onRetry={() => refetch()} />;
  const ev = data.events.find((e) => e.seq === sel);
  return (
    <div className="space-y-2">
      <p>Ledger chain <St v={data.integrity.ok ? 'ok' : 'failed'} /> {data.integrity.reason && <span className="text-xs text-red-700 dark:text-red-300">{data.integrity.reason}</span>}</p>
      <Table head={['#', 'Time', 'Action', 'Actor', audit ? 'Correlation' : 'Hash']}>
        {data.events.map((e) => <tr key={e.seq} className="cursor-pointer" onClick={() => setSel(e.seq)}><td>{e.seq}</td><td className="text-xs">{fmt(e.occurred_at)}</td><td><button type="button" className="underline" onClick={() => setSel(e.seq)}>{e.action}</button></td><td className="text-xs">{e.actor}</td><td className="font-mono text-xs">{audit ? short(e.correlation_id, 8) : short(e.entry_hash, 10)}</td></tr>)}
      </Table>
      {ev && <div className="rounded border border-veil/15 p-2"><p className="text-xs">prev <span className="font-mono">{short(ev.prev_hash ?? '', 16)}</span> → entry <span className="font-mono">{short(ev.entry_hash, 16)}</span></p><Json v={ev.detail} /></div>}
    </div>
  );
}
