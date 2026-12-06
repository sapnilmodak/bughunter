'use client';

import { useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { GlassCard } from '@/components/ui/GlassCard';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { CAMPAIGN_PERMISSIONS as P, CustodyEvent, campaignsApi, saveBlob } from '@/lib/api/campaigns';
import { useUIStore } from '@/lib/store/uiStore';
import { Badge, Drawer, Empty, ErrorBox, KV, usePermissions } from '@/components/features/platform-audit/shared';
import { Archive } from 'lucide-react';
import { ConsoleHeader, Panel, Pill, StatTile, TabRail } from '@/components/console';
import { ChainBadge, Need, STATUS_TONE, Section, Short, WorkspaceSelect, btn, btnDanger, errMsg, fmt, inputCls, toUnix, useWorkspace } from './common';

type Tab = 'artifacts' | 'custody' | 'exports' | 'integrity';
const TABS: { id: Tab; label: string }[] = [{ id: 'artifacts', label: 'Evidence' }, { id: 'custody', label: 'Chain of custody' }, { id: 'exports', label: 'Signed exports' }, { id: 'integrity', label: 'Integrity & storage' }];
const KINDS = ['http_capture', 'screenshot', 'log', 'scan_output', 'document', 'report', 'other'];
const human = (n: number) => (n > 1048576 ? `${(n / 1048576).toFixed(1)} MB` : n > 1024 ? `${(n / 1024).toFixed(1)} KB` : `${n} B`);

export function EvidenceApp() {
  const { ws, setWs, list, isLoading, error, refetch } = useWorkspace();
  const [tab, setTab] = useState<Tab>('artifacts');
  const [open, setOpen] = useState<string | null>(null);
  const { data: storage } = useQuery({ queryKey: ['cg', 'storage'], queryFn: () => campaignsApi.storage(), retry: false });
  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Governance', 'Evidence', TABS.find((t) => t.id === tab)?.label ?? '']}
        title="Evidence & Chain of Custody"
        icon={Archive}
        subtitle="Evidence is stored by content hash in numbered, never-overwritten versions. Every creation, collection, ingest, verification, access, export, transfer, retention change and deletion request is a hash-chained custody event. A hash proves the bytes did not change; it is not by itself write-once storage, and this page states which kind of storage you actually have."
        pills={storage ? <Pill tone={storage.immutability_enforced ? 'live' : 'warn'} dot>{storage.immutability_enforced ? `Storage-enforced retention (${storage.mode})` : 'Tamper-evident only (not write-once)'}</Pill> : null}
        actions={<WorkspaceSelect ws={ws} setWs={setWs} list={list} />}
      />
      <TabRail ariaLabel="Evidence sections" active={tab} onChange={(id) => setTab(id as Tab)} tabs={TABS.map((t) => ({ id: t.id, label: t.label }))} />
      {isLoading ? <LoadingSpinner /> : error ? <ErrorBox error={error} onRetry={() => refetch()} /> : !ws ? <GlassCard><Empty>No workspace available.</Empty></GlassCard> : (
        <main>
          {tab === 'artifacts' && <Artifacts ws={ws} onOpen={setOpen} />}
          {tab === 'custody' && <Custody ws={ws} />}
          {tab === 'exports' && <Exports ws={ws} />}
          {tab === 'integrity' && <Integrity ws={ws} />}
          {open && <ArtifactDrawer ws={ws} id={open} onClose={() => setOpen(null)} />}
        </main>
      )}
    </div>
  );
}

function Artifacts({ ws, onOpen }: { ws: string; onOpen: (id: string) => void }) {
  const qc = useQueryClient(); const toast = useUIStore((s) => s.addToast); const perm = usePermissions(); const file = useRef<HTMLInputElement>(null);
  const [f, setF] = useState({ kind: 'other', campaign_id: '', finding_ids: '', source: '', method: '', retain_days: '' });
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['cg', ws, 'artifacts'], queryFn: () => campaignsApi.artifacts(ws), enabled: perm.has(P.evidenceRead) });
  const up = useMutation({
    mutationFn: () => {
      const fl = file.current?.files?.[0]; if (!fl) throw new Error('choose a file');
      const fd = new FormData(); fd.append('file', fl); fd.append('kind', f.kind); if (f.campaign_id) fd.append('campaign_id', f.campaign_id);
      if (f.finding_ids) fd.append('finding_ids', f.finding_ids); if (f.source) fd.append('source', f.source); if (f.method) fd.append('method', f.method); if (f.retain_days) fd.append('retain_days', f.retain_days);
      return campaignsApi.upload(ws, fd);
    },
    onSuccess: (a) => { toast(`Stored ${a.name}: sha256 ${a.versions[0].sha256.slice(0, 12)}…`, 'success'); qc.invalidateQueries({ queryKey: ['cg', ws] }); if (file.current) file.current.value = ''; },
    onError: (e) => toast(errMsg(e), 'error'),
  });
  return (
    <>
      <Panel title="Add evidence" subtitle="Hashed on arrival, written once, read back and re-hashed before it is acknowledged. Adding to a campaign requires the campaign to be active and you to hold the operator/lead role.">
        {!perm.has(P.evidenceWrite) && <Need perm={P.evidenceWrite} />}
        <div className="flex flex-wrap items-end gap-2 text-sm">
          <input ref={file} aria-label="Evidence file" type="file" className="text-xs" />
          <select aria-label="Kind" value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value })} className={inputCls}>{KINDS.map((k) => <option key={k}>{k}</option>)}</select>
          <input aria-label="Campaign id" placeholder="campaign id (optional)" value={f.campaign_id} onChange={(e) => setF({ ...f, campaign_id: e.target.value })} className={`${inputCls} w-64`} />
          <input aria-label="Finding ids" placeholder="finding ids, comma separated" value={f.finding_ids} onChange={(e) => setF({ ...f, finding_ids: e.target.value })} className={`${inputCls} w-64`} />
          <input aria-label="Collection source" placeholder="collected from (tool/system)" value={f.source} onChange={(e) => setF({ ...f, source: e.target.value })} className={`${inputCls} w-52`} />
          <input aria-label="Collection method" placeholder="method" value={f.method} onChange={(e) => setF({ ...f, method: e.target.value })} className={`${inputCls} w-36`} />
          <input aria-label="Retention days" type="number" min={1} placeholder="retain days" value={f.retain_days} onChange={(e) => setF({ ...f, retain_days: e.target.value })} className={`${inputCls} w-28`} />
          <button type="button" className={btn} disabled={!perm.has(P.evidenceWrite) || up.isPending} onClick={() => up.mutate()}>{up.isPending ? 'Storing…' : 'Store evidence'}</button>
        </div>
      </Panel>
      <Panel title="Evidence">
        {!perm.has(P.evidenceRead) ? <Need perm={P.evidenceRead} /> : isLoading ? <LoadingSpinner /> : error ? <ErrorBox error={error} onRetry={() => refetch()} /> : !data?.items.length ? <Empty>No evidence stored in this workspace.</Empty> : (
          <table className="w-full text-sm"><thead><tr className="text-left text-text-secondary"><th>Name</th><th>Kind</th><th>Campaign</th><th>Stored</th><th>Retain until</th><th>Status</th><th /></tr></thead>
            <tbody>{data.items.map((a) => <tr key={a.artifact_id}><td>{a.name}</td><td>{a.kind}</td><td><Short v={a.campaign_id} n={8} /></td><td className="text-xs">{fmt(a.created_at)}</td><td className="text-xs">{fmt(a.retain_until)}</td><td><Badge tone={STATUS_TONE[a.status]}>{a.status}</Badge></td>
              <td><button type="button" className="text-accent underline" onClick={() => onOpen(a.artifact_id)}>Open</button></td></tr>)}</tbody></table>
        )}
      </Panel>
    </>
  );
}

function ArtifactDrawer({ ws, id, onClose }: { ws: string; id: string; onClose: () => void }) {
  const qc = useQueryClient(); const toast = useUIStore((s) => s.addToast); const perm = usePermissions();
  const { data: a, isLoading, error, refetch } = useQuery({ queryKey: ['cg', ws, 'artifact', id], queryFn: () => campaignsApi.artifact(ws, id) });
  const { data: trail } = useQuery({ queryKey: ['cg', ws, 'custody', id], queryFn: () => campaignsApi.custody(ws, id), enabled: perm.has(P.evidenceRead) });
  const [reason, setReason] = useState(''); const [party, setParty] = useState(''); const [until, setUntil] = useState('');
  const inv = () => qc.invalidateQueries({ queryKey: ['cg', ws] });
  const ok = (m: string) => () => { toast(m, 'success'); inv(); };
  const bad = (e: unknown) => toast(errMsg(e), 'error');
  const verify = useMutation({ mutationFn: () => campaignsApi.verify(ws, id), onSuccess: (r) => { toast(r.status === 'ok' ? 'All versions verified against their SHA-256' : 'INTEGRITY FAILURE: ' + r.versions.filter((v) => !v.ok).map((v) => `v${v.version}: ${v.reason}`).join('; '), r.status === 'ok' ? 'success' : 'error'); inv(); }, onError: bad });
  const dl = useMutation({ mutationFn: (v: number) => campaignsApi.download(ws, id, v), onSuccess: (b, v) => { saveBlob(b, `${a?.name ?? 'evidence'}.v${v}`); inv(); }, onError: bad });
  const xfer = useMutation({ mutationFn: () => campaignsApi.transfer(ws, id, party, reason), onSuccess: ok('Transfer recorded in the chain of custody'), onError: bad });
  const ret = useMutation({ mutationFn: () => campaignsApi.setRetention(ws, id, toUnix(until)!, reason), onSuccess: ok('Retention extended'), onError: bad });
  const hold = useMutation({ mutationFn: () => campaignsApi.placeHold(ws, reason, id), onSuccess: ok('Legal hold placed'), onError: bad });
  const rel = useMutation({ mutationFn: (h: string) => campaignsApi.releaseHold(ws, h), onSuccess: ok('Legal hold released'), onError: bad });
  const verFile = useRef<HTMLInputElement>(null); const [linkKind, setLinkKind] = useState<'finding' | 'campaign'>('finding'); const [linkId, setLinkId] = useState('');
  const addVer = useMutation({ mutationFn: () => { const f = verFile.current?.files?.[0]; if (!f) throw new Error('Choose a file first'); return campaignsApi.addVersion(ws, id, f); }, onSuccess: () => { if (verFile.current) verFile.current.value = ''; ok('New immutable version stored; earlier versions are unchanged')(); }, onError: bad });
  const link = useMutation({ mutationFn: () => campaignsApi.linkArtifact(ws, id, linkKind, linkId.trim()), onSuccess: () => { setLinkId(''); ok('Link recorded in the chain of custody')(); }, onError: bad });
  const del = useMutation({ mutationFn: () => campaignsApi.requestDelete(ws, id, reason), onSuccess: (r) => { toast(r.outcome === 'deleted' ? 'Content deleted (metadata and custody retained)' : `Deletion denied: ${r.reason}`, r.outcome === 'deleted' ? 'success' : 'warning'); inv(); }, onError: bad });
  return (
    <Drawer title={a?.name ?? 'Evidence'} onClose={onClose}>
      {isLoading ? <LoadingSpinner /> : error || !a ? <ErrorBox error={error} onRetry={() => refetch()} /> : (
        <div className="space-y-2 text-sm">
          <KV label="Artifact"><span className="font-mono text-xs">{a.artifact_id}</span></KV><KV label="Kind">{a.kind}</KV><KV label="Status"><Badge tone={STATUS_TONE[a.state.status]}>{a.state.status}</Badge></KV><KV label="Retain until">{fmt(a.state.retain_until)}</KV>
          <KV label="Links">{a.links.map((l) => <Badge key={l.entity_kind + l.entity_id}>{l.entity_kind}: {l.entity_id.slice(0, 10)}</Badge>)}{!a.links.length && '-'}</KV>
          {a.legal_holds.map((h) => <div key={h.hold_id} role="alert" className="rounded border border-amber-400/40 p-2 text-xs text-amber-200">Legal hold: {h.reason} (placed by {h.placed_by}, {fmt(h.placed_at)}) <button type="button" className="ml-2 underline disabled:opacity-40" disabled={!perm.has(P.evidenceAdmin)} onClick={() => rel.mutate(h.hold_id)}>Release</button></div>)}
          <Section>Versions (immutable)</Section>
          <table className="w-full text-xs"><thead><tr className="text-left text-text-secondary"><th>v</th><th>SHA-256</th><th>Size</th><th>Storage</th><th>By</th><th /></tr></thead>
            <tbody>{a.versions.map((v) => <tr key={v.version}><td>{v.version}</td><td><Short v={v.sha256} n={16} /></td><td>{human(v.size_bytes)}</td><td>{v.storage_backend}{v.lock_mode ? ` · ${v.lock_mode} lock` : ' · no storage lock'}</td><td>{v.created_by}</td>
              <td><button type="button" className="text-accent underline disabled:opacity-40" disabled={a.state.status === 'deleted' || dl.isPending} onClick={() => dl.mutate(v.version)}>Download</button></td></tr>)}</tbody></table>
          <div className="flex flex-wrap gap-2"><button type="button" className={btn} disabled={a.state.status === 'deleted' || verify.isPending} onClick={() => verify.mutate()}>Verify integrity now</button></div>
          <Section>Add to this evidence</Section>
          {!perm.has(P.evidenceWrite) ? <Need perm={P.evidenceWrite} /> : (
            <>
              <div className="flex flex-wrap items-center gap-2"><input aria-label="New version file" type="file" ref={verFile} className="text-xs" /><button type="button" className={btn} disabled={a.state.status === 'deleted' || addVer.isPending} onClick={() => addVer.mutate()}>{addVer.isPending ? 'Uploading...' : 'Upload as new version'}</button></div>
              <p className="text-xs text-text-secondary">A new version never replaces an old one: each keeps its own SHA-256 and custody entry.</p>
              <div className="flex flex-wrap items-center gap-2"><select aria-label="Link to" value={linkKind} onChange={(e) => setLinkKind(e.target.value as 'finding' | 'campaign')} className={inputCls}><option value="finding">finding</option><option value="campaign">campaign</option></select><input aria-label="Link target id" placeholder="id to link this evidence to" value={linkId} onChange={(e) => setLinkId(e.target.value)} className={`${inputCls} w-64`} /><button type="button" className={btn} disabled={!linkId.trim() || link.isPending} onClick={() => link.mutate()}>Link</button></div>
            </>
          )}
          <Section>Custody trail</Section>
          <ChainBadge check={trail?.integrity} label="Custody chain" />
          <CustodyTable events={trail?.events ?? []} />
          <Section>Actions</Section>
          <input aria-label="Reason" placeholder="Reason (required for the actions below)" value={reason} onChange={(e) => setReason(e.target.value)} className={`${inputCls} w-full`} />
          <div className="flex flex-wrap items-center gap-2"><input aria-label="Transfer to" placeholder="transfer to (person / organisation)" value={party} onChange={(e) => setParty(e.target.value)} className={`${inputCls} w-64`} />
            <button type="button" className={btn} disabled={!perm.has(P.evidenceExport) || !party || !reason.trim()} onClick={() => xfer.mutate()}>Record transfer</button></div>
          {!perm.has(P.evidenceAdmin) ? <Need perm={P.evidenceAdmin} /> : (
            <>
              <div className="flex flex-wrap items-center gap-2"><input aria-label="Extend retention to" type="datetime-local" value={until} onChange={(e) => setUntil(e.target.value)} className={inputCls} /><button type="button" className={btn} disabled={!until || !reason.trim()} onClick={() => ret.mutate()}>Extend retention</button><span className="text-xs text-text-secondary">retention can only be extended</span></div>
              <div className="flex flex-wrap gap-2"><button type="button" className={btn} disabled={!reason.trim()} onClick={() => hold.mutate()}>Place legal hold</button><button type="button" className={btnDanger} disabled={!reason.trim() || a.state.status === 'deleted'} onClick={() => del.mutate()}>Request deletion</button></div>
            </>
          )}
        </div>
      )}
    </Drawer>
  );
}

function CustodyTable({ events }: { events: CustodyEvent[] }) {
  if (!events.length) return <Empty>No custody events.</Empty>;
  return (
    <div className="max-h-80 overflow-auto"><table className="w-full text-xs"><thead><tr className="text-left text-text-secondary"><th>#</th><th>When</th><th>Action</th><th>Actor</th><th>v</th><th>SHA-256</th><th>Correlation</th><th>Entry hash</th></tr></thead>
      <tbody>{events.map((e) => <tr key={e.seq}><td>{e.seq}</td><td>{fmt(e.occurred_at)}</td><td><Badge tone={e.action.includes('fail') || e.action.includes('denied') ? STATUS_TONE.suspended : undefined}>{e.action}</Badge></td><td>{e.actor}</td><td>{e.version ?? '-'}</td><td><Short v={e.sha256} /></td><td><Short v={e.correlation_id} n={8} /></td><td><Short v={e.entry_hash} /></td></tr>)}</tbody></table></div>
  );
}

function Custody({ ws }: { ws: string }) {
  const perm = usePermissions(); const toast = useUIStore((s) => s.addToast); const [art, setArt] = useState('');
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['cg', ws, 'custody', art || 'all'], queryFn: () => campaignsApi.custody(ws, art || undefined), enabled: perm.has(P.evidenceRead) });
  const exp = useMutation({ mutationFn: () => campaignsApi.custodyExport(ws, art || undefined), onSuccess: (b) => saveBlob(b, 'custody-export.json'), onError: (e) => toast(errMsg(e), 'error') });
  return (
    <Panel title="Workspace chain of custody" aside={<ChainBadge check={data?.integrity} label="Custody chain" />} subtitle="Append-only. Each entry's hash covers the previous entry, so editing, deleting or reordering any row breaks every later hash.">
      {!perm.has(P.evidenceRead) && <Need perm={P.evidenceRead} />}
      <div className="mb-2 flex flex-wrap gap-2 text-sm"><input aria-label="Filter by artifact id" placeholder="filter by artifact id" value={art} onChange={(e) => setArt(e.target.value.trim())} className={`${inputCls} w-96`} />
        <button type="button" className={btn} disabled={!perm.has(P.evidenceExport) || exp.isPending} onClick={() => exp.mutate()}>Export custody (JSON)</button></div>
      {isLoading ? <LoadingSpinner /> : error ? <ErrorBox error={error} onRetry={() => refetch()} /> : <CustodyTable events={data?.events ?? []} />}
    </Panel>
  );
}

function Exports({ ws }: { ws: string }) {
  const toast = useUIStore((s) => s.addToast); const perm = usePermissions(); const file = useRef<HTMLInputElement>(null);
  const [x, setX] = useState({ campaign_id: '', artifact_ids: '', content: true });
  const { data } = useQuery({ queryKey: ['cg', ws, 'manifests'], queryFn: () => campaignsApi.manifests(ws), enabled: perm.has(P.evidenceRead) });
  const qc = useQueryClient();
  const exp = useMutation({
    mutationFn: () => campaignsApi.exportBundle(ws, { campaign_id: x.campaign_id || undefined, artifact_ids: x.artifact_ids ? x.artifact_ids.split(',').map((s) => s.trim()).filter(Boolean) : undefined, include_content: x.content }),
    onSuccess: (b) => { saveBlob(b, x.content ? 'evidence-bundle.zip' : 'evidence-manifest.json'); toast('Export signed and recorded in the chain of custody', 'success'); qc.invalidateQueries({ queryKey: ['cg', ws] }); },
    onError: (e) => toast(errMsg(e), 'error'),
  });
  const ver = useMutation({ mutationFn: () => { const f = file.current?.files?.[0]; if (!f) throw new Error('choose a bundle'); return campaignsApi.verifyBundle(f); }, onError: (e) => toast(errMsg(e), 'error') });
  return (
    <>
      <Panel title="Signed evidence export" subtitle="A ZIP with the manifest, an Ed25519 signature, the public key, the custody events and the content. The manifest pins the custody-chain head at export time.">
        {!perm.has(P.evidenceExport) && <Need perm={P.evidenceExport} />}
        <div className="flex flex-wrap items-center gap-2 text-sm"><input aria-label="Campaign id" placeholder="campaign id" value={x.campaign_id} onChange={(e) => setX({ ...x, campaign_id: e.target.value, artifact_ids: '' })} className={`${inputCls} w-80`} />
          <span className="text-text-secondary">or</span><input aria-label="Artifact ids" placeholder="artifact ids, comma separated" value={x.artifact_ids} onChange={(e) => setX({ ...x, artifact_ids: e.target.value, campaign_id: '' })} className={`${inputCls} w-96`} />
          <label className="flex items-center gap-1 text-xs"><input type="checkbox" checked={x.content} onChange={(e) => setX({ ...x, content: e.target.checked })} />include content</label>
          <button type="button" className={btn} disabled={!perm.has(P.evidenceExport) || (!x.campaign_id && !x.artifact_ids) || exp.isPending} onClick={() => exp.mutate()}>Export</button></div>
        <p className="mt-2 text-xs text-text-secondary">The export is refused if any artifact fails its integrity check. The signing key lives on this server: the signature proves this deployment issued the bundle, not independence from its operator. Give recipients the public key through a separate channel.</p>
      </Panel>
      <Panel title="Verify a bundle">
        <div className="flex gap-2"><input ref={file} aria-label="Bundle to verify" type="file" accept=".zip" className="text-xs" /><button type="button" className={btn} disabled={ver.isPending} onClick={() => ver.mutate()}>Verify</button></div>
        {ver.data && <div className="mt-2 text-sm"><Badge tone={ver.data.valid ? STATUS_TONE.passed : STATUS_TONE.FAILED}>{ver.data.valid ? 'VALID' : 'INVALID'}</Badge> signature {String(ver.data.signature_valid)} · blobs {String(ver.data.blobs_ok)} · custody {String(ver.data.custody_ok)} · key: {ver.data.key_source}{ver.data.problems.map((p) => <div key={p} className="text-red-300">{p}</div>)}</div>}
      </Panel>
      <Panel title="Issued manifests">
        {!data?.items.length ? <Empty>No exports yet.</Empty> : <table className="w-full text-sm"><thead><tr className="text-left text-text-secondary"><th>When</th><th>Manifest</th><th>Campaign</th><th>By</th><th>Key</th><th>Body hash</th></tr></thead>
          <tbody>{data.items.map((m) => <tr key={m.manifest_id}><td className="text-xs">{fmt(m.created_at)}</td><td><Short v={m.manifest_id} n={10} /></td><td><Short v={m.campaign_id} n={8} /></td><td>{m.created_by}</td><td className="font-mono text-xs">{m.key_id}</td><td><Short v={m.body_sha256} /></td></tr>)}</tbody></table>}
      </Panel>
    </>
  );
}

function Integrity({ ws }: { ws: string }) {
  const qc = useQueryClient(); const toast = useUIStore((s) => s.addToast); const perm = usePermissions();
  const { data: storage } = useQuery({ queryKey: ['cg', 'storage'], queryFn: () => campaignsApi.storage(), retry: false });
  const { data: runs } = useQuery({ queryKey: ['cg', ws, 'integrity'], queryFn: () => campaignsApi.integrityRuns(ws), enabled: perm.has(P.evidenceRead) });
  const run = useMutation({ mutationFn: () => campaignsApi.runIntegrity(ws), onSuccess: (r) => { toast(r.status === 'passed' ? `Integrity job passed (${r.checked} versions)` : `INTEGRITY JOB FAILED: ${r.failed} problem(s)`, r.status === 'passed' ? 'success' : 'error'); qc.invalidateQueries({ queryKey: ['cg', ws] }); }, onError: (e) => toast(errMsg(e), 'error') });
  const last = runs?.items?.[0];
  return (
    <>
      <div className="grid gap-3 sm:grid-cols-3"><StatTile label="Storage backend" value={storage?.backend ?? '-'} /><StatTile label="Storage-enforced retention" value={storage ? (storage.immutability_enforced ? 'yes' : 'no') : '-'} /><StatTile label="Last integrity run" value={last ? last.status : 'never'} /></div>
      <Panel title="What is actually enforced" tone={storage?.immutability_enforced ? 'green' : 'amber'}>
        {storage ? <div className="space-y-1 text-sm"><p>{storage.immutability_enforced ? `The object store reports Object Lock (${storage.mode}) with versioning: objects cannot be overwritten or deleted before their retain-until date.` : 'Blobs are protected by content addressing, read-only file bits and hash verification only. Anyone with filesystem or administrator access could replace a file; the change would be detected on the next read or integrity run, not prevented.'}</p>{storage.note && <p className="text-amber-300">{storage.note}</p>}
          <p className="text-xs text-text-secondary">History tables (custody, campaign events, versions, manifests, votes) are append-only through database triggers and hash chains. A database superuser can drop the triggers; rewriting history would then still break the hash chains.</p></div> : <Empty>Storage status unavailable.</Empty>}
      </Panel>
      <Panel title="Integrity verification" aside={<button type="button" className={btn} disabled={!perm.has(P.evidenceAdmin) || run.isPending} onClick={() => run.mutate()}>{run.isPending ? 'Verifying…' : 'Run integrity job now'}</button>}>
        {!perm.has(P.evidenceAdmin) && <Need perm={P.evidenceAdmin} />}
        <p className="mb-2 text-xs text-text-secondary">Re-hashes every live blob, then verifies the custody chain and every campaign event chain. Schedule this regularly; each run is stored.</p>
        {!runs?.items.length ? <Empty>No runs yet.</Empty> : <table className="w-full text-sm"><thead><tr className="text-left text-text-secondary"><th>Started</th><th>Status</th><th>Versions checked</th><th>Failures</th><th>By</th></tr></thead>
          <tbody>{runs.items.map((r) => <tr key={r.run_id}><td className="text-xs">{fmt(r.started_at)}</td><td><Badge tone={STATUS_TONE[r.status]}>{r.status}</Badge></td><td>{r.checked}</td><td>{r.failed}</td><td>{r.created_by}</td></tr>)}</tbody></table>}
        {last && last.failed > 0 && <pre className="mt-2 max-h-48 overflow-auto rounded bg-black/20 p-2 text-xs">{JSON.stringify(last.detail, null, 2)}</pre>}
      </Panel>
    </>
  );
}
