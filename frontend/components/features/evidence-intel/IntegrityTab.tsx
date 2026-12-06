'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Empty, ErrorBox } from '@/components/features/platform-audit/shared';
import { Panel, StatTile } from '@/components/console';
import { fmt } from '@/components/features/campaigns/common';
import { EVIDENCE_PERMISSIONS as P, evidenceApi as api } from '@/lib/api/evidence-intel';
import { Checks, Field, Json, St, Table, btn, errMsg, inputCls, short } from './ui';

type Perm = { has: (p: string) => boolean; loading: boolean };

/** Verification center: queue (never verified), results by status, signed checkpoints + anchor, retention policies. */
export function IntegrityTab({ ws, perm }: { ws: string; perm: Perm }) {
  const qc = useQueryClient();
  const sum = useQuery({ queryKey: ['ei', ws, 'integrity-summary'], queryFn: () => api.integritySummary(ws), refetchInterval: 30000 });
  const queue = useQuery({ queryKey: ['ei', ws, 'queue'], queryFn: () => api.artifacts(ws, { integrity: 'never_verified', limit: 50 }) });
  const [status, setStatus] = useState('');
  const results = useQuery({ queryKey: ['ei', ws, 'results', status], queryFn: () => api.artifacts(ws, { integrity: status || undefined, limit: 50 }) });
  const [open, setOpen] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const refresh = () => qc.invalidateQueries({ queryKey: ['ei', ws] });
  const verifyAll = useMutation({ mutationFn: () => api.verifyAll(ws), onSuccess: refresh, onError: (e) => setMsg(errMsg(e)) });
  const one = useMutation({ mutationFn: (id: string) => api.verify(ws, id), onSuccess: (v) => { setOpen(v.artifact_id); refresh(); }, onError: (e) => setMsg(errMsg(e)) });
  const detail = useQuery({ queryKey: ['ei', ws, 'integrity', open], queryFn: () => api.integrity(ws, open as string), enabled: !!open });
  const s = sum.data;
  return (
    <>
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <StatTile label="Live artifacts" value={s?.live_artifacts ?? 0} hint={`${s?.ever_verified ?? 0} ever verified`} />
        <StatTile label="Fully verified" value={s?.latest_by_status?.VERIFIED ?? 0} tone="green" hint="every mandatory check ran and passed" />
        <StatTile label="Not verified" value={s?.failed ?? 0} tone="amber" hint="latest result is anything but VERIFIED" />
        <StatTile label="Never verified" value={s?.never_verified ?? 0} tone="blue" hint="queue below" />
      </div>
      <Panel title="Verification queue and results" subtitle="VERIFIED means artifact bytes, manifest and its signature, storage retention, custody chain and an anchored checkpoint all checked out. Anything unproven is shown as such."
        aside={perm.has(P.admin) ? <button type="button" className={btn} disabled={verifyAll.isPending} onClick={() => verifyAll.mutate()}>{verifyAll.isPending ? 'Verifying…' : 'Verify all'}</button> : null}>
        {verifyAll.data && <p role="status" className="mb-2 text-sm">Checked {verifyAll.data.checked}: {Object.entries(verifyAll.data.by_status).map(([k, v]) => `${v} ${k.toLowerCase().replace(/_/g, ' ')}`).join(' · ') || 'none'} · checkpoint <St v={verifyAll.data.checkpoint_status} /></p>}
        <h4 className="mb-1 font-medium">Queue: never verified</h4>
        {queue.isLoading ? <LoadingSpinner /> : queue.error || !queue.data ? <ErrorBox error={queue.error} onRetry={() => queue.refetch()} /> : queue.data.items.length === 0 ? <Empty>Nothing is waiting for a first verification.</Empty> : (
          <Table head={['Name', 'Type', 'SHA-256', '']}>{queue.data.items.map((a) => <tr key={a.artifact_id}><td>{a.name}</td><td className="text-xs">{a.kind}</td><td className="font-mono text-xs">{short(a.sha256)}</td><td><button type="button" className={btn} disabled={one.isPending} onClick={() => one.mutate(a.artifact_id)}>Verify</button></td></tr>)}</Table>
        )}
        <h4 className="mb-1 mt-4 font-medium">Results</h4>
        <select aria-label="Result status filter" value={status} onChange={(e) => setStatus(e.target.value)} className={`${inputCls} mb-2`}><option value="">All</option>{['VERIFIED', 'TAMPER_DETECTED', 'MISSING', 'SIGNATURE_INVALID', 'CUSTODY_CHAIN_BROKEN', 'STORAGE_POLICY_UNVERIFIED', 'ANCHOR_UNVERIFIED', 'VERIFICATION_FAILED'].map((k) => <option key={k}>{k}</option>)}</select>
        {results.isLoading ? <LoadingSpinner /> : results.error || !results.data ? <ErrorBox error={results.error} onRetry={() => results.refetch()} /> : results.data.items.length === 0 ? <Empty>No artifacts with this status.</Empty> : (
          <Table head={['Name', 'Status', '']}>{results.data.items.map((a) => <tr key={a.artifact_id}><td>{a.name}</td><td><St v={a.integrity_status} /></td><td><button type="button" className="text-xs underline" onClick={() => setOpen(a.artifact_id)}>Details</button> <button type="button" className="text-xs underline" onClick={() => one.mutate(a.artifact_id)}>Re-verify</button></td></tr>)}</Table>
        )}
        {open && (
          <div className="mt-3 rounded border border-veil/15 p-3">
            <div className="mb-2 flex items-center justify-between"><h4 className="font-medium">Verification detail</h4><button type="button" className="text-xs underline" onClick={() => setOpen(null)}>Close</button></div>
            {detail.isLoading ? <LoadingSpinner /> : detail.data?.items.length ? <><St v={detail.data.items[0].status} /> <span className="text-xs text-text-secondary">{fmt(detail.data.items[0].created_at)}</span><div className="mt-2"><Checks checks={detail.data.items[0].checks} /></div>
              {(() => { const d = (detail.data.items[0].checks.digest as any)?.versions?.filter((x: any) => x.ok === false); return d?.length ? <p className="mt-2 text-xs text-red-700 dark:text-red-300">Hash mismatch: {d.map((x: any) => x.detail).join('; ')}</p> : null; })()}</> : <Empty>No verification recorded.</Empty>}
          </div>
        )}
        {msg && <p role="alert" className="mt-2 text-sm text-red-700 dark:text-red-300">{msg}</p>}
      </Panel>
      <CheckpointPanel ws={ws} perm={perm} />
      <SigningKeysPanel ws={ws} />
      <RetentionPanel ws={ws} perm={perm} />
    </>
  );
}

function CheckpointPanel({ ws, perm }: { ws: string; perm: Perm }) {
  const qc = useQueryClient(); const [msg, setMsg] = useState<string | null>(null);
  const ver = useQuery({ queryKey: ['ei', ws, 'cp-verify'], queryFn: () => api.verifyCheckpoints(ws) });
  const list = useQuery({ queryKey: ['ei', ws, 'cp-list'], queryFn: () => api.checkpoints(ws) });
  const refresh = () => qc.invalidateQueries({ queryKey: ['ei', ws] });
  const create = useMutation({ mutationFn: () => api.createCheckpoint(ws), onSuccess: (r) => { setMsg(r.created ? `Checkpoint ${r.checkpoint.checkpoint_seq} signed (${r.checkpoint.anchor_status}).` : r.reason ?? 'nothing changed'); refresh(); }, onError: (e) => setMsg(errMsg(e)) });
  const rec = useMutation({ mutationFn: () => api.reconcile(ws), onSuccess: (r) => { setMsg(r.skipped ? r.skipped : `Reconciled ${r.checked}: ${r.retention_repaired} retention and ${r.holds_repaired} hold repairs, ${r.errors} errors.`); refresh(); }, onError: (e) => setMsg(errMsg(e)) });
  const v = ver.data;
  return (
    <Panel title="Custody checkpoints and external anchor" subtitle="A checkpoint pins the heads of every hash chain, is signed, and is copied to a store the database cannot rewrite. Without an anchor, a party controlling the database and the signing key could forge a consistent history."
      aside={perm.has(P.admin) ? <span className="flex gap-2"><button type="button" className={btn} onClick={() => create.mutate()} disabled={create.isPending}>Create checkpoint</button><button type="button" className={btn} onClick={() => rec.mutate()} disabled={rec.isPending}>Reconcile storage</button></span> : null}>
      {ver.isLoading ? <LoadingSpinner /> : ver.error || !v ? <ErrorBox error={ver.error} onRetry={() => ver.refetch()} /> : (
        <div className="space-y-2 text-sm">
          <p>Status <St v={v.status} /> · {v.checkpoints} checkpoint(s){v.anchored_checkpoints !== undefined ? ` · ${v.anchored_checkpoints} verified in the anchor` : ''} · anchor <b>{v.anchor.kind}</b> {v.anchor.independent ? '(independent)' : '(not independent of this host)'} {v.anchor.immutability_enforced ? '· Object Lock enforced' : ''}</p>
          {v.limitation && <p className="text-xs text-amber-700 dark:text-amber-300">Limitation: {v.limitation}</p>}
          {v.problems.length > 0 && <Table head={['Checkpoint', 'Problem', 'Detail']}>{v.problems.map((p, i) => <tr key={i}><td>{p.checkpoint_seq ?? '-'}</td><td><St v={p.code} /></td><td className="text-xs">{typeof p.detail === 'string' ? p.detail : JSON.stringify(p.detail)}</td></tr>)}</Table>}
        </div>
      )}
      <h4 className="mb-1 mt-4 font-medium">Signed checkpoints</h4>
      {list.isLoading ? <LoadingSpinner /> : list.error || !list.data ? <ErrorBox error={list.error} onRetry={() => list.refetch()} /> : list.data.items.length === 0 ? <Empty>No checkpoint has been created yet.</Empty> : (
        <Table head={['#', 'Created', 'Key', 'Anchor', 'Custody head']}>{list.data.items.map((c) => <tr key={c.checkpoint_id}><td>{c.checkpoint_seq}</td><td className="text-xs">{fmt(c.created_at)}</td><td className="font-mono text-xs">{short(c.key_id, 8)}</td><td><St v={c.anchor_status} /></td><td className="text-xs">seq {c.heads?.custody?.seq ?? '-'}</td></tr>)}</Table>
      )}
      {msg && <p role="status" className="mt-2 text-sm">{msg}</p>}
    </Panel>
  );
}

/** Registry of signing keys used to verify manifests and checkpoints. A signature is only valid if its key is listed here and not revoked. */
function SigningKeysPanel({ ws }: { ws: string }) {
  const q = useQuery({ queryKey: ['ei', ws, 'keys'], queryFn: () => api.keys(ws) });
  return (
    <Panel title="Signing key registry" subtitle="Manifests, exports and checkpoints are signed with Ed25519 keys. Verification trusts a signature only if its key is in this registry and not revoked, so a retired or revoked key explains why an older signature no longer verifies.">
      {q.isLoading ? <LoadingSpinner /> : q.error ? <ErrorBox error={q.error} onRetry={() => q.refetch()} /> : !q.data?.items.length ? <Empty>No signing key has been created yet. One is generated the first time something is signed.</Empty> : (
        <Table head={['Key', 'Status', 'Added', 'Retired', 'Note']}>
          {q.data.items.map((k) => <tr key={k.key_id}><td className="font-mono text-xs" title={k.key_id}>{short(k.key_id, 16)}</td><td><St v={k.status} /></td><td className="text-xs">{fmt(k.added_at)}</td><td className="text-xs">{k.retired_at ? fmt(k.retired_at) : '-'}</td><td className="text-xs">{k.note ?? '-'}</td></tr>)}
        </Table>
      )}
    </Panel>
  );
}

function RetentionPanel({ ws, perm }: { ws: string; perm: Perm }) {
  const qc = useQueryClient(); const [name, setName] = useState(''); const [days, setDays] = useState(''); const [desc, setDesc] = useState(''); const [msg, setMsg] = useState<string | null>(null);
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['ei', ws, 'policies'], queryFn: () => api.policies(ws) });
  const add = useMutation({ mutationFn: () => api.createPolicy(ws, { name: name.trim(), retain_days: Number(days), description: desc }), onSuccess: () => { setName(''); setDays(''); setDesc(''); setMsg(null); qc.invalidateQueries({ queryKey: ['ei', ws] }); refetch(); }, onError: (e) => setMsg(errMsg(e)) });
  const r = data?.report;
  return (
    <Panel title="Retention policies and compliance" subtitle="A policy can only extend retention. The storage provider is told first; if it refuses, the recorded retention does not change.">
      {isLoading ? <LoadingSpinner /> : error || !data ? <ErrorBox error={error} onRetry={() => refetch()} /> : (
        <div className="space-y-3 text-sm">
          {r && <p className="text-xs">Active {r.active} · retained {r.retained} · past retention {r.past_retention} · on hold {r.on_hold} · expiring within 30 days {r.expiring_30d} · no retention set {r.no_retention} · open holds {r.open_holds} · backend <b>{r.storage.backend}</b> {r.storage.immutability_enforced ? '(write-once enforced)' : '(NOT write-once)'}</p>}
          {data.items.length ? <Table head={['Policy', 'Days', 'Description']}>{data.items.map((p) => <tr key={p.policy_id}><td>{p.name}</td><td>{p.retain_days}</td><td className="text-xs">{p.description}</td></tr>)}</Table> : <Empty>No policies defined.</Empty>}
          {perm.has(P.admin) && (
            <form className="flex flex-wrap items-end gap-2 border-t border-veil/15 pt-3" onSubmit={(e) => { e.preventDefault(); add.mutate(); }}>
              <Field label="Name"><input aria-label="Policy name" value={name} onChange={(e) => setName(e.target.value)} className={inputCls} maxLength={100} /></Field>
              <Field label="Retain days"><input aria-label="Policy days" value={days} onChange={(e) => setDays(e.target.value)} className={`${inputCls} w-28`} inputMode="numeric" /></Field>
              <Field label="Description"><input aria-label="Policy description" value={desc} onChange={(e) => setDesc(e.target.value)} className={`${inputCls} w-64`} maxLength={500} /></Field>
              <button type="submit" className={btn} disabled={!name.trim() || !Number(days) || add.isPending}>Create policy</button>
            </form>
          )}
          {msg && <p role="alert" className="text-sm text-red-700 dark:text-red-300">{msg}</p>}
        </div>
      )}
    </Panel>
  );
}

export function JsonView({ v }: { v: unknown }) { return <Json v={v} />; }
