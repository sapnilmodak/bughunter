'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Empty, ErrorBox } from '@/components/features/platform-audit/shared';
import { Panel } from '@/components/console';
import { fmt } from '@/components/features/campaigns/common';
import { VALIDATION_PERMISSIONS as P, validationApi as api } from '@/lib/api/validation';
import { Drawer, Field, Json, Pager, ReasonAction, St, Table, btn, errMsg, inputCls, CATEGORIES } from './ui';
import { ModuleInputTest, VersionsTable } from './Tools';

type Perm = { has: (p: string) => boolean; loading: boolean };

export function ModulesTab({ ws, perm }: { ws: string; perm: Perm }) {
  const [q, setQ] = useState(''); const [category, setCategory] = useState(''); const [risk, setRisk] = useState(''); const [status, setStatus] = useState(''); const [offset, setOffset] = useState(0);
  const [open, setOpen] = useState<string | null>(null); const [reg, setReg] = useState(false);
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['vm', ws, 'modules', q, category, risk, status, offset], queryFn: () => api.modules(ws, { q: q || undefined, category: category || undefined, risk: risk || undefined, status: status || undefined, limit: 25, offset }) });
  return (
    <>
      <Panel title="Module registry" subtitle="Signed validation modules. A module is a manifest plus an adapter specification: it selects and parameterises a reviewed platform adapter and never carries executable code."
        aside={perm.has(P.manage) ? <button type="button" className={btn} onClick={() => setReg((v) => !v)}>{reg ? 'Close registration' : 'Register module'}</button> : null}>
        {reg && <RegisterForm ws={ws} onDone={() => { setReg(false); refetch(); }} />}
        <div className="mb-3 flex flex-wrap gap-2">
          <input aria-label="Search modules" placeholder="Search id, name, capability" value={q} onChange={(e) => { setQ(e.target.value); setOffset(0); }} className={`${inputCls} w-64`} />
          <select aria-label="Category" value={category} onChange={(e) => { setCategory(e.target.value); setOffset(0); }} className={inputCls}><option value="">All categories</option>{CATEGORIES.map((c) => <option key={c} value={c}>{c}</option>)}</select>
          <select aria-label="Risk" value={risk} onChange={(e) => { setRisk(e.target.value); setOffset(0); }} className={inputCls}><option value="">All risk</option>{['low', 'medium', 'high', 'critical'].map((c) => <option key={c}>{c}</option>)}</select>
          <select aria-label="Status" value={status} onChange={(e) => { setStatus(e.target.value); setOffset(0); }} className={inputCls}><option value="">All status</option>{['registered', 'reviewed', 'approved', 'active', 'inactive', 'deprecated', 'rejected', 'revoked'].map((c) => <option key={c}>{c}</option>)}</select>
        </div>
        {isLoading ? <LoadingSpinner /> : error || !data ? <ErrorBox error={error} onRetry={() => refetch()} /> : data.items.length === 0 ? <Empty>No modules match. Register a signed module from a trusted publisher to begin.</Empty> : (
          <>
            <Table head={['Module', 'Version', 'Status', 'Category', 'Risk', 'Publisher', 'Signature', 'Versions']}>
              {data.items.map((m) => (
                <tr key={m.module_id} className="cursor-pointer" onClick={() => setOpen(m.module_id)}>
                  <td><button type="button" className="underline" onClick={() => setOpen(m.module_id)}>{m.name ?? m.module_id}</button><div className="text-xs text-text-secondary">{m.module_id}</div></td>
                  <td>{m.version}</td><td><St v={m.status} /></td><td className="text-xs">{m.category}</td><td><St v={m.risk} /></td><td className="text-xs">{m.publisher}</td><td><St v={m.signature_status} /></td><td>{m.version_count}</td>
                </tr>
              ))}
            </Table>
            <Pager total={data.total} limit={data.limit} offset={data.offset} onChange={setOffset} />
          </>
        )}
      </Panel>
      {open && <ModuleDrawer ws={ws} id={open} perm={perm} onClose={() => setOpen(null)} />}
    </>
  );
}

function RegisterForm({ ws, onDone }: { ws: string; onDone: () => void }) {
  const [manifest, setManifest] = useState(''); const [signature, setSignature] = useState(''); const [artifact, setArtifact] = useState(''); const [msg, setMsg] = useState<string | null>(null);
  const m = useMutation({
    mutationFn: () => api.registerModule(ws, { manifest: JSON.parse(manifest), signature: signature.trim(), artifact }),
    onSuccess: () => { setMsg(null); onDone(); }, onError: (e) => setMsg(e instanceof SyntaxError ? 'The manifest is not valid JSON.' : errMsg(e)),
  });
  return (
    <form className="mb-4 grid gap-2 rounded border border-veil/15 p-3" onSubmit={(e) => { e.preventDefault(); m.mutate(); }}>
      <p className="text-xs text-text-secondary">Registration is refused unless the manifest is valid, its Ed25519 signature verifies against a trusted publisher key, the artifact digest matches and the adapter exists. Rejections are audited.</p>
      <Field label="Manifest (JSON)"><textarea aria-label="Manifest JSON" rows={8} value={manifest} onChange={(e) => setManifest(e.target.value)} className={`${inputCls} font-mono text-xs`} /></Field>
      <Field label="Signature (base64)"><input aria-label="Signature" value={signature} onChange={(e) => setSignature(e.target.value)} className={`${inputCls} font-mono text-xs`} /></Field>
      <Field label="Artifact (canonical adapter JSON)"><textarea aria-label="Artifact" rows={3} value={artifact} onChange={(e) => setArtifact(e.target.value)} className={`${inputCls} font-mono text-xs`} /></Field>
      <div className="flex items-center gap-3"><button type="submit" className={btn} disabled={m.isPending || !manifest || !signature || !artifact}>Register</button>{msg && <span role="alert" className="text-sm text-red-700 dark:text-red-300">{msg}</span>}</div>
    </form>
  );
}

function ModuleDrawer({ ws, id, perm, onClose }: { ws: string; id: string; perm: Perm; onClose: () => void }) {
  const qc = useQueryClient(); const [ver, setVer] = useState<string | null>(null); const [msg, setMsg] = useState<string | null>(null); const [comment, setComment] = useState('');
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['vm', ws, 'module', id], queryFn: () => api.module(ws, id) });
  const v = ver ?? data?.detail?.version ?? data?.versions[0]?.version;
  const vd = useQuery({ queryKey: ['vm', ws, 'version', id, v], queryFn: () => api.version(ws, id, v as string), enabled: !!v });
  const done = () => { setMsg(null); qc.invalidateQueries({ queryKey: ['vm', ws] }); refetch(); vd.refetch(); };
  const run = (fn: () => Promise<unknown>) => ({ mutate: () => fn().then(done).catch((e) => setMsg(errMsg(e))) });
  const verify = useMutation({ mutationFn: () => api.verifyVersion(ws, id, v as string), onSuccess: done, onError: (e) => setMsg(errMsg(e)) });
  const admin = perm.has(P.review);
  const s = vd.data?.status;
  return (
    <Drawer title={data?.name ?? id} onClose={onClose}>
      {isLoading ? <LoadingSpinner /> : error || !data ? <ErrorBox error={error} onRetry={() => refetch()} /> : (
        <div className="space-y-4 text-sm">
          <p className="text-text-secondary">{data.description}</p>
          <p>Publisher: {data.publisher?.name ?? '-'} <St v={data.publisher?.status} /> <span className="text-xs text-text-secondary">key {data.publisher?.key_fingerprint?.slice(0, 16)}</span></p>
          {data.revoked_at && <p className="text-red-700 dark:text-red-300">Revoked {fmt(data.revoked_at)}: {data.revoke_reason}</p>}
          <Field label="Version"><select aria-label="Version" value={v} onChange={(e) => setVer(e.target.value)} className={inputCls}>{data.versions.map((x) => <option key={x.version} value={x.version}>{x.version} ({x.status})</option>)}</select></Field>
          <h4 className="font-medium">All versions</h4>
          <VersionsTable ws={ws} id={id} selected={v} onSelect={setVer} />
          {vd.isLoading ? <LoadingSpinner /> : vd.data && (
            <>
              <p>Status <St v={vd.data.status} /> risk <St v={vd.data.risk} /> adapter <code className="text-xs">{vd.data.adapter_id}</code> signature <St v={vd.data.signature_status} /> integrity <St v={vd.data.integrity_status} /></p>
              <p className="break-all text-xs text-text-secondary">artifact sha256 {vd.data.artifact_sha256}<br />manifest sha256 {vd.data.manifest_sha256}</p>
              <p className="text-xs">Methodology: {vd.data.methodology}</p>
              <p className="text-xs">Environments: {(vd.data.environments ?? []).join(', ')} · Asset types: {(vd.data.supported_asset_types ?? []).join(', ')} · Platforms: {(vd.data.supported_platforms ?? []).join(', ') || 'any'}</p>
              <h4 className="font-medium">Expected observations</h4><ul className="text-xs">{(vd.data.expected_observations ?? []).map((o) => <li key={o.name}>{o.name}</li>)}</ul>
              <h4 className="font-medium">Prerequisites declared</h4><Json v={vd.data.preconditions ?? []} />
              <h4 className="font-medium">Input schema</h4><Json v={vd.data.input_schema} />
              <ModuleInputTest key={vd.data.version} ws={ws} moduleId={id} version={vd.data.version} />
              <h4 className="font-medium">Review history</h4>
              {(vd.data.history ?? []).length ? <Table head={['When', 'Action', 'By', 'Transition', 'Comment']}>{vd.data.history!.map((h, i) => <tr key={i}><td className="text-xs">{fmt(h.created_at)}</td><td>{h.action}</td><td className="text-xs">{h.actor}</td><td className="text-xs">{h.from_status} → {h.to_status}</td><td className="text-xs">{h.comment}</td></tr>)}</Table> : <Empty>No lifecycle events.</Empty>}
              <div className="flex flex-wrap items-center gap-2 border-t border-veil/15 pt-3">
                <button type="button" className={btn} disabled={verify.isPending || !perm.has(P.read)} onClick={() => verify.mutate()}>Re-verify signature and digest</button>
                {admin && <input aria-label="Comment" placeholder="comment" value={comment} onChange={(e) => setComment(e.target.value)} className={`${inputCls} w-48`} />}
                {admin && s === 'registered' && <button type="button" className={btn} onClick={() => run(() => api.review(ws, id, v as string, 'approve', comment)).mutate()}>Review: pass</button>}
                {admin && s === 'registered' && <button type="button" className={btn} onClick={() => run(() => api.review(ws, id, v as string, 'reject', comment || 'rejected')).mutate()}>Review: reject</button>}
                {admin && s === 'reviewed' && <button type="button" className={btn} onClick={() => run(() => api.approve(ws, id, v as string, comment)).mutate()}>Approve</button>}
                {admin && (s === 'approved' || s === 'inactive') && <button type="button" className={btn} onClick={() => run(() => api.lifecycle(ws, id, v as string, 'activate', '')).mutate()}>Activate</button>}
                {admin && s === 'active' && <ReasonAction label="Deactivate" danger={false} onSubmit={(r) => run(() => api.lifecycle(ws, id, v as string, 'deactivate', r)).mutate()} />}
                {admin && (s === 'active' || s === 'inactive') && <ReasonAction label="Deprecate" danger={false} onSubmit={(r) => run(() => api.lifecycle(ws, id, v as string, 'deprecate', r)).mutate()} />}
                {admin && s !== 'revoked' && s !== 'rejected' && <ReasonAction label="Revoke" onSubmit={(r) => run(() => api.revokeModule(ws, id, r, v)).mutate()} hint="reason; revocation blocks execution immediately" />}
              </div>
              {verify.data && <p role="status" className="text-xs">{verify.data.ok ? 'Signature, digest, publisher trust and adapter all verified now.' : <span className="text-red-700 dark:text-red-300">Verification failed: {verify.data.problems.join('; ')}</span>}</p>}
              {msg && <p role="alert" className="text-sm text-red-700 dark:text-red-300">{msg}</p>}
              {!admin && <p className="text-xs text-text-secondary">Review, approval, activation and revocation need {P.review}; the person who registered a module can never review or approve it.</p>}
            </>
          )}
        </div>
      )}
    </Drawer>
  );
}
