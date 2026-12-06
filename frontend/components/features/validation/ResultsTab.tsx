'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Empty, ErrorBox } from '@/components/features/platform-audit/shared';
import { Panel } from '@/components/console';
import { fmt } from '@/components/features/campaigns/common';
import { VALIDATION_PERMISSIONS as P, validationApi as api } from '@/lib/api/validation';
import { Drawer, Field, Json, Pager, PreList, ReasonAction, St, Table, btn, errMsg, inputCls } from './ui';

type Perm = { has: (p: string) => boolean; loading: boolean };
const RESULT_STATUS = ['VALIDATED', 'NOT_REPRODUCED', 'INCONCLUSIVE', 'PRECONDITION_FAILED', 'BLOCKED_BY_POLICY', 'EXECUTION_FAILED', 'CANCELLED'];

export function ResultsTab({ ws }: { ws: string }) {
  const [status, setStatus] = useState(''); const [module_id, setModule] = useState(''); const [offset, setOffset] = useState(0); const [open, setOpen] = useState<string | null>(null);
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['vm', ws, 'results', status, module_id, offset], queryFn: () => api.results(ws, { status: status || undefined, module_id: module_id || undefined, limit: 25, offset }) });
  return (
    <>
      <Panel title="Validation results" subtitle="Each result keeps the raw observations separate from the conclusion. A version match is INCONCLUSIVE / potentially vulnerable, never VALIDATED. Results are append-only.">
        <div className="mb-3 flex flex-wrap gap-2">
          <select aria-label="Result status" value={status} onChange={(e) => { setStatus(e.target.value); setOffset(0); }} className={inputCls}><option value="">All outcomes</option>{RESULT_STATUS.map((s) => <option key={s}>{s}</option>)}</select>
          <input aria-label="Module filter" placeholder="module id" value={module_id} onChange={(e) => { setModule(e.target.value); setOffset(0); }} className={inputCls} />
        </div>
        {isLoading ? <LoadingSpinner /> : error || !data ? <ErrorBox error={error} onRetry={() => refetch()} /> : data.items.length === 0 ? <Empty>No validation has run yet. Approve a plan and execute it to produce results.</Empty> : (
          <><Table head={['When', 'Module', 'Asset', 'Outcome', 'Level', 'Confidence', 'Summary']}>{data.items.map((r) => <tr key={r.result_id} className="cursor-pointer" onClick={() => setOpen(r.result_id)}>
            <td className="text-xs">{fmt(r.ended_at)}</td><td><button type="button" className="underline" onClick={() => setOpen(r.result_id)}>{r.module_id} {r.module_version}</button></td><td className="text-xs">{r.asset_id}</td><td><St v={r.status} /></td><td><St v={r.verification_level} /></td><td className="text-xs">{r.confidence}</td><td className="max-w-md truncate text-xs">{r.summary}</td></tr>)}</Table>
            <Pager total={data.total} limit={data.limit} offset={data.offset} onChange={setOffset} /></>
        )}
      </Panel>
      <PathPanel ws={ws} />
      {open && <ResultDrawer ws={ws} id={open} onClose={() => setOpen(null)} />}
    </>
  );
}

function ResultDrawer({ ws, id, onClose }: { ws: string; id: string; onClose: () => void }) {
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['vm', ws, 'result', id], queryFn: () => api.result(ws, id) });
  const ev = useQuery({ queryKey: ['vm', ws, 'evidence', id], queryFn: () => api.resultEvidence(ws, id), enabled: !!data?.evidence_artifact_id });
  return (
    <Drawer title="Validation result" onClose={onClose}>
      {isLoading ? <LoadingSpinner /> : error || !data ? <ErrorBox error={error} onRetry={() => refetch()} /> : (
        <div className="space-y-3 text-sm">
          <p><St v={data.status} /> <St v={data.verification_level} /> confidence {data.confidence}</p>
          <p>{data.summary}</p>
          <p className="text-xs text-text-secondary">{data.module_id} {data.module_version} · asset {data.asset_id}{data.finding_id ? ` · finding ${data.finding_id}` : ''} · by {data.executed_by} · {fmt(data.started_at)} → {fmt(data.ended_at)} · cleanup {data.cleanup_status} · correlation {data.correlation_id}</p>
          {data.error && <p className="text-xs text-red-700 dark:text-red-300">Error: {data.error}</p>}
          <h4 className="font-medium">Observations (as recorded)</h4>
          {(data.observations ?? []).length ? <Table head={['Kind', 'Name', 'Value', 'Expected']}>{data.observations!.map((o, i) => <tr key={i}><td className="text-xs">{o.kind}</td><td>{o.name}</td><td className="text-xs">{JSON.stringify(o.value)}</td><td className="text-xs">{o.expected === undefined || o.expected === null ? '-' : JSON.stringify(o.expected)}</td></tr>)}</Table> : <Empty>No observations were recorded (the run did not reach the adapter).</Empty>}
          <h4 className="font-medium">Prerequisites at execution time</h4><PreList a={data.preconditions} />
          <h4 className="font-medium">Evidence</h4>
          {!data.evidence_artifact_id ? <Empty>No evidence artifact was stored for this result.</Empty> : ev.isLoading ? <LoadingSpinner /> : ev.error ? <ErrorBox error={ev.error} onRetry={() => ev.refetch()} /> : <Json v={ev.data} />}
        </div>
      )}
    </Drawer>
  );
}

function PathPanel({ ws }: { ws: string }) {
  const [analysis, setAnalysis] = useState(''); const [path, setPath] = useState('');
  const m = useMutation({ mutationFn: () => api.pathValidation(ws, analysis.trim(), path.trim()) });
  return (
    <Panel title="Attack path validation coverage" subtitle="Which steps of a stored attack path have a validation result. Validating a step's prerequisite never proves the path.">
      <form className="flex flex-wrap items-end gap-3" onSubmit={(e) => { e.preventDefault(); m.mutate(); }}>
        <Field label="Analysis id"><input aria-label="Analysis id" value={analysis} onChange={(e) => setAnalysis(e.target.value)} className={`${inputCls} w-72`} /></Field>
        <Field label="Path id"><input aria-label="Path id" value={path} onChange={(e) => setPath(e.target.value)} className={`${inputCls} w-72`} /></Field>
        <button type="submit" className={btn} disabled={!analysis.trim() || !path.trim() || m.isPending}>Show coverage</button>
      </form>
      {m.error && <p role="alert" className="mt-2 text-sm text-red-700 dark:text-red-300">{errMsg(m.error)}</p>}
      {m.data && <div className="mt-3"><Table head={['Step', 'Label', 'Validation', 'Attempts']}>{m.data.steps.map((s) => <tr key={s.step}><td>{s.step}</td><td>{s.label}</td><td><St v={s.validation} /></td><td>{s.attempts}</td></tr>)}</Table>
        <p className="mt-2 text-xs text-text-secondary">Chain proven end to end: {m.data.chain_proven ? 'yes' : 'no'}. {m.data.note}</p></div>}
    </Panel>
  );
}

export function AuditTab({ ws, perm }: { ws: string; perm: Perm }) {
  const [offset, setOffset] = useState(0); const [type, setType] = useState(''); const [res, setRes] = useState('');
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['vm', ws, 'audit', offset, type, res], queryFn: () => api.audit(ws, { limit: 50, offset, event_type: type || undefined, result: res || undefined }), retry: false });
  const chk = useMutation({ mutationFn: () => api.verifyAudit(ws) });
  return (
    <Panel title="Validation audit trail" subtitle="Hash-chained, append-only events for module, review, plan and result actions."
      aside={<button type="button" className={btn} disabled={!perm.has('audits:read') || chk.isPending} title={perm.has('audits:read') ? undefined : 'Needs platform admin or audit rights'} onClick={() => chk.mutate()}>Verify chain</button>}>
      {chk.data && <p role="status" className="mb-2 text-sm">{chk.data.ok ? `Chain intact: ${chk.data.checked} events verified.` : <span className="text-red-700 dark:text-red-300">Chain broken at #{chk.data.first_bad_seq}: {chk.data.reason}</span>}</p>}
      {chk.error && <p role="alert" className="mb-2 text-sm text-red-700 dark:text-red-300">{errMsg(chk.error)}</p>}
      <div className="mb-3 flex gap-2"><input aria-label="Event type prefix" placeholder="event type (e.g. module.)" value={type} onChange={(e) => { setType(e.target.value); setOffset(0); }} className={inputCls} />
        <select aria-label="Audit result" value={res} onChange={(e) => { setRes(e.target.value); setOffset(0); }} className={inputCls}><option value="">All results</option><option>success</option><option>failure</option><option>denied</option></select></div>
      {isLoading ? <LoadingSpinner /> : error || !data ? <ErrorBox error={error} onRetry={() => refetch()} /> : data.items.length === 0 ? <Empty>No audit events.</Empty> : (
        <><Table head={['#', 'Time', 'Event', 'Actor', 'Resource', 'Result']}>{data.items.map((e) => <tr key={e.seq}><td>{e.seq}</td><td className="text-xs">{fmt(e.occurred_at)}</td><td>{e.event_type}</td><td className="text-xs">{e.actor}</td><td className="text-xs">{e.resource_kind ?? '-'} {(e.resource_id ?? '').slice(0, 12)}</td><td><St v={e.result} /></td></tr>)}</Table>
          <Pager total={data.total} limit={data.limit} offset={data.offset} onChange={setOffset} /></>
      )}
      {!perm.loading && !perm.has('audits:read') && <p className="mt-2 text-xs text-text-secondary">The audit trail needs platform admin or audit rights; other roles are refused by the API.</p>}
    </Panel>
  );
}

export function PublishersTab({ ws, perm }: { ws: string; perm: Perm }) {
  const qc = useQueryClient(); const [name, setName] = useState(''); const [pem, setPem] = useState(''); const [msg, setMsg] = useState<string | null>(null);
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['vm', ws, 'publishers'], queryFn: () => api.publishers(ws) });
  const add = useMutation({ mutationFn: () => api.addPublisher(ws, { name: name.trim(), public_key_pem: pem.trim() }), onSuccess: () => { setName(''); setPem(''); setMsg(null); refetch(); }, onError: (e) => setMsg(errMsg(e)) });
  const revoke = (id: string, reason: string) => api.revokePublisher(ws, id, reason).then(() => { qc.invalidateQueries({ queryKey: ['vm', ws] }); refetch(); }).catch((e) => setMsg(errMsg(e)));
  const admin = perm.has(P.review);
  return (
    <Panel title="Trusted publishers" subtitle="Only modules signed by one of these Ed25519 keys can be registered. Revoking a publisher immediately blocks every module version it signed.">
      {isLoading ? <LoadingSpinner /> : error || !data ? <ErrorBox error={error} onRetry={() => refetch()} /> : data.items.length === 0 ? <Empty>No trusted publishers. Add a publisher public key before registering modules.</Empty> : (
        <Table head={['Publisher', 'Key fingerprint', 'Status', 'Added by', 'Added', '']}>{data.items.map((p) => <tr key={p.publisher_id}><td>{p.name}</td><td className="font-mono text-xs">{p.key_fingerprint.slice(0, 24)}</td><td><St v={p.status} /></td><td className="text-xs">{p.added_by}</td><td className="text-xs">{fmt(p.added_at)}</td>
          <td>{admin && p.status === 'trusted' && <ReasonAction label="Revoke" onSubmit={(r) => revoke(p.publisher_id, r)} hint="reason; blocks all of its modules" />}</td></tr>)}</Table>
      )}
      {admin ? (
        <form className="mt-4 grid gap-2" onSubmit={(e) => { e.preventDefault(); add.mutate(); }}>
          <h4 className="font-medium">Add publisher</h4>
          <Field label="Name"><input aria-label="Publisher name" value={name} onChange={(e) => setName(e.target.value)} className={`${inputCls} w-72`} maxLength={100} /></Field>
          <Field label="Ed25519 public key (PEM)"><textarea aria-label="Public key" rows={4} value={pem} onChange={(e) => setPem(e.target.value)} className={`${inputCls} font-mono text-xs`} /></Field>
          <div><button type="submit" className={btn} disabled={!name.trim() || pem.trim().length < 50 || add.isPending}>Add trusted publisher</button></div>
        </form>
      ) : <p className="mt-3 text-xs text-text-secondary">Managing publishers needs {P.review}.</p>}
      {msg && <p role="alert" className="mt-2 text-sm text-red-700 dark:text-red-300">{msg}</p>}
    </Panel>
  );
}
