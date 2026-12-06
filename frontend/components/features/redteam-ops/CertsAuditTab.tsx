'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Empty, ErrorBox } from '@/components/features/platform-audit/shared';
import { Panel, StatTile } from '@/components/console';
import { OPS_PERMISSIONS as P, opsApi } from '@/lib/api/redteam-ops';
import { useUIStore } from '@/lib/store/uiStore';
import { ChainBadge, Need, Section, fmt } from '@/components/features/campaigns/common';
import { Field, Pager, ReasonAction, RevocationResult, St, Table, btn, errMsg, inputCls } from './ui';

type Perm = { has: (p: string) => boolean };

export function CertificatesTab({ ws, perm }: { ws: string; perm: Perm }) {
  const qc = useQueryClient(); const toast = useUIStore((s) => s.addToast);
  const [state, setState] = useState(''); const [offset, setOffset] = useState(0); const [rev, setRev] = useState<any>(null);
  const ov = useQuery({ queryKey: ['ro', ws, 'cert-overview'], queryFn: () => opsApi.certificateOverview(ws), refetchInterval: 60000 });
  const list = useQuery({ queryKey: ['ro', ws, 'certs', state, offset], queryFn: () => opsApi.certificates(ws, { state: state || undefined, limit: 15, offset }) });
  const [pem, setPem] = useState(''); const [purpose, setPurpose] = useState('controller'); const [keyRef, setKeyRef] = useState('');
  const [anchorName, setAnchorName] = useState(''); const [anchorPem, setAnchorPem] = useState('');
  const anchors = useQuery({ queryKey: ['ro', ws, 'trust-anchors'], queryFn: () => opsApi.trustAnchors(ws) });
  const inv = () => qc.invalidateQueries({ queryKey: ['ro', ws] });
  const reg = useMutation({ mutationFn: () => opsApi.registerCertificate(ws, { purpose, pem, key_reference: keyRef || undefined }), onSuccess: () => { toast('Certificate registered', 'success'); setPem(''); setKeyRef(''); inv(); }, onError: (e) => toast(errMsg(e), 'error') });
  const revoke = useMutation({ mutationFn: ({ serial, reason }: { serial: string; reason: string }) => opsApi.revokeCertificate(ws, serial, reason), onSuccess: (r) => { setRev(r); inv(); }, onError: (e) => toast(errMsg(e), 'error') });
  const addAnchor = useMutation({ mutationFn: () => opsApi.addTrustAnchor(ws, anchorName, anchorPem), onSuccess: () => { toast('Trust anchor added', 'success'); setAnchorPem(''); setAnchorName(''); inv(); }, onError: (e) => toast(errMsg(e), 'error') });
  const rmAnchor = useMutation({ mutationFn: (id: string) => opsApi.removeTrustAnchor(ws, id), onSuccess: inv, onError: (e) => toast(errMsg(e), 'error') });
  const admin = perm.has(P.admin); const s = ov.data?.summary ?? {};
  return (
    <>
      {ov.data?.agent_ca_provisioned === false && (
        <Panel title="Platform Agent CA not provisioned" tone="amber">
          <p className="text-sm">
            No agent client certificate can be issued or trusted until an administrator provisions the Agent CA key
            and certificate on the API host (<code className="font-mono text-xs">AGENT_CA_DIR</code>, by default
            <code className="font-mono text-xs"> storage/keys/agent_ca_{'{'}key,cert{'}'}.pem</code>). This is a
            one-time operator action, deliberately not done automatically in production.
          </p>
        </Panel>
      )}
      <div className="grid gap-3 sm:grid-cols-4"><StatTile label="Valid" value={s.valid ?? 0} tone="green" /><StatTile label="Expiring ≤ 14 days" value={s.expiring ?? 0} tone="amber" /><StatTile label="Expired" value={s.expired ?? 0} tone="red" /><StatTile label="Revoked" value={s.revoked ?? 0} tone="red" /></div>
      {ov.data?.warnings?.length ? <Panel title="Expiration warnings" tone="amber"><ul className="text-sm">{ov.data.warnings.map((c) => <li key={c.cert_id}><St v={c.state} /> {c.subject} ({c.purpose}) · {c.days_remaining} days · ends {fmt(c.not_after)}</li>)}</ul></Panel> : null}
      <Panel title="Certificate inventory" subtitle="Public certificates only. Private keys are never accepted or stored; a key_reference is an opaque pointer into your secret store.">
        <select aria-label="Filter certificate state" className={`${inputCls} mb-3 text-sm`} value={state} onChange={(e) => { setState(e.target.value); setOffset(0); }}><option value="">all</option>{['valid', 'expiring', 'expired', 'revoked', 'superseded'].map((x) => <option key={x}>{x}</option>)}</select>
        {rev && <RevocationResult r={rev} />}
        {list.isLoading ? <LoadingSpinner /> : list.error ? <ErrorBox error={list.error} onRetry={() => list.refetch()} /> : !list.data?.items.length ? <Empty>No certificates.</Empty> : (
          <>
            <Table head={['Subject', 'Purpose', 'State', 'Valid until', 'Days', 'Bound to', 'Serial', '']}>
              {list.data.items.map((c) => <tr key={c.cert_id}><td>{c.subject}</td><td>{c.purpose}</td><td><St v={c.state} /></td><td className="text-xs">{fmt(c.not_after)}</td><td>{c.days_remaining}</td><td className="text-xs">{c.bound_to_kind ? `${c.bound_to_kind}: ${(c.bound_to_id ?? '').slice(0, 8)}…` : '-'}</td><td className="font-mono text-xs">{c.serial.slice(0, 10)}…</td>
                <td>{c.state !== 'revoked' && c.purpose === 'agent_client' && <ReasonAction label="Revoke" disabled={!admin} onSubmit={(reason) => revoke.mutate({ serial: c.serial, reason })} />}</td></tr>)}
            </Table>
            <Pager total={list.data.total} limit={15} offset={offset} onChange={setOffset} />
          </>
        )}
      </Panel>
      <Panel title="Register a server certificate">
        {!admin && <Need perm={P.admin} />}
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Purpose"><select aria-label="Certificate purpose" className={inputCls} value={purpose} onChange={(e) => setPurpose(e.target.value)}>{['controller', 'endpoint', 'other'].map((x) => <option key={x}>{x}</option>)}</select></Field>
          <Field label="Key reference (optional)"><input aria-label="Key reference" placeholder="vault:secret/anaveshak/ctl-1" className={inputCls} value={keyRef} onChange={(e) => setKeyRef(e.target.value)} /></Field>
        </div>
        <Field label="Certificate PEM (public)"><textarea aria-label="Certificate PEM" rows={5} className={`${inputCls} font-mono text-xs`} value={pem} onChange={(e) => setPem(e.target.value)} /></Field>
        <button type="button" className={`${btn} mt-2`} disabled={!admin || pem.trim().length < 50 || reg.isPending} onClick={() => reg.mutate()}>Register certificate</button>
      </Panel>
      <ChainValidator ws={ws} />
      <Panel title="Trust anchors" subtitle="The platform agent CA is always trusted for agent client certificates. Additional roots must be self-signed CA certificates.">
        {anchors.isLoading ? <LoadingSpinner /> : anchors.error ? <ErrorBox error={new Error(errMsg(anchors.error))} onRetry={() => anchors.refetch()} /> : (
          <Table head={['Name', 'Source', 'Subject', 'Fingerprint', 'Valid until', 'Added', '']}>
            {(anchors.data?.items ?? []).map((a) => <tr key={a.anchor_id}><td>{a.name}</td><td>{a.source}</td><td className="text-xs">{a.subject ?? '-'}</td><td className="font-mono text-xs"><details><summary>{a.fingerprint.slice(0, 16)}…</summary><span className="break-all">{a.fingerprint}</span></details></td><td className="text-xs">{fmt(a.not_after)}</td><td className="text-xs">{a.added_by ? `${a.added_by} · ${fmt(a.added_at)}` : '-'}</td>
              <td>{a.source === 'registered' && <button type="button" className="text-red-300 underline disabled:opacity-40" disabled={!admin || rmAnchor.isPending} onClick={() => { if (window.confirm(`Remove trust anchor ${a.name}? Certificates signed by it will no longer validate.`)) rmAnchor.mutate(a.anchor_id); }}>Remove</button>}</td></tr>)}
          </Table>
        )}
        <Section>Add a trust anchor</Section>
        <div className="flex flex-col gap-2"><input aria-label="Anchor name" placeholder="name" className={`${inputCls} w-64`} value={anchorName} onChange={(e) => setAnchorName(e.target.value)} /><textarea aria-label="Anchor PEM" rows={4} className={`${inputCls} font-mono text-xs`} value={anchorPem} onChange={(e) => setAnchorPem(e.target.value)} />
          <div><button type="button" className={btn} disabled={!admin || !anchorName.trim() || anchorPem.trim().length < 50 || addAnchor.isPending} onClick={() => addAnchor.mutate()}>Add trust anchor</button></div></div>
      </Panel>
    </>
  );
}

/** Paste a public certificate and check it against the platform trust anchors, validity window, key usage and the revocation inventory. Read-only: nothing is stored. */
function ChainValidator({ ws }: { ws: string }) {
  const toast = useUIStore((s) => s.addToast);
  const [pem, setPem] = useState(''); const [purpose, setPurpose] = useState<'client' | 'server'>('client');
  const run = useMutation({ mutationFn: () => opsApi.validateChain(ws, pem.trim(), purpose), onError: (e) => toast(errMsg(e), 'error') });
  const r = run.data;
  const looksPem = /-----BEGIN CERTIFICATE-----/.test(pem) && pem.trim().length >= 50;
  return (
    <Panel title="Validate a certificate chain" subtitle="Paste a public certificate (PEM) to check it before trusting or registering it. Checks the validity window, that a trust anchor signed it directly (one level, no intermediates), clientAuth usage for client certificates, and revocation. Nothing is stored; never paste a private key.">
      <div className="grid gap-3 sm:grid-cols-[200px_1fr]">
        <Field label="Expected use"><select aria-label="Certificate use" className={inputCls} value={purpose} onChange={(e) => { setPurpose(e.target.value as 'client' | 'server'); run.reset(); }}><option value="client">Client (agent) certificate</option><option value="server">Server certificate</option></select></Field>
        <Field label="Certificate PEM (public)"><textarea aria-label="Certificate to validate" rows={5} placeholder="-----BEGIN CERTIFICATE-----" className={`${inputCls} font-mono text-xs`} value={pem} onChange={(e) => { setPem(e.target.value); run.reset(); }} maxLength={20000} /></Field>
      </div>
      {/PRIVATE KEY/.test(pem) && <p role="alert" className="mt-2 text-xs text-red-300">This looks like a private key. Remove it: only the public certificate is needed.</p>}
      <button type="button" className={`${btn} mt-2`} disabled={!looksPem || /PRIVATE KEY/.test(pem) || run.isPending} onClick={() => run.mutate()}>{run.isPending ? 'Validating...' : 'Validate'}</button>
      {r && (
        <div className="mt-3 rounded border border-veil/15 p-3 text-sm" role="status">
          <div className="flex flex-wrap items-center gap-2"><span className={`rounded-full border px-2 py-0.5 text-xs ${r.valid ? 'border-emerald-400/40 text-emerald-300' : 'border-red-400/40 text-red-300'}`}>{r.valid ? 'valid' : 'not valid'}</span>
            {r.issuer && <span className="text-xs text-text-secondary">issued by trust anchor <b>{r.issuer}</b></span>}</div>
          <p className="mt-2 break-all font-mono text-xs text-text-secondary">sha256 {r.fingerprint}</p>
          {r.problems.length > 0 && <ul className="mt-2 list-disc pl-5 text-xs text-red-300">{r.problems.map((p) => <li key={p}>{p}</li>)}</ul>}
          <p className="mt-2 text-xs text-text-secondary">Minimum transport: {r.min_tls}</p>
        </div>)}
    </Panel>
  );
}

export function AuditTab({ ws, perm }: { ws: string; perm: Perm }) {
  const canVerify = perm.has('audits:read');                        // the server verifies the whole workspace chain only for admins and auditors
  const [f, setF] = useState({ q: '', event_type: '', result: '', resource_kind: '', actor: '' }); const [offset, setOffset] = useState(0);
  const [check, setCheck] = useState<any>(null); const toast = useUIStore((s) => s.addToast);
  const params = { q: f.q || undefined, event_type: f.event_type || undefined, result: f.result || undefined, resource_kind: f.resource_kind || undefined, actor: f.actor || undefined, limit: 25, offset };
  const list = useQuery({ queryKey: ['ro', ws, 'audit', f, offset], queryFn: () => opsApi.audit(ws, params), refetchInterval: 20000 });
  const verify = useMutation({ mutationFn: () => opsApi.verifyAudit(ws), onSuccess: setCheck, onError: (e) => toast(errMsg(e), 'error') });
  const exp = useMutation({
    mutationFn: () => opsApi.exportAudit(ws, { event_type: f.event_type || undefined }),
    onSuccess: (r) => { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([JSON.stringify(r.content, null, 2)], { type: 'application/json' })); a.download = 'operations-audit.json'; a.click(); URL.revokeObjectURL(a.href); },
    onError: (e) => toast(errMsg(e), 'error'),
  });
  const set = (k: keyof typeof f) => (v: string) => { setF({ ...f, [k]: v }); setOffset(0); };
  return (
    <Panel title="Operations audit trail" aside={<span>{list.data?.total ?? 0} events</span>} subtitle="Every state change and every refusal is a hash-chained, append-only event with the acting identity and a correlation id.">
      <div className="mb-3 flex flex-wrap items-center gap-2 text-sm">
        <input aria-label="Search audit" placeholder="Search" className={`${inputCls} w-52`} value={f.q} onChange={(e) => set('q')(e.target.value)} />
        <input aria-label="Event type prefix" placeholder="event type (e.g. revocation.)" className={`${inputCls} w-56`} value={f.event_type} onChange={(e) => set('event_type')(e.target.value)} />
        <input aria-label="Actor" placeholder="actor" className={`${inputCls} w-40`} value={f.actor} onChange={(e) => set('actor')(e.target.value)} />
        <select aria-label="Resource kind" className={inputCls} value={f.resource_kind} onChange={(e) => set('resource_kind')(e.target.value)}><option value="">any resource</option>{['controller', 'endpoint', 'enrollment', 'agent', 'session', 'certificate', 'trust_anchor'].map((x) => <option key={x}>{x}</option>)}</select>
        <select aria-label="Result" className={inputCls} value={f.result} onChange={(e) => set('result')(e.target.value)}><option value="">any result</option>{['success', 'failure', 'denied'].map((x) => <option key={x}>{x}</option>)}</select>
        <button type="button" className={btn} onClick={() => verify.mutate()} disabled={!canVerify || verify.isPending} title={canVerify ? undefined : 'Needs platform admin or audit rights'}>Verify hash chain</button>
        <button type="button" className={btn} onClick={() => exp.mutate()} disabled={exp.isPending}>Export JSON</button>
        {check && <ChainBadge check={check} label="Operations chain" />}
      </div>
      {list.isLoading ? <LoadingSpinner /> : list.error ? <ErrorBox error={list.error} onRetry={() => list.refetch()} /> : !list.data?.items.length ? <Empty>No events match.</Empty> : (
        <>
          <Table head={['#', 'Time', 'Event', 'Actor', 'Resource', 'Result', 'Correlation']}>
            {list.data.items.map((e) => (
              <tr key={e.seq}><td>{e.seq}</td><td className="text-xs">{fmt(e.occurred_at)}</td><td>{e.event_type}<details className="text-xs"><summary className="cursor-pointer text-text-secondary">payload</summary><pre className="max-w-md overflow-auto">{JSON.stringify(e.payload, null, 1)}</pre></details></td>
                <td className="text-xs">{e.actor}</td><td className="text-xs">{e.resource_kind ?? '-'} <span className="font-mono">{(e.resource_id ?? '').slice(0, 8)}</span></td><td><St v={e.result} /></td><td className="font-mono text-xs">{e.correlation_id.slice(0, 8)}…</td></tr>
            ))}
          </Table>
          <Pager total={list.data.total} limit={25} offset={offset} onChange={setOffset} />
        </>
      )}
    </Panel>
  );
}
