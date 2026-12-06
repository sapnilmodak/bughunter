'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Empty, ErrorBox } from '@/components/features/platform-audit/shared';
import { Panel } from '@/components/console';
import { fmt } from '@/components/features/campaigns/common';
import { FLEET_PERMISSIONS as P, Capability, fleetApi as api } from '@/lib/api/agent-fleet';
import { Drawer, Field, Json, Perm, ReasonAction, St, Table, btn, errMsg, inputCls, isAdmin, short } from './ui';

/** The capability registry: what an agent could ever be asked to do. Each capability is a signed manifest for behaviour the agent software already implements; none accepts a command, script or path. */
export function CapabilitiesTab({ ws, perm }: { ws: string; perm: Perm }) {
  const qc = useQueryClient();
  const [status, setStatus] = useState(''); const [open, setOpen] = useState<Capability | null>(null); const [msg, setMsg] = useState<string | null>(null);
  const [pname, setPname] = useState(''); const [ppurpose, setPpurpose] = useState<'capability' | 'release'>('capability'); const [ppem, setPpem] = useState('');
  const [manifest, setManifest] = useState(''); const [sig, setSig] = useState(''); const [pub, setPub] = useState('');
  const caps = useQuery({ queryKey: ['af', ws, 'capabilities', status], queryFn: () => api.capabilities(ws, { status: status || undefined }) });
  const pubs = useQuery({ queryKey: ['af', ws, 'publishers'], queryFn: () => api.publishers(ws) });
  const done = () => { setMsg(null); qc.invalidateQueries({ queryKey: ['af', ws] }); };
  const addPub = useMutation({ mutationFn: () => api.addPublisher(ws, { name: pname.trim(), purpose: ppurpose, public_key_pem: ppem.trim() }), onSuccess: () => { done(); setPname(''); setPpem(''); }, onError: (e) => setMsg(errMsg(e)) });
  const revPub = useMutation({ mutationFn: ({ id, reason }: { id: string; reason: string }) => api.revokePublisher(ws, id, reason), onSuccess: done, onError: (e) => setMsg(errMsg(e)) });
  const reg = useMutation({
    mutationFn: () => { let m: Record<string, any>; try { m = JSON.parse(manifest); } catch { throw new Error('manifest is not valid JSON'); } return api.registerCapability(ws, { manifest: m, signature: sig.trim(), publisher: pub }); },
    onSuccess: () => { done(); setManifest(''); setSig(''); }, onError: (e) => setMsg(errMsg(e)),
  });
  const revCap = useMutation({ mutationFn: ({ c, reason }: { c: Capability; reason: string }) => api.revokeCapability(ws, { capability_id: c.capability_id, version: c.version, reason }), onSuccess: () => { done(); setOpen(null); }, onError: (e) => setMsg(errMsg(e)) });
  const admin = isAdmin(perm);
  const capPubs = (pubs.data?.items ?? []).filter((p) => p.purpose === 'capability' && p.status === 'trusted');
  return (
    <>
      <Panel title="Capability registry" aside={<select aria-label="Filter capability status" value={status} onChange={(e) => setStatus(e.target.value)} className={inputCls}><option value="">All</option><option value="active">active</option><option value="revoked">revoked</option></select>}
        subtitle="Only these can appear in a policy. The agent software implements a fixed catalog; the registry can authorize or revoke a capability but can never add behaviour.">
        {msg && <p role="alert" className="mb-2 text-sm text-red-700 dark:text-red-300">{msg}</p>}
        {caps.isLoading ? <LoadingSpinner /> : caps.error || !caps.data ? <ErrorBox error={caps.error} onRetry={() => caps.refetch()} /> : caps.data.items.length === 0 ? <Empty>Nothing registered. The agent implements: {caps.data?.catalog?.join(', ')}.</Empty> : (
          <Table head={['Capability', 'Version', 'Category', 'Platforms', 'Limits', 'Status', 'Signature', '']}>
            {caps.data.items.map((c) => (
              <tr key={`${c.capability_id}@${c.version}`}><td><button type="button" className="underline" onClick={() => setOpen(c)}>{c.capability_id}</button><div className="text-xs text-text-secondary">{c.name}</div></td><td>{c.version}</td><td className="text-xs">{c.category.replace(/_/g, ' ')}</td><td className="text-xs">{c.platforms.join(', ')}</td>
                <td className="text-xs">{c.limits.timeout_seconds}s · {Math.round(c.limits.max_output_bytes / 1024)} KB</td><td><St v={c.status} /></td><td><St v={c.verification ? (c.verification.ok ? 'ok' : 'failed') : null} /></td><td><button type="button" className="text-xs underline" onClick={() => setOpen(c)}>Details</button></td></tr>
            ))}
          </Table>
        )}
      </Panel>
      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Trusted publishers" subtitle="Ed25519 public keys allowed to sign capability manifests or agent releases. Revoking a publisher revokes everything it signed.">
          {pubs.isLoading ? <LoadingSpinner /> : (pubs.data?.items.length ?? 0) === 0 ? <Empty>No trusted publishers.</Empty> : (
            <Table head={['Name', 'Purpose', 'Fingerprint', 'Status', '']}>
              {pubs.data!.items.map((p) => <tr key={p.publisher_id}><td>{p.name}</td><td className="text-xs">{p.purpose}</td><td className="font-mono text-xs">{short(p.key_fingerprint, 16)}</td><td><St v={p.status} /></td><td>{admin && p.status === 'trusted' && <ReasonAction label="Revoke" onSubmit={(reason) => revPub.mutate({ id: p.publisher_id, reason })} />}</td></tr>)}
            </Table>
          )}
          {admin ? (
            <form className="mt-3 grid gap-2" onSubmit={(e) => { e.preventDefault(); addPub.mutate(); }}>
              <div className="grid gap-2 sm:grid-cols-2"><Field label="Publisher name"><input aria-label="Publisher name" value={pname} onChange={(e) => setPname(e.target.value)} className={inputCls} /></Field>
                <Field label="Purpose"><select aria-label="Publisher purpose" value={ppurpose} onChange={(e) => setPpurpose(e.target.value as 'capability' | 'release')} className={inputCls}><option value="capability">capability signing</option><option value="release">release signing</option></select></Field></div>
              <Field label="Ed25519 public key (PEM)"><textarea aria-label="Publisher public key" rows={3} value={ppem} onChange={(e) => setPpem(e.target.value)} className={`${inputCls} font-mono text-xs`} /></Field>
              <div><button type="submit" className={btn} disabled={addPub.isPending || !pname.trim() || !ppem.trim()}>Trust this publisher</button></div>
            </form>
          ) : <p className="mt-2 text-xs text-text-secondary">Trusting a publisher needs {P.admin}.</p>}
        </Panel>
        <Panel title="Register a signed capability" subtitle="Paste the manifest JSON and the base64 Ed25519 signature over its canonical JSON (sorted keys, compact separators). Unsigned, mis-signed, widened or unknown manifests are refused and audited.">
          {admin ? (
            <form className="grid gap-2" onSubmit={(e) => { e.preventDefault(); reg.mutate(); }}>
              <Field label="Publisher"><select aria-label="Signing publisher" value={pub} onChange={(e) => setPub(e.target.value)} className={inputCls}><option value="">Select</option>{capPubs.map((p) => <option key={p.publisher_id} value={p.name}>{p.name}</option>)}</select></Field>
              <Field label="Manifest (JSON)"><textarea aria-label="Capability manifest" rows={6} value={manifest} onChange={(e) => setManifest(e.target.value)} className={`${inputCls} font-mono text-xs`} /></Field>
              <Field label="Signature (base64)"><input aria-label="Capability signature" value={sig} onChange={(e) => setSig(e.target.value)} className={`${inputCls} font-mono text-xs`} /></Field>
              <div><button type="submit" className={btn} disabled={reg.isPending || !pub || !manifest.trim() || !sig.trim()}>Register capability</button></div>
            </form>
          ) : <p className="text-xs text-text-secondary">Registering needs {P.admin}.</p>}
        </Panel>
      </div>
      {open && (
        <Drawer title={`${open.capability_id} @ ${open.version}`} onClose={() => setOpen(null)}>
          <div className="space-y-3 text-sm">
            <p>{open.description}</p>
            <p><St v={open.status} /> {open.verification && !open.verification.ok && <span className="text-xs text-red-700 dark:text-red-300">{open.verification.problems.join('; ')}</span>} registered {fmt(open.registered_at)} · manifest sha256 <span className="font-mono text-xs">{short(open.manifest_sha256, 16)}</span></p>
            <section><h4 className="font-medium">Input schema (the only parameters it accepts)</h4><Json v={open.input_schema} /></section>
            <section><h4 className="font-medium">Expected outputs</h4><p className="text-xs">{open.expected_outputs.join(', ')}</p></section>
            {open.revoke_reason && <p className="text-xs text-red-700 dark:text-red-300">Revoked: {open.revoke_reason}</p>}
            {admin && open.status === 'active' && <ReasonAction label="Revoke capability" onSubmit={(reason) => revCap.mutate({ c: open, reason })} />}
          </div>
        </Drawer>
      )}
    </>
  );
}
