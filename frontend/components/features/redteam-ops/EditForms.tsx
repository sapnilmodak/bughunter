'use client';

/** Configuration edits for controllers and endpoints. Only changed fields are sent, with the row version that was read. */
import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Controller, Endpoint, opsApi } from '@/lib/api/redteam-ops';
import { controllerPatch, endpointPatch, toLocalInput } from './patches';
import { Field, btn, inputCls } from './ui';

/** The reference is a registered certificate's id (or SHA-256 fingerprint): suggest the usable ones this user may see; pasting a value still works. */
function CertificateRef({ ws, label, value, onChange }: { ws: string; label: string; value: string; onChange: (v: string) => void }) {
  const certs = useQuery({ queryKey: ['ro', ws, 'cert-refs'], queryFn: () => opsApi.certificates(ws, { limit: 500 }) });
  const usable = (certs.data?.items ?? []).filter((c) => c.purpose !== 'agent_client' && ['valid', 'expiring'].includes(c.state));
  return (
    <Field label={label}>
      <input aria-label={label} list="ro-cert-refs" placeholder="registered certificate id or SHA-256 fingerprint" className={inputCls} value={value} onChange={(e) => onChange(e.target.value)} />
      <datalist id="ro-cert-refs">{usable.map((c) => <option key={c.cert_id} value={c.cert_id}>{c.subject} ({c.purpose}, {c.state})</option>)}</datalist>
    </Field>
  );
}

export function ControllerEdit({ ws, c, disabled, busy, onSave }: { ws: string; c: Controller; disabled?: boolean; busy?: boolean; onSave: (body: Record<string, unknown>) => void }) {
  const [f, setF] = useState(() => ({ controller_name: c.controller_name, version: c.version ?? '', endpoint_reference: c.endpoint_reference ?? '', certificate_reference: c.certificate_reference ?? '', config: JSON.stringify(c.config ?? {}, null, 2) }));
  const patch = controllerPatch(c, f);
  const text = (k: keyof typeof f, label: string) => <Field label={label}><input aria-label={label} className={inputCls} value={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.value })} /></Field>;
  return (
    <details className="mt-2">
      <summary className="cursor-pointer text-sm text-accent">Edit configuration</summary>
      <div className="mt-2 flex flex-col gap-2">
        {text('controller_name', 'Edit controller name')}
        {text('version', 'Edit version')}
        {c.controller_type === 'remote' && text('endpoint_reference', 'Edit endpoint reference (https)')}
        <CertificateRef ws={ws} label="Edit certificate reference" value={f.certificate_reference} onChange={(v) => setF({ ...f, certificate_reference: v })} />
        <Field label="Configuration (JSON object; sent only if changed)"><textarea aria-label="Controller configuration" rows={5} className={`${inputCls} font-mono text-xs`} value={f.config} onChange={(e) => setF({ ...f, config: e.target.value })} /></Field>
        {patch.error && <p role="alert" className="text-xs text-red-300">{patch.error}</p>}
        <button type="button" className={`${btn} self-start`} disabled={disabled || busy || !!patch.error || !patch.body} onClick={() => patch.body && onSave(patch.body)}>Save changes</button>
      </div>
    </details>
  );
}

export function EndpointEdit({ ws, e, disabled, busy, onSave }: { ws: string; e: Endpoint; disabled?: boolean; busy?: boolean; onSave: (body: Record<string, unknown>) => void }) {
  const [f, setF] = useState(() => ({ allowed_networks: e.allowed_networks.join(', '), enrollment_policy: JSON.stringify(e.enrollment_policy ?? {}, null, 2), connection_limit: String(e.connection_limit), certificate_reference: e.certificate_reference ?? '', expires_at: toLocalInput(e.expires_at) }));
  const patch = endpointPatch(e, f);
  const save = () => {
    if (!patch.body) return;
    const networks = patch.body.allowed_networks as string[] | undefined;
    if (networks && !networks.length && !window.confirm('Removing every allowed network lets any address use this endpoint. Continue?')) return;
    onSave(patch.body);
  };
  const input = (k: keyof typeof f, label: string, type = 'text') => <Field label={label}><input aria-label={label} type={type} className={inputCls} value={f[k]} onChange={(ev) => setF({ ...f, [k]: ev.target.value })} /></Field>;
  return (
    <details className="mt-2">
      <summary className="cursor-pointer text-sm text-accent">Edit admission rule</summary>
      <div className="mt-2 flex flex-col gap-2">
        {input('allowed_networks', 'Allowed networks (CIDR, comma separated; empty = any)')}
        {input('connection_limit', 'Connection limit (1-10000)', 'number')}
        <CertificateRef ws={ws} label="Certificate reference" value={f.certificate_reference} onChange={(v) => setF({ ...f, certificate_reference: v })} />
        {input('expires_at', 'Expires (empty = no expiry)', 'datetime-local')}
        <Field label="Enrollment policy (JSON object)"><textarea aria-label="Enrollment policy" rows={4} className={`${inputCls} font-mono text-xs`} value={f.enrollment_policy} onChange={(ev) => setF({ ...f, enrollment_policy: ev.target.value })} /></Field>
        {patch.error && <p role="alert" className="text-xs text-red-300">{patch.error}</p>}
        <button type="button" className={`${btn} self-start`} disabled={disabled || busy || !!patch.error || !patch.body} onClick={save}>Save changes</button>
      </div>
    </details>
  );
}
