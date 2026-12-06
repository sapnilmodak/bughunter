'use client';

import { useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Plus, Trash2 } from 'lucide-react';
import { CREDENTIAL_TYPES, SEVERITIES, leakedCredentialsApi, type SubmissionResult } from '@/lib/api/leakedCredentials';
import { errorText } from '@/lib/admin/areaLogic';
import { Banner, Btn, Drawer, Field } from '@/components/admin/AdminKit';

interface Row {
  key: number;
  type: string;
  identifier: string;
  secret: string;
}

const emptyRow = (key: number): Row => ({ key, type: 'password', identifier: '', secret: '' });

/** Mounted only while open, so typed secrets are discarded on close. */
export function SubmitDrawer({ ws, onClose }: { ws: string; onClose: () => void }) {
  const queryClient = useQueryClient();
  const [source, setSource] = useState('');
  const [sourceUrl, setSourceUrl] = useState('');
  const [service, setService] = useState('');
  const [severity, setSeverity] = useState('high');
  const [retention, setRetention] = useState('90');
  const [rows, setRows] = useState<Row[]>([emptyRow(0)]);
  const [result, setResult] = useState<SubmissionResult | null>(null);
  const [failure, setFailure] = useState('');

  const submit = useMutation({
    mutationFn: () =>
      leakedCredentialsApi.submit(ws, {
        source: source.trim(),
        source_url: sourceUrl.trim() || undefined,
        service: service.trim() || undefined,
        severity,
        retention_days: Number(retention),
        credentials: rows.map((r) => ({ type: r.type, identifier: r.identifier.trim() || undefined, secret: r.secret })),
      }),
    gcTime: 0,
    onSuccess: (res) => {
      setRows([emptyRow(0)]);
      setResult(res);
      queryClient.invalidateQueries({ queryKey: ['leaked-credentials', ws] });
    },
    onError: (e) => setFailure(errorText(e, 'The submission failed')),
  });

  const days = Number(retention);
  const valid =
    source.trim() !== '' && Number.isInteger(days) && days >= 1 && days <= 730 && rows.every((r) => r.secret.trim().length >= 4);
  const update = (key: number, patch: Partial<Row>) => setRows((all) => all.map((r) => (r.key === key ? { ...r, ...patch } : r)));

  return (
    <Drawer
      open
      onClose={onClose}
      width={640}
      title="Record leaked credentials"
      subtitle="Evidence only. Credentials are never validated or used."
      footer={
        <>
          <Btn onClick={onClose}>{result ? 'Close' : 'Cancel'}</Btn>
          {!result && (
            <Btn type="submit" form="leaked-credential-form" tone="primary" disabled={!valid} loading={submit.isPending}>
              Redact and record
            </Btn>
          )}
        </>
      }
    >
      {result ? (
        <>
          <Banner tone="green">
            {result.created} new incident(s), {result.duplicates} repeat sighting(s) of existing incidents. Raw values were not stored.
          </Banner>
          <ul>
            {result.results.map((r, i) => (
              <li key={`${r.incident_id}-${i}`} className="font-code">
                {r.masked_identifier || '(no account)'} {r.masked_secret} - {r.duplicate ? `already recorded (${r.status})` : 'recorded'}
              </li>
            ))}
          </ul>
          <Btn onClick={() => setResult(null)}>Record more</Btn>
        </>
      ) : (
        <form
          id="leaked-credential-form"
          autoComplete="off"
          onSubmit={(e) => {
            e.preventDefault();
            if (!valid || submit.isPending) return;
            setFailure('');
            submit.mutate();
          }}
        >
          <Banner tone="amber">
            Do not sign in with, test or call any service using these values. Paste secrets only into the Secret fields.
          </Banner>
          <Field label="Source" required hint="Where it was found, for example a public repository or paste site.">
            <input value={source} maxLength={500} onChange={(e) => setSource(e.target.value)} />
          </Field>
          <Field label="Source link" hint="http(s) only. Query strings and URL credentials are discarded.">
            <input type="url" value={sourceUrl} maxLength={2000} onChange={(e) => setSourceUrl(e.target.value)} />
          </Field>
          <Field label="Affected service">
            <input value={service} maxLength={300} onChange={(e) => setService(e.target.value)} />
          </Field>
          <Field label="Severity">
            <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
              {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </Field>
          <Field label="Keep for (days)" hint="1 to 730. Expired records are deleted the next time the register is accessed.">
            <input type="number" min={1} max={730} value={retention} onChange={(e) => setRetention(e.target.value)} />
          </Field>
          {rows.map((row, i) => (
            <fieldset key={row.key} style={{ marginBottom: 12 }}>
              <legend>Credential {i + 1}</legend>
              <Field label="Type">
                <select value={row.type} onChange={(e) => update(row.key, { type: e.target.value, secret: '' })}>
                  {CREDENTIAL_TYPES.map((t) => <option key={t} value={t}>{t.replace(/_/g, ' ')}</option>)}
                </select>
              </Field>
              <Field label="Account or identifier" hint="Optional. Stored masked.">
                <input value={row.identifier} maxLength={320} autoComplete="off" onChange={(e) => update(row.key, { identifier: e.target.value })} />
              </Field>
              <Field label="Secret" required hint="At least 4 characters.">
                {row.type === 'private_key' ? (
                  <textarea className="font-code" rows={5} maxLength={16384} spellCheck={false} autoComplete="off" value={row.secret} onChange={(e) => update(row.key, { secret: e.target.value })} />
                ) : (
                  <input type="password" maxLength={16384} autoComplete="new-password" value={row.secret} onChange={(e) => update(row.key, { secret: e.target.value })} />
                )}
              </Field>
              {rows.length > 1 && (
                <Btn icon={Trash2} onClick={() => setRows((all) => all.filter((r) => r.key !== row.key))}>Remove credential {i + 1}</Btn>
              )}
            </fieldset>
          ))}
          <Btn icon={Plus} disabled={rows.length >= 50} onClick={() => setRows((all) => [...all, emptyRow(all[all.length - 1].key + 1)])}>
            Add another credential
          </Btn>
        </form>
      )}
      {failure && !result && <Banner tone="red">{failure}</Banner>}
    </Drawer>
  );
}
