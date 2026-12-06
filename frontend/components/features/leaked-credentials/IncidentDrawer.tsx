'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Download, FileText, Trash2 } from 'lucide-react';
import { NOTE_REQUIRED, leakedCredentialsApi, type IncidentDetail } from '@/lib/api/leakedCredentials';
import { errorText } from '@/lib/admin/areaLogic';
import { useUIStore } from '@/lib/store/uiStore';
import { Banner, Btn, ConfirmDialog, CopyIconButton, Drawer, ErrorBlock, Field, LoadingBlock } from '@/components/admin/AdminKit';
import { downloadText } from '@/components/features/workbench-tools/ui';

export const label = (value: string) => value.replace(/_/g, ' ');
export const when = (seconds: number) => new Date(seconds * 1000).toLocaleString();

function Draft({ initial, id }: { initial: string; id: string }) {
  const [text, setText] = useState(initial);
  return (
    <>
      <Field label="Report draft (Markdown)" hint="Nothing is sent. Edits are not saved; download or copy them.">
        <textarea className="font-code" rows={18} value={text} onChange={(e) => setText(e.target.value)} />
      </Field>
      <div className="flex flex-wrap gap-2">
        <Btn icon={Download} onClick={() => downloadText(`exposed-credential-${id}.md`, text, 'text/markdown;charset=utf-8')}>Download .md</Btn>
        <CopyIconButton text={text} />
      </div>
    </>
  );
}

function Body({ ws, data, can, onDeleted }: { ws: string; data: IncidentDetail; can: { submit: boolean; delete: boolean }; onDeleted: () => void }) {
  const { incident } = data;
  const id = incident.incident_id;
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);
  const [status, setStatus] = useState('');
  const [note, setNote] = useState('');
  const [days, setDays] = useState(String(incident.retention_days));
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [showReport, setShowReport] = useState(false);
  const [failure, setFailure] = useState('');

  const refresh = () => queryClient.invalidateQueries({ queryKey: ['leaked-credentials', ws] });
  const failed = (e: unknown) => setFailure(errorText(e));
  const changeStatus = useMutation({
    mutationFn: () => leakedCredentialsApi.setStatus(ws, id, status, note.trim()),
    onSuccess: () => { setStatus(''); setNote(''); setFailure(''); addToast('Status updated', 'success'); void refresh(); },
    onError: failed,
  });
  const changeRetention = useMutation({
    mutationFn: () => leakedCredentialsApi.setRetention(ws, id, Number(days)),
    onSuccess: () => { setFailure(''); addToast('Retention updated', 'success'); void refresh(); },
    onError: failed,
  });
  const remove = useMutation({
    mutationFn: () => leakedCredentialsApi.remove(ws, id),
    onSuccess: () => { addToast('Incident deleted', 'success'); onDeleted(); void refresh(); },
    onError: (e) => { setConfirmDelete(false); failed(e); },
  });
  const report = useQuery({
    // Keyed on the status so the draft is rebuilt after a workflow change.
    queryKey: ['leaked-credentials-report', ws, id, incident.status],
    queryFn: () => leakedCredentialsApi.report(ws, id),
    enabled: showReport,
    staleTime: Infinity,
    gcTime: 0,
    retry: false,
  });

  const facts: [string, string][] = [
    ['Type', label(incident.credential_type)],
    ['Secret (masked)', incident.masked_secret],
    ['Account (masked)', incident.masked_identifier || 'Not recorded'],
    ['Service', incident.service || 'Not recorded'],
    ['Source', incident.source],
    ['Source link', incident.source_url || 'Not recorded'],
    ['Severity', incident.severity],
    ['Status', label(incident.status)],
    ['Sightings', String(incident.occurrence_count)],
    ['First recorded', when(incident.created_at)],
    ['Last seen', when(incident.last_seen_at)],
    ['Deleted automatically after', when(incident.expires_at)],
  ];
  const noteMissing = NOTE_REQUIRED.includes(status) && !note.trim();
  const retention = Number(days);

  return (
    <>
      <dl>
        {facts.map(([term, value]) => (
          <div key={term} style={{ display: 'flex', gap: 12, marginBottom: 4 }}>
            <dt className="tz-muted" style={{ minWidth: 180 }}>{term}</dt>
            <dd style={{ overflowWrap: 'anywhere' }}>{value}</dd>
          </div>
        ))}
      </dl>
      {data.same_secret_incidents > 0 && (
        <Banner tone="amber">The same secret appears in {data.same_secret_incidents} other incident(s) in this workspace.</Banner>
      )}
      {failure && <Banner tone="red" onDismiss={() => setFailure('')}>{failure}</Banner>}

      {can.submit ? (
        <form onSubmit={(e) => { e.preventDefault(); if (status && !noteMissing) changeStatus.mutate(); }}>
          <h3>Workflow</h3>
          <Field label="Move to">
            <select value={status} onChange={(e) => setStatus(e.target.value)}>
              <option value="">Choose the next status</option>
              {data.allowed_transitions.map((s) => <option key={s} value={s}>{label(s)}</option>)}
            </select>
          </Field>
          <Field label="Note" required={NOTE_REQUIRED.includes(status)} hint="Never paste the secret here. Rotation is recorded as reported to you; it is not verified.">
            <textarea value={note} maxLength={2000} onChange={(e) => setNote(e.target.value)} />
          </Field>
          <Btn type="submit" tone="primary" disabled={!status || noteMissing} loading={changeStatus.isPending}>Update status</Btn>
        </form>
      ) : (
        <Banner tone="neutral">Changing the status needs the secrets:create permission.</Banner>
      )}

      <h3>Report</h3>
      {!showReport ? (
        <Btn icon={FileText} onClick={() => setShowReport(true)}>Generate draft</Btn>
      ) : report.isLoading ? (
        <LoadingBlock cells={0} rows={4} cols={1} />
      ) : report.isError ? (
        <ErrorBlock title="Could not build the report" error={errorText(report.error)} onRetry={() => report.refetch()} />
      ) : report.data ? (
        <Draft key={report.dataUpdatedAt} initial={report.data.markdown} id={id} />
      ) : null}

      <h3>Timeline</h3>
      <ul>
        {data.events.map((e, i) => (
          <li key={`${e.created_at}-${i}`} style={{ overflowWrap: 'anywhere' }}>
            {when(e.created_at)} - {e.actor} -{' '}
            {e.action === 'status'
              ? `${label(String(e.detail.from))} to ${label(String(e.detail.to))}${e.detail.note ? `: ${e.detail.note}` : ''}`
              : e.action === 'retention'
                ? `retention ${e.detail.from_days} to ${e.detail.to_days} days`
                : `${e.action}: ${e.detail.source ?? ''}`}
          </li>
        ))}
      </ul>

      {can.delete ? (
        <>
          <h3>Retention and deletion</h3>
          <Field label="Keep for (days from first record)">
            <input type="number" min={1} max={730} value={days} onChange={(e) => setDays(e.target.value)} />
          </Field>
          <div className="flex flex-wrap gap-2">
            <Btn
              disabled={!Number.isInteger(retention) || retention < 1 || retention > 730 || retention === incident.retention_days}
              loading={changeRetention.isPending}
              onClick={() => changeRetention.mutate()}
            >
              Save retention
            </Btn>
            <Btn tone="danger" icon={Trash2} onClick={() => setConfirmDelete(true)}>Delete incident</Btn>
          </div>
        </>
      ) : (
        <Banner tone="neutral">Deleting or changing retention needs the secrets:delete permission.</Banner>
      )}
      <ConfirmDialog
        open={confirmDelete}
        title="Delete incident"
        confirmLabel="Delete permanently"
        busy={remove.isPending}
        onCancel={() => setConfirmDelete(false)}
        onConfirm={() => remove.mutate()}
      >
        Delete <b>{incident.masked_secret}</b> and its timeline? This cannot be undone. The audit log keeps only the incident reference.
      </ConfirmDialog>
    </>
  );
}

export function IncidentDrawer({ ws, id, can, onClose }: { ws: string; id: string; can: { submit: boolean; delete: boolean }; onClose: () => void }) {
  const detail = useQuery({
    queryKey: ['leaked-credentials', ws, 'incident', id],
    queryFn: () => leakedCredentialsApi.get(ws, id),
    retry: false,
  });
  return (
    <Drawer open onClose={onClose} width={680} title="Credential incident" subtitle={id}>
      {detail.isLoading ? (
        <LoadingBlock cells={0} rows={6} cols={2} />
      ) : detail.isError ? (
        <ErrorBlock title="Could not load the incident" error={errorText(detail.error)} onRetry={() => detail.refetch()} />
      ) : detail.data ? (
        <Body ws={ws} data={detail.data} can={can} onDeleted={onClose} />
      ) : null}
    </Drawer>
  );
}
