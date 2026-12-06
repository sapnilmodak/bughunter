'use client';

import { useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { Download, Gavel, Send } from 'lucide-react';
import { Panel, Pill } from '@/components/console';
import { NeonButton } from '@/components/ui/NeonButton';
import { ssdlcApi, type SSDLCReleaseGate } from '@/lib/api/ssdlc';
import { apiErrorMessage, formatTime, humanize, inputClass, saveBlob } from './helpers';

type Decision = 'approved' | 'rejected' | 'exception';

export function ReleasePanel({
  workspaceId,
  gate,
  onChanged,
}: {
  workspaceId: string;
  gate?: SSDLCReleaseGate;
  onChanged: () => void;
}) {
  const [decision, setDecision] = useState<Decision>('approved');
  const [reason, setReason] = useState('');
  const [expiry, setExpiry] = useState('');
  const [channel, setChannel] = useState<'email' | 'slack' | 'webhook'>('slack');
  const [destination, setDestination] = useState('');

  const expiresAt = expiry ? new Date(expiry).getTime() / 1000 : undefined;
  const exceptionInvalid = decision === 'exception' && (!reason.trim() || !expiresAt || expiresAt * 1000 <= Date.now());

  const approve = useMutation({
    mutationFn: () => ssdlcApi.approval(workspaceId, { decision, reason: reason.trim(), expires_at: decision === 'exception' ? expiresAt : undefined }),
    onSuccess: () => {
      setReason('');
      setExpiry('');
      onChanged();
    },
  });
  const notify = useMutation({
    mutationFn: () =>
      ssdlcApi.notify(workspaceId, {
        channel,
        destination: destination.trim(),
        event: gate?.decision === 'approved' ? 'release_approved' : 'release_blocked',
        payload: { decision: gate?.decision, missing_controls: gate?.missing_controls ?? [], coverage_percent: gate?.coverage_percent },
      }),
  });
  const download = useMutation({
    mutationFn: async (format: 'pdf' | 'csv') => {
      const data = await ssdlcApi.report(workspaceId, format);
      saveBlob(data, `ssdlc-${workspaceId}.${format}`, format === 'pdf' ? 'application/pdf' : 'text/csv');
    },
  });

  const approved = gate?.decision === 'approved';
  const latest = gate?.approval;

  return (
    <Panel
      title="Release decision"
      icon={Gavel}
      subtitle="Required controls, open critical/high findings and a recorded approval"
      aside={<Pill tone={!gate ? 'default' : approved ? 'live' : 'warn'}>{gate?.decision || 'evaluating'}</Pill>}
    >
      {gate?.missing_controls?.length ? (
        <p className="text-sm text-text-secondary">
          Missing gates: {gate.missing_controls.map((m) => humanize(m.replace(':', ' › '))).join(', ')}
        </p>
      ) : gate ? (
        <p className="text-sm text-green-700 dark:text-green-300">All mandatory controls have evidence.</p>
      ) : null}

      {latest && (
        <p className="mt-2 text-xs text-text-secondary">
          Latest approval: <b className="text-text-primary">{latest.decision}</b> by {latest.approver} on {formatTime(latest.created_at)}
          {latest.expires_at ? ` · expires ${formatTime(latest.expires_at)}` : ''}
          {latest.reason ? ` · “${latest.reason}”` : ''}
        </p>
      )}

      <form
        className="mt-4 grid gap-2 border-t border-veil/10 pt-4 md:grid-cols-[auto_1fr_auto_auto]"
        onSubmit={(e) => {
          e.preventDefault();
          if (!exceptionInvalid) approve.mutate();
        }}
      >
        <select value={decision} onChange={(e) => setDecision(e.target.value as Decision)} className={inputClass} aria-label="Approval decision">
          <option value="approved">Approve release</option>
          <option value="rejected">Reject release</option>
          <option value="exception">Risk exception (time-boxed)</option>
        </select>
        <input value={reason} onChange={(e) => setReason(e.target.value)} className={inputClass} placeholder={decision === 'exception' ? 'Business justification (required)' : 'Approval reason'} aria-label="Approval reason" />
        {decision === 'exception' ? (
          <input type="datetime-local" value={expiry} onChange={(e) => setExpiry(e.target.value)} className={inputClass} aria-label="Exception expiry" />
        ) : (
          <span className="hidden md:block" />
        )}
        <NeonButton size="sm" type="submit" disabled={exceptionInvalid} isLoading={approve.isPending}>Record decision</NeonButton>
      </form>
      {decision === 'approved' && !approved && gate && (
        <p className="mt-2 text-xs text-text-secondary">Approval is only accepted once evidence is complete and no critical/high finding is open. Otherwise use a time-boxed exception.</p>
      )}
      {approve.isError && <p className="mt-2 text-sm text-red-700 dark:text-red-300">{apiErrorMessage(approve.error, 'Failed to record approval. Check permissions and try again.')}</p>}

      <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-veil/10 pt-4">
        <NeonButton size="sm" variant="secondary" isLoading={download.isPending && download.variables === 'pdf'} onClick={() => download.mutate('pdf')}>
          <Download className="mr-1 h-4 w-4" />PDF report
        </NeonButton>
        <NeonButton size="sm" variant="secondary" isLoading={download.isPending && download.variables === 'csv'} onClick={() => download.mutate('csv')}>
          <Download className="mr-1 h-4 w-4" />Findings CSV
        </NeonButton>
        <span className="mx-2 hidden h-5 w-px bg-veil/10 md:block" />
        <select value={channel} onChange={(e) => setChannel(e.target.value as typeof channel)} className={inputClass} aria-label="Notification channel">
          <option value="slack">Slack</option>
          <option value="webhook">Webhook</option>
          <option value="email">Email</option>
        </select>
        <input value={destination} onChange={(e) => setDestination(e.target.value)} className={`${inputClass} min-w-52 flex-1`} placeholder={channel === 'email' ? 'name@company.com' : 'https://hooks…'} aria-label="Notification destination" />
        <NeonButton size="sm" disabled={!destination.trim()} isLoading={notify.isPending} onClick={() => notify.mutate()}>
          <Send className="mr-1 h-4 w-4" />Notify
        </NeonButton>
      </div>
      {download.isError && <p className="mt-2 text-sm text-red-700 dark:text-red-300">{apiErrorMessage(download.error, 'Report download failed.')}</p>}
      {notify.isError && <p className="mt-2 text-sm text-red-700 dark:text-red-300">{apiErrorMessage(notify.error, 'Notification rejected.')}</p>}
      {notify.isSuccess && (
        <p className={`mt-2 text-sm ${notify.data?.status === 'sent' ? 'text-green-700 dark:text-green-300' : 'text-amber-700 dark:text-amber-300'}`}>Notification {notify.data?.status}.</p>
      )}
    </Panel>
  );
}
