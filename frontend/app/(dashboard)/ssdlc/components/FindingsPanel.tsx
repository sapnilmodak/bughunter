'use client';

import { useMemo, useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { Bug, CheckCheck, RotateCcw, UserCog } from 'lucide-react';
import { Panel, Segmented } from '@/components/console';
import { NeonButton } from '@/components/ui/NeonButton';
import { ssdlcApi, type ScanSource, type Severity, type SlaState, type SSDLCFinding, type WorkflowStatus } from '@/lib/api/ssdlc';
import { SCAN_SOURCES, SEVERITIES, SEVERITY_COLOR, apiErrorMessage, formatTime, humanize, inputClass, timeAgo } from './helpers';

type StatusFilter = 'open' | 'overdue' | 'closed' | 'all';

const SLA_STYLE: Record<SlaState, string> = {
  overdue: 'bg-red-500/15 text-red-700 dark:text-red-300',
  due_soon: 'bg-amber-500/15 text-amber-700 dark:text-amber-300',
  on_track: 'bg-veil/10 text-text-secondary',
  closed: 'bg-green-500/15 text-green-700 dark:text-green-300',
};

const WORKFLOW_LABEL: Record<WorkflowStatus, string> = {
  open: 'Open',
  in_progress: 'In progress',
  fixed: 'Fixed · awaiting retest',
  closed: 'Closed',
};

const toDateInput = (ts?: number) => (ts ? new Date(ts * 1000).toISOString().slice(0, 10) : '');
const fromDateInput = (value: string) => new Date(`${value}T23:59:59`).getTime() / 1000;

function slaLabel(f: SSDLCFinding): string {
  if (f.sla_state === 'closed') return 'Closed';
  const d = f.days_remaining ?? 0;
  if (f.sla_state === 'overdue') return `${Math.ceil(Math.abs(d))}d overdue`;
  return d < 1 ? 'Due today' : `${Math.ceil(d)}d left`;
}

/** Owner, due date and workflow status. Closing is intentionally absent: only a verified retest closes. */
function TriageForm({ workspaceId, finding, onDone, onCancel }: { workspaceId: string; finding: SSDLCFinding; onDone: () => void; onCancel: () => void }) {
  const [owner, setOwner] = useState(finding.owner ?? '');
  const [due, setDue] = useState(toDateInput(finding.due_at));
  const [status, setStatus] = useState<Exclude<WorkflowStatus, 'closed'>>((finding.workflow_status as Exclude<WorkflowStatus, 'closed'>) || 'open');

  const save = useMutation({
    mutationFn: () => {
      const patch: { owner?: string; due_at?: number; workflow_status?: Exclude<WorkflowStatus, 'closed'> } = { workflow_status: status };
      if (owner.trim() !== (finding.owner ?? '')) patch.owner = owner.trim();
      if (due && due !== toDateInput(finding.due_at)) patch.due_at = fromDateInput(due);
      return ssdlcApi.updateFinding(workspaceId, finding.finding_id, patch);
    },
    onSuccess: onDone,
  });

  return (
    <form
      className="mt-2 flex flex-wrap items-end gap-2 rounded border border-primary/20 bg-primary/5 p-2"
      onSubmit={(e) => {
        e.preventDefault();
        save.mutate();
      }}
    >
      <label className="text-xs text-text-secondary">Owner
        <input value={owner} onChange={(e) => setOwner(e.target.value)} className={`${inputClass} mt-1 block`} placeholder="name or team" maxLength={120} />
      </label>
      <label className="text-xs text-text-secondary">Due date
        <input type="date" value={due} onChange={(e) => setDue(e.target.value)} className={`${inputClass} mt-1 block`} />
      </label>
      <label className="text-xs text-text-secondary">Status
        <select value={status} onChange={(e) => setStatus(e.target.value as typeof status)} className={`${inputClass} mt-1 block`}>
          <option value="open">Open</option>
          <option value="in_progress">In progress</option>
          <option value="fixed">Fixed · awaiting retest</option>
        </select>
      </label>
      <NeonButton size="sm" type="submit" isLoading={save.isPending}>Save</NeonButton>
      <NeonButton size="sm" variant="ghost" type="button" onClick={onCancel}>Cancel</NeonButton>
      {save.isError && <p className="w-full text-sm text-red-700 dark:text-red-300">{apiErrorMessage(save.error, 'Could not update the finding.')}</p>}
    </form>
  );
}

/** Close a finding only with a newer, completed re-scan of the same source and target (API-enforced). */
function RetestForm({ workspaceId, finding, onDone, onCancel }: { workspaceId: string; finding: SSDLCFinding; onDone: () => void; onCancel: () => void }) {
  const [source, setSource] = useState<ScanSource>((finding.mappings?.source as ScanSource) || 'sast');
  const [scanId, setScanId] = useState('');
  const retest = useMutation({
    mutationFn: () => ssdlcApi.retest(workspaceId, finding.finding_id, 'passed', { source, scan_id: scanId.trim() }),
    onSuccess: onDone,
  });

  return (
    <form
      className="mt-2 flex flex-wrap items-center gap-2 rounded border border-primary/20 bg-primary/5 p-2"
      onSubmit={(e) => {
        e.preventDefault();
        if (scanId.trim()) retest.mutate();
      }}
    >
      <select value={source} onChange={(e) => setSource(e.target.value as ScanSource)} className={inputClass} aria-label="Re-scan source">
        {SCAN_SOURCES.map((s) => (
          <option key={s.id} value={s.id}>{s.label}</option>
        ))}
      </select>
      <input value={scanId} onChange={(e) => setScanId(e.target.value)} className={`${inputClass} min-w-52 flex-1`} placeholder="New completed re-scan ID" aria-label="Re-scan ID" />
      <NeonButton size="sm" type="submit" disabled={!scanId.trim()} isLoading={retest.isPending}>Verify fix</NeonButton>
      <NeonButton size="sm" variant="ghost" type="button" onClick={onCancel}>Cancel</NeonButton>
      {retest.isError && <p className="w-full text-sm text-red-700 dark:text-red-300">{apiErrorMessage(retest.error, 'Retest rejected.')}</p>}
    </form>
  );
}

function FindingRow({ workspaceId, finding, onChanged }: { workspaceId: string; finding: SSDLCFinding; onChanged: () => void }) {
  const [mode, setMode] = useState<'none' | 'retest' | 'triage'>('none');
  const reopen = useMutation({
    mutationFn: () => ssdlcApi.retest(workspaceId, finding.finding_id, 'failed'),
    onSuccess: onChanged,
  });
  const closed = finding.status === 'closed';
  const m = finding.mappings;
  const done = () => { setMode('none'); onChanged(); };

  return (
    <li className="rounded bg-veil/5 px-3 py-2.5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className="h-2.5 w-2.5 shrink-0 rounded-full" style={{ background: SEVERITY_COLOR[finding.severity] ?? 'var(--muted)' }} aria-hidden />
            <span className="text-xs font-semibold uppercase tracking-wide text-text-secondary">{finding.severity}</span>
            <span className={`text-sm font-medium text-text-primary ${closed ? 'line-through opacity-60' : ''}`}>{finding.title}</span>
            {finding.sla_state && <span className={`rounded px-2 py-0.5 text-xs ${SLA_STYLE[finding.sla_state]}`} title={`Due ${formatTime(finding.due_at)}${finding.due_is_default ? ' (default SLA)' : ''}`}>{slaLabel(finding)}</span>}
          </div>
          <p className="mt-1 text-xs text-text-secondary">
            {[
              finding.workflow_status && WORKFLOW_LABEL[finding.workflow_status],
              `owner: ${finding.owner || 'unassigned'}`,
              m?.source && `source: ${m.source}`,
              m?.cwe,
              m?.owasp,
              `updated ${timeAgo(finding.updated_at)}`,
            ].filter(Boolean).join(' · ')}
          </p>
          {finding.remediation && !closed && <p className="mt-1 text-xs text-text-secondary/80">Fix: {finding.remediation}</p>}
        </div>
        <div className="flex gap-2">
          {closed ? (
            <NeonButton size="sm" variant="ghost" isLoading={reopen.isPending} onClick={() => reopen.mutate()}>
              <RotateCcw className="mr-1 h-3.5 w-3.5" />Re-open
            </NeonButton>
          ) : (
            mode === 'none' && (
              <>
                <NeonButton size="sm" variant="ghost" onClick={() => setMode('triage')}><UserCog className="mr-1 h-3.5 w-3.5" />Triage</NeonButton>
                <span title={m?.source && m?.scan_id ? undefined : 'No originating scan to retest against. Cover this finding with a time-boxed risk exception.'}>
                  <NeonButton size="sm" variant="secondary" disabled={!m?.source || !m?.scan_id} onClick={() => setMode('retest')}><CheckCheck className="mr-1 h-3.5 w-3.5" />Retest</NeonButton>
                </span>
              </>
            )
          )}
        </div>
      </div>
      {mode === 'triage' && <TriageForm workspaceId={workspaceId} finding={finding} onDone={done} onCancel={() => setMode('none')} />}
      {mode === 'retest' && <RetestForm workspaceId={workspaceId} finding={finding} onDone={done} onCancel={() => setMode('none')} />}
      {reopen.isError && <p className="mt-2 text-sm text-red-700 dark:text-red-300">{apiErrorMessage(reopen.error, 'Could not re-open.')}</p>}
    </li>
  );
}

export function FindingsPanel({ workspaceId, findings, onChanged }: { workspaceId: string; findings: SSDLCFinding[]; onChanged: () => void }) {
  const [status, setStatus] = useState<StatusFilter>('open');
  const [severity, setSeverity] = useState<Severity | 'all'>('all');
  const [title, setTitle] = useState('');
  const [newSeverity, setNewSeverity] = useState<Severity>('medium');
  const [remediation, setRemediation] = useState('');
  const [owner, setOwner] = useState('');

  const add = useMutation({
    mutationFn: () =>
      ssdlcApi.finding(workspaceId, {
        title: title.trim(),
        severity: newSeverity,
        remediation: remediation.trim() || 'Assign an owner, remediate, and run retest.',
        owner: owner.trim() || undefined,
      }),
    onSuccess: () => {
      setTitle('');
      setRemediation('');
      setOwner('');
      onChanged();
    },
  });

  const overdueCount = useMemo(() => findings.filter((f) => f.sla_state === 'overdue').length, [findings]);
  const unownedBlocking = useMemo(
    () => findings.filter((f) => f.status !== 'closed' && (f.severity === 'critical' || f.severity === 'high') && !f.owner).length,
    [findings],
  );

  const visible = useMemo(() => {
    const rank = (s: string) => SEVERITIES.indexOf(s as Severity);
    return findings
      .filter((f) => {
        if (status === 'all') return true;
        if (status === 'closed') return f.status === 'closed';
        if (status === 'overdue') return f.sla_state === 'overdue';
        return f.status !== 'closed';
      })
      .filter((f) => severity === 'all' || f.severity === severity)
      .sort((a, b) => rank(a.severity) - rank(b.severity) || (a.due_at ?? 0) - (b.due_at ?? 0));
  }, [findings, status, severity]);

  return (
    <Panel
      title="Findings & retest"
      icon={Bug}
      subtitle={[overdueCount && `${overdueCount} past SLA`, unownedBlocking && `${unownedBlocking} critical/high unassigned`].filter(Boolean).join(' · ') || undefined}
      aside={
        <Segmented<StatusFilter>
          size="sm"
          value={status}
          onChange={setStatus}
          options={[
            { id: 'open', label: 'Open' },
            { id: 'overdue', label: `Overdue${overdueCount ? ` (${overdueCount})` : ''}` },
            { id: 'closed', label: 'Closed' },
            { id: 'all', label: 'All' },
          ]}
        />
      }
    >
      <div className="mb-3 flex flex-wrap gap-1.5" aria-label="Filter by severity">
        {(['all', ...SEVERITIES] as const).map((s) => (
          <button
            key={s}
            type="button"
            onClick={() => setSeverity(s)}
            className={`rounded-full border px-3 py-1 text-xs capitalize ${severity === s ? 'border-primary/50 bg-primary/10 text-text-primary' : 'border-veil/10 text-text-secondary hover:border-primary/30'}`}
          >
            {humanize(s)}
          </button>
        ))}
      </div>

      {visible.length ? (
        <ul className="space-y-2">
          {visible.map((f) => (
            <FindingRow key={f.finding_id} workspaceId={workspaceId} finding={f} onChanged={onChanged} />
          ))}
        </ul>
      ) : (
        <p className="text-sm text-text-secondary">
          {findings.length ? 'No findings match this filter.' : 'No findings yet. Attach a scan or log one manually below.'}
        </p>
      )}

      <form
        className="mt-4 flex flex-wrap gap-2 border-t border-veil/10 pt-4"
        onSubmit={(e) => {
          e.preventDefault();
          if (title.trim()) add.mutate();
        }}
      >
        <input value={title} onChange={(e) => setTitle(e.target.value)} className={`${inputClass} min-w-60 flex-1`} placeholder="Confirmed finding title" aria-label="Finding title" />
        <select value={newSeverity} onChange={(e) => setNewSeverity(e.target.value as Severity)} className={inputClass} aria-label="Finding severity">
          {SEVERITIES.map((s) => (
            <option key={s} value={s}>{s}</option>
          ))}
        </select>
        <input value={owner} onChange={(e) => setOwner(e.target.value)} className={`${inputClass} w-40`} placeholder="Owner (optional)" aria-label="Owner" maxLength={120} />
        <input value={remediation} onChange={(e) => setRemediation(e.target.value)} className={`${inputClass} min-w-52 flex-1`} placeholder="Remediation (optional)" aria-label="Remediation" />
        <NeonButton size="sm" type="submit" disabled={!title.trim()} isLoading={add.isPending}>Add finding</NeonButton>
      </form>
      <p className="mt-2 text-xs text-text-secondary/80">Default SLA by severity: critical 7d, high 30d, medium 90d, low 180d. Findings close only through a verified retest.</p>
      {add.isError && <p className="mt-2 text-sm text-red-700 dark:text-red-300">{apiErrorMessage(add.error, 'Failed to add finding. Check permissions and try again.')}</p>}
    </Panel>
  );
}
