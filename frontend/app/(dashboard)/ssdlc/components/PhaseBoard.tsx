'use client';

import { Fragment, useMemo, useState, type ReactNode } from 'react';
import { useMutation } from '@tanstack/react-query';
import { Activity, CheckCircle2, Circle, ClipboardList, Clock3, Code2, DraftingCompass, FlaskConical, Link2, Rocket, ShieldCheck, XCircle, type LucideIcon } from 'lucide-react';
import { Panel } from '@/components/console';
import { NeonButton } from '@/components/ui/NeonButton';
import { ssdlcApi, type SSDLCControl, type SSDLCEvidence, type SSDLCPhase, type SSDLCWorkspace, type ScanSource } from '@/lib/api/ssdlc';
import { apiErrorMessage, humanize, inputClass, satisfiedByLabel, scanSourceOf, timeAgo } from './helpers';

export type JumpTarget = { to: 'scan'; source: ScanSource } | { to: 'ai' } | { to: 'release' };

const EVIDENCE_TYPES = ['review-record', 'document', 'meeting-notes', 'ticket', 'artifact-signature'];

const PHASE_TONES = ['violet', 'sky', 'teal', 'blue', 'amber', 'pink'] as const;

/** Best-guess icon for a lifecycle phase, matched on its id/name keywords. */
function phaseIcon(phase: SSDLCPhase): LucideIcon {
  const k = `${phase.id} ${phase.name}`.toLowerCase();
  if (/require|plan|intake/.test(k)) return ClipboardList;
  if (/design|threat|architect/.test(k)) return DraftingCompass;
  if (/build|develop|code|implement/.test(k)) return Code2;
  if (/test|verif|scan|qa/.test(k)) return FlaskConical;
  if (/release|deploy|ship|gate/.test(k)) return Rocket;
  if (/operate|monitor|retest|runtime|continuous/.test(k)) return Activity;
  return ShieldCheck;
}

/** The travelling-dot connector drawn between two journey stops. */
function DottedLink() {
  return (
    <span className="sdl-link" aria-hidden>
      <svg viewBox="0 0 60 40">
        <path d="M 2 20 C 20 4, 40 36, 58 20" className="sdl-dots" data-tone="teal" />
        <circle r="4" className="sdl-comet" data-tone="teal">
          <animateMotion dur="2s" repeatCount="indefinite" path="M 2 20 C 20 4, 40 36, 58 20" />
        </circle>
      </svg>
    </span>
  );
}

function StatusIcon({ status }: { status: SSDLCControl['status'] }) {
  if (status === 'passed') return <CheckCircle2 className="h-4 w-4 shrink-0 text-green-700 dark:text-green-400" aria-label="passed" />;
  if (status === 'failed') return <XCircle className="h-4 w-4 shrink-0 text-red-700 dark:text-red-400" aria-label="failed" />;
  if (status === 'pending') return <Clock3 className="h-4 w-4 shrink-0 text-amber-700 dark:text-amber-300" aria-label="pending" />;
  return <Circle className="h-4 w-4 shrink-0 text-text-secondary/50" aria-label="missing" />;
}

function latestEvidence(evidence: SSDLCEvidence[], phaseId: string, controlId: string) {
  return evidence.find((e) => e.phase_id === phaseId && e.control_id === controlId);
}

/** Inline attestation form: real reference and notes, never a canned string. */
function AttestForm({
  workspaceId,
  phaseId,
  control,
  onDone,
  onCancel,
}: {
  workspaceId: string;
  phaseId: string;
  control: SSDLCControl;
  onDone: () => void;
  onCancel: () => void;
}) {
  const isSigned = phaseId === 'release' && control.id === 'signed_artifact';
  const [evidenceType, setEvidenceType] = useState(isSigned ? 'artifact-signature' : EVIDENCE_TYPES[0]);
  const [reference, setReference] = useState('');
  const [notes, setNotes] = useState('');
  const [status, setStatus] = useState<'passed' | 'failed'>('passed');

  const save = useMutation({
    mutationFn: () =>
      ssdlcApi.evidence(workspaceId, {
        phase_id: phaseId,
        control_id: control.id,
        status,
        evidence_type: evidenceType,
        reference: reference.trim(),
        notes: notes.trim(),
      }),
    onSuccess: onDone,
  });

  const needsReference = status === 'passed';
  const valid = !needsReference || reference.trim().length > 0;

  return (
    <form
      className="mt-2 space-y-2 rounded border border-primary/20 bg-primary/5 p-3"
      onSubmit={(e) => {
        e.preventDefault();
        if (valid) save.mutate();
      }}
    >
      <div className="flex flex-wrap gap-2">
        <select value={evidenceType} onChange={(e) => setEvidenceType(e.target.value)} className={inputClass} aria-label="Evidence type">
          {EVIDENCE_TYPES.map((t) => (
            <option key={t} value={t}>{humanize(t.replace(/-/g, '_'))}</option>
          ))}
        </select>
        <select value={status} onChange={(e) => setStatus(e.target.value as 'passed' | 'failed')} className={inputClass} aria-label="Outcome">
          <option value="passed">Control satisfied</option>
          <option value="failed">Control failed</option>
        </select>
      </div>
      <input
        value={reference}
        onChange={(e) => setReference(e.target.value)}
        className={`${inputClass} w-full`}
        placeholder={isSigned ? 'sha256 digest of the signed artifact (64 hex chars)' : 'Reference: ticket URL, document link, meeting ID'}
        aria-label="Evidence reference"
      />
      <textarea
        value={notes}
        onChange={(e) => setNotes(e.target.value)}
        className={`${inputClass} w-full`}
        rows={2}
        placeholder="What was reviewed, by whom, and the outcome"
        aria-label="Evidence notes"
      />
      {save.isError && <p className="text-sm text-red-700 dark:text-red-300">{apiErrorMessage(save.error, 'Could not record evidence.')}</p>}
      <div className="flex gap-2">
        <NeonButton size="sm" type="submit" disabled={!valid} isLoading={save.isPending}>Record evidence</NeonButton>
        <NeonButton size="sm" variant="ghost" type="button" onClick={onCancel}>Cancel</NeonButton>
      </div>
    </form>
  );
}

function ControlRow({
  ws,
  phase,
  control,
  onJump,
  onChanged,
}: {
  ws: SSDLCWorkspace;
  phase: SSDLCPhase;
  control: SSDLCControl;
  onJump: (t: JumpTarget) => void;
  onChanged: () => void;
}) {
  const [open, setOpen] = useState(false);
  const ev = latestEvidence(ws.evidence ?? [], phase.id, control.id);
  const source = scanSourceOf(control);
  const by = control.satisfied_by ?? 'manual';

  let action: ReactNode = null;
  if (control.system_only) {
    if (source) {
      action = <NeonButton size="sm" variant="secondary" onClick={() => onJump({ to: 'scan', source })}><Link2 className="mr-1 h-3.5 w-3.5" />{control.status === 'passed' ? 'Re-attach' : 'Attach scan'}</NeonButton>;
    } else if (by.startsWith('ai:')) {
      action = <NeonButton size="sm" variant="secondary" onClick={() => onJump({ to: 'ai' })}>Open AI/ML</NeonButton>;
    } else {
      action = <NeonButton size="sm" variant="secondary" onClick={() => onJump({ to: 'release' })}>Open release</NeonButton>;
    }
  } else if (!open) {
    action = <NeonButton size="sm" variant={control.status === 'passed' ? 'ghost' : 'primary'} onClick={() => setOpen(true)}>{control.status === 'passed' ? 'Update' : 'Attest'}</NeonButton>;
  }

  return (
    <div className="rounded bg-veil/5 px-3 py-2.5">
      <div className="flex items-center justify-between gap-3">
        <div className="flex min-w-0 items-start gap-2">
          <StatusIcon status={control.status} />
          <div className="min-w-0">
            <p className="text-sm font-medium capitalize text-text-primary">{humanize(control.id)}</p>
            <p className="text-xs text-text-secondary">
              {satisfiedByLabel(control)}
              {ev && ` · ${humanize(ev.evidence_type ?? 'evidence')} ${timeAgo(ev.created_at)}`}
            </p>
            {ev?.reference && <p className="truncate text-xs text-text-secondary/80" title={ev.reference}>Ref: {ev.reference}</p>}
          </div>
        </div>
        {action}
      </div>
      {open && (
        <AttestForm
          workspaceId={ws.id}
          phaseId={phase.id}
          control={control}
          onDone={() => { setOpen(false); onChanged(); }}
          onCancel={() => setOpen(false)}
        />
      )}
    </div>
  );
}

/** Lifecycle stepper (requirements → operate) with the controls of the selected phase below. */
export function PhaseBoard({
  ws,
  onJump,
  onChanged,
}: {
  ws: SSDLCWorkspace;
  onJump: (t: JumpTarget) => void;
  onChanged: () => void;
}) {
  const firstOpen = useMemo(() => ws.phases.find((p) => p.status !== 'passed')?.id ?? ws.phases[0]?.id, [ws.phases]);
  const [picked, setPicked] = useState<string>();
  const activeId = picked ?? firstOpen;
  const phase = ws.phases.find((p) => p.id === activeId) ?? ws.phases[0];

  if (!phase) return null;

  return (
    <Panel title="Lifecycle controls" subtitle="Requirements through continuous retest">
      <div className="sdl-journey" aria-label="Lifecycle phases">
        {ws.phases.map((p, i) => {
          const done = p.controls.filter((c) => c.status === 'passed').length;
          const total = p.controls.length || 1;
          const selected = p.id === phase.id;
          const outcome = p.status === 'passed' ? 'passed' : p.status === 'failed' ? 'failed' : undefined;
          const Icon = phaseIcon(p);
          return (
            <Fragment key={p.id}>
              {i > 0 && <DottedLink />}
              <button
                type="button"
                onClick={() => setPicked(p.id)}
                aria-current={selected ? 'step' : undefined}
                data-tone={PHASE_TONES[i % PHASE_TONES.length]}
                data-outcome={outcome}
                className="sdl-stop"
              >
                <span className="sdl-stop-num">{i + 1}</span>
                <span className="sdl-stop-kicker">Phase {i + 1}</span>
                <span className="sdl-stop-icon"><Icon aria-hidden /></span>
                <span className="sdl-stop-name">{p.name}</span>
                <span className="sdl-stop-meter"><span style={{ width: `${(100 * done) / total}%` }} /></span>
                <span className="sdl-stop-ratio">{done}/{p.controls.length} controls</span>
              </button>
            </Fragment>
          );
        })}
      </div>
      <div className="mt-4 grid gap-2 md:grid-cols-2">
        {phase.controls.map((c) => (
          <ControlRow key={c.id} ws={ws} phase={phase} control={c} onJump={onJump} onChanged={onChanged} />
        ))}
      </div>
    </Panel>
  );
}
