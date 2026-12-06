'use client';

import { useState } from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link2, ShieldCheck, UserPlus, Wrench, Unlink, Pencil } from 'lucide-react';
import { Card, RelTime, SeverityChip, StatusDot } from '@/components/features/scans/TriageKit';
import { findingsApi, type FindingRemediation } from '@/lib/api/findings';
import { useUIStore } from '@/lib/store/uiStore';
import { errorText, findingKey, parseFindingId, splitLines } from '@/lib/findings/workflow';
import type { Finding } from '@/types';
import { AssigneeInput, useGate } from './shared';

interface Props {
  scanId: string;
  findingIndex: number;
}

/** A list endpoint that answers with anything but a list must not take the whole finding page down. */
function asList<T>(value: T[] | null | undefined): T[] {
  return Array.isArray(value) ? value : [];
}

function useWorkflow({ scanId, findingIndex }: Props) {
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);
  const key = (name: string) => ['findings-workflow', name, scanId, findingIndex];
  return {
    key,
    refresh: (name: string) => queryClient.invalidateQueries({ queryKey: key(name) }),
    done: (message: string) => addToast(message, 'success'),
    fail: (error: unknown) => addToast(errorText(error), 'error'),
  };
}

function Loading() {
  return <span className="tz-skel" style={{ width: '60%' }} />;
}

function Problem({ error, onRetry }: { error: unknown; onRetry: () => void }) {
  return (
    <div className="tz-note" data-tone="red" role="alert">
      {errorText(error)}{' '}
      <button type="button" className="tz-btn" onClick={onRetry}>Retry</button>
    </div>
  );
}

function Assignment(props: Props) {
  const { key, done, fail } = useWorkflow(props);
  const queryClient = useQueryClient();
  const noUpdate = useGate('findings:update');
  const [assignee, setAssignee] = useState('');
  const [comment, setComment] = useState('');
  const id = findingKey({ scan_id: props.scanId, finding_index: props.findingIndex });
  const mine = useQuery({ queryKey: key('assigned-mine'), queryFn: () => findingsApi.assigned(undefined, 1000, 0) });
  const isMine = asList(mine.data).some((r) => r.finding_id === id);
  const refresh = () => queryClient.invalidateQueries({ queryKey: ['findings-workflow'] });

  const assign = useMutation({
    mutationFn: () => findingsApi.assign(props.scanId, props.findingIndex, assignee.trim(), comment.trim()),
    onSuccess: (r) => {
      done(`Assigned to ${r.assigned_to}.`);
      setComment('');
      refresh();
    },
    onError: fail,
  });
  const unassign = useMutation({
    mutationFn: () => findingsApi.unassign(props.scanId, props.findingIndex),
    onSuccess: () => {
      done('Assignment removed.');
      refresh();
    },
    onError: fail,
  });

  return (
    <Card title="Assignment" icon={UserPlus} aside={isMine ? <span className="tz-tag" data-tone="accent">Assigned to you</span> : undefined}>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (assignee.trim()) assign.mutate();
        }}
      >
        <AssigneeInput value={assignee} onChange={setAssignee} />
        <label className="tz-field">
          <span>Comment (optional)</span>
          <input value={comment} onChange={(e) => setComment(e.target.value)} />
        </label>
        <span className="tz-group">
          <button type="submit" className="tz-btn" data-tone="primary" disabled={!assignee.trim() || assign.isPending || Boolean(noUpdate)} title={noUpdate || undefined}>
            {assign.isPending ? 'Assigning...' : 'Assign'}
          </button>
          <button
            type="button"
            className="tz-btn"
            data-tone="danger"
            disabled={unassign.isPending || Boolean(noUpdate)}
            title={noUpdate || undefined}
            onClick={() => window.confirm('Remove the assignment on this finding?') && unassign.mutate()}
          >
            Unassign
          </button>
        </span>
      </form>
    </Card>
  );
}

function Verification(props: Props) {
  const { key } = useWorkflow(props);
  const record = useQuery({ queryKey: key('verification'), queryFn: () => findingsApi.verification(props.scanId, props.findingIndex) });
  const history = useQuery({ queryKey: key('status-record'), queryFn: () => findingsApi.statusRecord(props.scanId, props.findingIndex) });
  const v = record.data;
  return (
    <Card title="Verification history" icon={ShieldCheck}>
      {record.isError ? (
        <Problem error={record.error} onRetry={() => void record.refetch()} />
      ) : !v ? (
        <Loading />
      ) : v.verified_at ? (
        <dl className="tz-kv">
          <dt>Outcome</dt>
          <dd>{v.verified ? 'Verified' : 'Marked false positive'}</dd>
          <dt>By</dt>
          <dd className="tz-mono">{v.verified_by || '-'}</dd>
          <dt>When</dt>
          <dd><RelTime value={v.verified_at} seconds /></dd>
          <dt>Notes</dt>
          <dd style={{ whiteSpace: 'pre-wrap' }}>{v.verification_notes || <span className="tz-muted">None</span>}</dd>
        </dl>
      ) : (
        <p className="tz-muted">Not verified yet.</p>
      )}
      <h3 className="tz-group-label" style={{ marginTop: 14 }}>Status changes</h3>
      {history.isError ? (
        <Problem error={history.error} onRetry={() => void history.refetch()} />
      ) : !history.data ? (
        <Loading />
      ) : asList(history.data.history).length === 0 ? (
        <p className="tz-muted">No status changes recorded.</p>
      ) : (
        <ul className="tz-steps">
          {asList(history.data.history).map((h, i) => (
            <li key={`${h.changed_at}-${i}`}>
              <StatusDot status={h.status} /> <RelTime value={h.changed_at} seconds /> by <span className="tz-mono">{h.changed_by || '-'}</span>
              {h.comment && <div className="tz-muted" style={{ whiteSpace: 'pre-wrap' }}>{h.comment}</div>}
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

function Links(props: Props) {
  const { key, refresh, done, fail } = useWorkflow(props);
  const noUpdate = useGate('findings:update');
  const [target, setTarget] = useState('');
  const links = useQuery({ queryKey: key('links'), queryFn: () => findingsApi.links(props.scanId, props.findingIndex) });
  const candidates = useQuery({
    queryKey: ['finding-related', props.scanId, props.findingIndex],
    queryFn: () => findingsApi.getRelated(props.scanId, props.findingIndex),
  });
  const parsed = parseFindingId(target);

  const link = useMutation({
    mutationFn: () => findingsApi.link(props.scanId, props.findingIndex, parsed!.scanId, parsed!.index),
    onSuccess: () => {
      done('Findings linked.');
      setTarget('');
      refresh('links');
    },
    onError: fail,
  });
  const unlink = useMutation({
    mutationFn: (linkId: string) => findingsApi.unlink(props.scanId, props.findingIndex, linkId),
    onSuccess: () => {
      done('Link removed.');
      refresh('links');
    },
    onError: fail,
  });

  return (
    <Card title="Linked findings" icon={Link2}>
      {links.isError ? (
        <Problem error={links.error} onRetry={() => void links.refetch()} />
      ) : !links.data ? (
        <Loading />
      ) : asList(links.data).length === 0 ? (
        <p className="tz-muted">No explicit links yet.</p>
      ) : (
        <ul style={{ listStyle: 'none', padding: 0, margin: '0 0 12px', display: 'grid', gap: 8 }}>
          {asList(links.data).map((l) => (
            <li key={l.link_id} className="tz-group" style={{ justifyContent: 'space-between' }}>
              <span className="tz-group">
                <SeverityChip severity={l.severity} />
                <Link href={`/findings/${encodeURIComponent(l.scan_id)}/${l.finding_index}`}>{l.vulnerability}</Link>
                <span className="tz-muted tz-mono">{l.endpoint}</span>
              </span>
              <button
                type="button"
                className="tz-btn"
                data-tone="danger"
                disabled={unlink.isPending || Boolean(noUpdate)}
                title={noUpdate || undefined}
                onClick={() => window.confirm(`Remove the link to "${l.vulnerability}"?`) && unlink.mutate(l.link_id)}
              >
                <Unlink /> Unlink
              </button>
            </li>
          ))}
        </ul>
      )}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (parsed) link.mutate();
        }}
      >
        <label className="tz-field">
          <span>Suggested (same endpoint or type in this scan)</span>
          <select value={asList(candidates.data).some((c) => findingKey(c) === target) ? target : ''} onChange={(e) => setTarget(e.target.value)}>
            <option value="">
              {candidates.isError ? 'Suggestions unavailable' : asList(candidates.data).length ? 'Choose a finding' : 'No suggestions'}
            </option>
            {asList(candidates.data).map((c: Finding) => (
              <option key={findingKey(c)} value={findingKey(c)}>
                #{c.finding_index} {c.vulnerability} {c.endpoint || ''}
              </option>
            ))}
          </select>
        </label>
        <label className="tz-field">
          <span>Or finding id (scanId_index)</span>
          <input value={target} onChange={(e) => setTarget(e.target.value)} placeholder="scan id _ finding index" />
        </label>
        <button type="submit" className="tz-btn" disabled={!parsed || link.isPending || Boolean(noUpdate)} title={noUpdate || undefined}>
          <Link2 /> {link.isPending ? 'Linking...' : 'Link finding'}
        </button>
      </form>
    </Card>
  );
}

function Remediation(props: Props) {
  const { key, refresh, done, fail } = useWorkflow(props);
  const noUpdate = useGate('findings:update');
  const [editing, setEditing] = useState<string | null>(null);
  const [description, setDescription] = useState('');
  const [steps, setSteps] = useState('');
  const list = useQuery({ queryKey: key('remediation'), queryFn: () => findingsApi.remediations(props.scanId, props.findingIndex) });

  const reset = () => {
    setEditing(null);
    setDescription('');
    setSteps('');
  };
  const save = useMutation({
    mutationFn: async () => {
      const body = { description: description.trim(), steps: splitLines(steps) };
      if (editing) await findingsApi.updateRemediation(props.scanId, props.findingIndex, editing, body);
      else await findingsApi.addRemediation(props.scanId, props.findingIndex, body);
    },
    onSuccess: () => {
      done(editing ? 'Remediation updated.' : 'Remediation added.');
      reset();
      refresh('remediation');
    },
    onError: fail,
  });

  const edit = (r: FindingRemediation) => {
    setEditing(r.remediation_id);
    setDescription(r.description || '');
    setSteps(asList(r.steps).join('\n'));
  };

  return (
    <Card title="Remediation plan" icon={Wrench}>
      {list.isError ? (
        <Problem error={list.error} onRetry={() => void list.refetch()} />
      ) : !list.data ? (
        <Loading />
      ) : asList(list.data).length === 0 ? (
        <p className="tz-muted">No remediation recorded.</p>
      ) : (
        <div style={{ display: 'grid', gap: 12, marginBottom: 14 }}>
          {asList(list.data).map((r) => (
            <article key={r.remediation_id} className="tz-note">
              <div className="tz-group" style={{ justifyContent: 'space-between' }}>
                <span className="tz-muted" style={{ fontSize: 12 }}>
                  By <span className="tz-mono">{r.created_by || '-'}</span> <RelTime value={r.created_at} seconds />
                  {r.updated_at && r.updated_at > r.created_at ? <> · edited <RelTime value={r.updated_at} seconds /></> : null}
                </span>
                <button type="button" className="tz-btn" onClick={() => edit(r)} disabled={Boolean(noUpdate)} title={noUpdate || undefined}>
                  <Pencil /> Edit
                </button>
              </div>
              <p style={{ whiteSpace: 'pre-wrap' }}>{r.description}</p>
              {asList(r.steps).length > 0 && (
                <ol className="tz-steps">
                  {asList(r.steps).map((s, i) => <li key={i}>{String(s)}</li>)}
                </ol>
              )}
            </article>
          ))}
        </div>
      )}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (description.trim()) save.mutate();
        }}
      >
        <label className="tz-field">
          <span>{editing ? 'Edit description' : 'Description'}</span>
          <textarea value={description} onChange={(e) => setDescription(e.target.value)} />
        </label>
        <label className="tz-field">
          <span>Steps (one per line)</span>
          <textarea value={steps} onChange={(e) => setSteps(e.target.value)} />
        </label>
        <span className="tz-group">
          <button type="submit" className="tz-btn" data-tone="primary" disabled={!description.trim() || save.isPending || Boolean(noUpdate)} title={noUpdate || undefined}>
            {save.isPending ? 'Saving...' : editing ? 'Save changes' : 'Add remediation'}
          </button>
          {editing && <button type="button" className="tz-btn" onClick={reset}>Cancel edit</button>}
        </span>
      </form>
    </Card>
  );
}

/** Assignment, verification history, links and remediation for one finding. */
export function FindingWorkflowPanel(props: Props) {
  return (
    <>
      <Assignment {...props} />
      <Verification {...props} />
      <Links {...props} />
      <Remediation {...props} />
    </>
  );
}
