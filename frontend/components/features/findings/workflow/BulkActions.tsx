'use client';

import { useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Trash2, UserPlus, PencilLine } from 'lucide-react';
import { findingsApi } from '@/lib/api/findings';
import { useUIStore } from '@/lib/store/uiStore';
import { SEVERITY_ORDER, statusText } from '@/components/features/scans/TriageKit';
import { BULK_STATUSES, errorText, parseFindingId, runSequentially } from '@/lib/findings/workflow';
import { AssigneeInput, useGate } from './shared';

type Panel = 'assign' | 'update' | null;

/** Bulk assign / update / delete for the selected finding ids (`<scan>_<index>`). */
export function BulkActions({ selection, onClear }: { selection: string[]; onClear: () => void }) {
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);
  const [panel, setPanel] = useState<Panel>(null);
  const [assignee, setAssignee] = useState('');
  const [comment, setComment] = useState('');
  const [status, setStatus] = useState('');
  const [severity, setSeverity] = useState('');
  const [failures, setFailures] = useState<string[]>([]);
  const noUpdate = useGate('findings:update');
  const noDelete = useGate('findings:delete');

  const refresh = () => {
    queryClient.invalidateQueries({ queryKey: ['findings'] });
    queryClient.invalidateQueries({ queryKey: ['findings-workflow'] });
  };
  const onError = (error: unknown) => addToast(errorText(error), 'error');

  const assign = useMutation({
    mutationFn: () =>
      runSequentially(selection, (id) => {
        const ref = parseFindingId(id);
        if (!ref) throw new Error('Invalid finding id');
        return findingsApi.assign(ref.scanId, ref.index, assignee.trim(), comment.trim());
      }),
    onSuccess: (out) => {
      setFailures(out.failed.map((f) => `${f.id}: ${f.message}`));
      addToast(`Assigned ${out.ok.length} of ${selection.length} finding(s).`, out.failed.length ? 'warning' : 'success');
      refresh();
      if (!out.failed.length) {
        setPanel(null);
        onClear();
      }
    },
    onError,
  });

  const update = useMutation({
    mutationFn: () =>
      findingsApi.bulkUpdate(selection, {
        ...(status ? { status } : {}),
        ...(severity ? { severity } : {}),
      }),
    onSuccess: (out) => {
      setFailures(out.errors || []);
      addToast(`Updated ${out.updated_count} of ${out.total_requested} finding(s).`, out.errors?.length ? 'warning' : 'success');
      refresh();
      if (!out.errors?.length) {
        setPanel(null);
        onClear();
      }
    },
    onError,
  });

  const remove = useMutation({
    mutationFn: () => findingsApi.bulkDelete(selection) as Promise<{ deleted_count: number; errors?: string[] }>,
    onSuccess: (out) => {
      setFailures(out.errors || []);
      addToast(`Deleted ${out.deleted_count} of ${selection.length} finding(s).`, out.errors?.length ? 'warning' : 'success');
      refresh();
      // Remaining findings are renumbered, so the old selection no longer points at the same rows.
      onClear();
    },
    onError,
  });

  const busy = assign.isPending || update.isPending || remove.isPending;

  const confirmDelete = () => {
    if (
      window.confirm(
        `Permanently delete ${selection.length} finding(s)?\n\nThis cannot be undone. Later findings in the same scan are renumbered, so their assignments, links, remediation notes and comments may no longer line up.`
      )
    ) {
      remove.mutate();
    }
  };

  if (!selection.length && !failures.length) return null;

  return (
    <section className="tz-card" aria-label="Bulk actions">
      <div className="tz-bulkbar" role="region">
        <strong>{selection.length} selected</strong>
        <span className="tz-spacer" />
        <button type="button" className="tz-btn" disabled={!selection.length || busy || Boolean(noUpdate)} title={noUpdate || undefined} aria-pressed={panel === 'assign'} onClick={() => setPanel(panel === 'assign' ? null : 'assign')}>
          <UserPlus /> Assign
        </button>
        <button type="button" className="tz-btn" disabled={!selection.length || busy || Boolean(noUpdate)} title={noUpdate || undefined} aria-pressed={panel === 'update'} onClick={() => setPanel(panel === 'update' ? null : 'update')}>
          <PencilLine /> Update
        </button>
        <button type="button" className="tz-btn" data-tone="danger" disabled={!selection.length || busy || Boolean(noDelete)} title={noDelete || undefined} onClick={confirmDelete}>
          <Trash2 /> Delete selected
        </button>
        <button type="button" className="tz-btn" onClick={() => { onClear(); setFailures([]); setPanel(null); }}>
          Clear selection
        </button>
      </div>

      {panel === 'assign' && selection.length > 0 && (
        <form
          className="tz-card-body"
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
          <button type="submit" className="tz-btn" data-tone="primary" disabled={!assignee.trim() || busy}>
            {assign.isPending ? 'Assigning...' : `Assign ${selection.length} finding(s)`}
          </button>
        </form>
      )}

      {panel === 'update' && selection.length > 0 && (
        <form
          className="tz-card-body"
          onSubmit={(e) => {
            e.preventDefault();
            if (!status && !severity) return;
            if (window.confirm(`Change ${[status && `status to "${statusText(status)}"`, severity && `severity to "${severity}"`].filter(Boolean).join(' and ')} on ${selection.length} finding(s)?`)) {
              update.mutate();
            }
          }}
        >
          <div className="tz-grid2" style={{ gap: 10 }}>
            <label className="tz-field">
              <span>Status</span>
              <select value={status} onChange={(e) => setStatus(e.target.value)}>
                <option value="">Leave unchanged</option>
                {BULK_STATUSES.map((s) => (
                  <option key={s} value={s}>{statusText(s)}</option>
                ))}
              </select>
            </label>
            <label className="tz-field">
              <span>Severity</span>
              <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
                <option value="">Leave unchanged</option>
                {SEVERITY_ORDER.map((s) => (
                  <option key={s} value={s}>{s}</option>
                ))}
              </select>
            </label>
          </div>
          <p className="tz-muted" style={{ fontSize: 12 }}>
            Accepted risk, false positive, revoke recommended and verified need a justification or proof: set them on the finding itself.
          </p>
          <button type="submit" className="tz-btn" data-tone="primary" disabled={(!status && !severity) || busy}>
            {update.isPending ? 'Updating...' : `Update ${selection.length} finding(s)`}
          </button>
        </form>
      )}

      {failures.length > 0 && (
        <div className="tz-note" data-tone="red" role="alert" style={{ margin: 12 }}>
          <strong>Some findings were not changed:</strong>
          <ul style={{ margin: '6px 0 0', paddingLeft: 18 }}>
            {failures.slice(0, 20).map((f) => <li key={f}>{f}</li>)}
          </ul>
        </div>
      )}
    </section>
  );
}
