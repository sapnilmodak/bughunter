'use client';

import '@/components/features/scans/triage.css';
import { useEffect, useState } from 'react';
import { createPortal } from 'react-dom';
import { useMutation, useQuery, useQueryClient, type QueryKey } from '@tanstack/react-query';
import { Trash2 } from 'lucide-react';
import { Modal } from '@/components/ui/Modal';
import { StatusDot } from '@/components/features/scans/TriageKit';
import { useUIStore } from '@/lib/store/uiStore';
import { useAuthStore } from '@/lib/store/authStore';
import { canDeleteScans, isLiveStatus, progressPercent, serverMessage } from './logic';

export interface ProgressPayload {
  status: string;
  progress?: { stage?: string; percentage?: number; error?: string } | null;
}

/**
 * Polls a scan's lightweight `/progress` endpoint while it is in flight and
 * refetches the full record (`queryKey`) as soon as the server reports a
 * terminal status.
 */
export function useLiveProgress({
  queryKey,
  status,
  fetchProgress,
}: {
  queryKey: QueryKey;
  status?: string | null;
  fetchProgress: () => Promise<ProgressPayload>;
}) {
  const queryClient = useQueryClient();
  const live = isLiveStatus(status);
  const query = useQuery({
    queryKey: [...queryKey, 'progress'],
    queryFn: fetchProgress,
    enabled: live,
    gcTime: 0,
    refetchInterval: live ? 2000 : false,
  });

  const reported = query.data?.status;
  const stamp = query.dataUpdatedAt;
  const keyText = JSON.stringify(queryKey);
  useEffect(() => {
    if (live && reported && !isLiveStatus(reported)) {
      void queryClient.invalidateQueries({ queryKey: JSON.parse(keyText) as QueryKey, exact: true });
    }
  }, [live, reported, stamp, keyText, queryClient]);

  return {
    progress: live ? query.data?.progress : undefined,
    error: live && query.error ? serverMessage(query.error, 'Progress is unavailable') : null,
  };
}

/** Status cell for list rows: shows the live percentage from `/progress` while running. */
export function LiveStatus({
  status,
  listKey,
  scanId,
  fetchProgress,
}: {
  status: string;
  listKey: QueryKey;
  scanId: string;
  fetchProgress: () => Promise<ProgressPayload>;
}) {
  const queryClient = useQueryClient();
  const live = isLiveStatus(status);
  const query = useQuery({
    queryKey: [...listKey, scanId, 'progress'],
    queryFn: fetchProgress,
    enabled: live,
    gcTime: 0,
    refetchInterval: live ? 3000 : false,
  });

  const reported = query.data?.status;
  const stamp = query.dataUpdatedAt;
  const keyText = JSON.stringify(listKey);
  useEffect(() => {
    if (live && reported && !isLiveStatus(reported)) {
      void queryClient.invalidateQueries({ queryKey: JSON.parse(keyText) as QueryKey, exact: true });
    }
  }, [live, reported, stamp, keyText, queryClient]);

  const pct = live ? progressPercent(query.data?.progress) : null;
  const stage = live ? query.data?.progress?.stage : undefined;
  return (
    <span style={{ display: 'inline-flex', flexDirection: 'column', gap: 3, minWidth: 70 }}>
      <StatusDot status={status} label={pct === null ? undefined : `${status} ${pct}%`} />
      {stage && <span className="tz-cell-sub">{stage}</span>}
      {live && query.error && <span className="tz-cell-sub">progress unavailable</span>}
    </span>
  );
}

/** Delete with an explicit confirmation step. Safe to place inside a clickable table row. */
export function DeleteScanButton({
  noun = 'scan',
  name,
  status,
  onDelete,
  invalidate,
  onDeleted,
  compact = false,
  adminOnly = false,
}: {
  noun?: string;
  name: string;
  status?: string | null;
  onDelete: () => Promise<unknown>;
  /** List queries to refresh after the record is gone. */
  invalidate: QueryKey[];
  onDeleted?: () => void;
  compact?: boolean;
  /** For permissions only the admin role holds (e.g. scans:delete). */
  adminOnly?: boolean;
}) {
  const role = useAuthStore((s) => s.user?.role);
  const addToast = useUIStore((s) => s.addToast);
  const queryClient = useQueryClient();
  const [open, setOpen] = useState(false);
  const allowed = adminOnly ? role === 'admin' : canDeleteScans(role);

  const mutation = useMutation({
    mutationFn: onDelete,
    onSuccess: () => {
      setOpen(false);
      addToast(`Deleted ${noun}`, 'success');
      invalidate.forEach((queryKey) => void queryClient.invalidateQueries({ queryKey }));
      onDeleted?.();
    },
  });

  const close = () => {
    if (mutation.isPending) return;
    setOpen(false);
    mutation.reset();
  };

  return (
    // Events bubble through portals, so stop them here or a row click would navigate.
    <span onClick={(e) => e.stopPropagation()} onKeyDown={(e) => e.stopPropagation()}>
      <button
        type="button"
        className="tz-btn"
        data-tone="danger"
        disabled={!allowed}
        title={allowed ? `Delete this ${noun}` : `Your role (${role || 'unknown'}) cannot delete ${noun}s`}
        aria-label={`Delete ${noun} ${name}`}
        onClick={() => setOpen(true)}
      >
        <Trash2 aria-hidden /> {compact ? null : 'Delete'}
      </button>
      {open &&
        createPortal(
          <Modal isOpen onClose={close} title={`Delete ${noun}?`} size="sm">
            <p style={{ fontSize: 13, overflowWrap: 'anywhere' }}>
              This permanently removes the {noun} <b>{name}</b> and its stored results. It cannot be undone.
            </p>
            {isLiveStatus(status) && (
              <div className="tz-note" data-tone="amber" style={{ marginTop: 10 }}>
                This {noun} is still running. Deleting removes the record but does not stop the background job, which
                may write the record again when it finishes.
              </div>
            )}
            {mutation.isError && (
              <div className="tz-note" data-tone="red" role="alert" style={{ marginTop: 10 }}>
                {serverMessage(mutation.error, `Could not delete the ${noun}`)}
              </div>
            )}
            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8, marginTop: 16 }}>
              <button type="button" className="tz-btn" onClick={close} disabled={mutation.isPending}>
                Cancel
              </button>
              <button
                type="button"
                className="tz-btn"
                data-tone="danger"
                onClick={() => mutation.mutate()}
                disabled={mutation.isPending}
              >
                {mutation.isPending ? 'Deleting...' : `Delete ${noun}`}
              </button>
            </div>
          </Modal>,
          document.body
        )}
    </span>
  );
}
