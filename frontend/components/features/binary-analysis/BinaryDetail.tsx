'use client';

import { ReactNode, useState } from 'react';
import type { LucideIcon } from 'lucide-react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useRouter } from 'next/navigation';
import { Copy, Pause, Play, Trash2 } from 'lucide-react';
import { ConsoleHeader } from '@/components/console';
import { BinaryTabs, type BinaryTabId } from './BinaryTabs';
import { CopyButton, RelTime, StatusDot, StripCell, StripSkeleton, errMsg } from '@/components/features/analysis-kit';
import { formatFileSize } from '@/lib/utils/formatters';
import { binaryAnalysisApi } from '@/lib/api/binary-analysis';
import { useWebSocket } from '@/lib/hooks/useWebSocket';
import { useAuthStore } from '@/lib/store/authStore';
import type { BinaryAnalysis } from '@/types';

/**
 * Live status for /ws/binary-analysis/{id}. The channel only confirms the connection
 * and relays generic progress events - there is no dedicated message type for binary
 * analysis beyond "connected"/pong, so this is purely a liveness indicator. Every tab
 * already polls its own data on an interval while the analysis is running, which is
 * the real fallback if the socket never connects or drops.
 */
function useBinaryAnalysisLiveStatus(id: string, running: boolean) {
  const { accessToken } = useAuthStore();
  const qc = useQueryClient();
  const { isConnected } = useWebSocket({
    channel: `binary-analysis-${id}`,
    endpoint: `/ws/binary-analysis/${id}`,
    token: accessToken || '',
    events: {
      binary_analysis_progress: () => {
        qc.invalidateQueries({ queryKey: ['binary-analysis', id] });
      },
    },
    autoConnect: !!accessToken && running,
  });
  return running ? isConnected : null;
}

interface BinaryDetailHeadProps {
  id: string;
  active: BinaryTabId;
  /** Loaded analysis record; undefined renders a skeleton strip while the header stays visible. */
  analysis?: BinaryAnalysis | null;
  title: string;
  crumb: string;
  subtitle?: ReactNode;
  icon?: LucideIcon;
  actions?: ReactNode;
  /** Tab specific summary cells appended to the common strip. */
  extraCells?: ReactNode;
}

function archOf(analysis: BinaryAnalysis): string {
  return (
    analysis.results?.analysis_flow?.declared_architecture ||
    analysis.results?.binary_info?.architecture ||
    analysis.analysis_applicability?.architecture ||
    ''
  );
}

/**
 * Pause/resume/clone/delete controls for the analysis identified by `id`. Shared across
 * every binary-analysis/[id]/* page via BinaryDetailHead so these actions are reachable
 * from anywhere, not just the overview tab.
 */
function AnalysisControls({ id, analysis }: { id: string; analysis: BinaryAnalysis }) {
  const router = useRouter();
  const qc = useQueryClient();
  const [confirmingDelete, setConfirmingDelete] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const invalidate = () => {
    qc.invalidateQueries({ queryKey: ['binary-analysis', id] });
    qc.invalidateQueries({ queryKey: ['binary-analyses'] });
  };

  const pause = useMutation({
    mutationFn: () => binaryAnalysisApi.pause(id),
    onSuccess: invalidate,
    onError: (e) => setErr(errMsg(e, 'Could not pause.')),
  });
  const resume = useMutation({
    mutationFn: () => binaryAnalysisApi.resume(id),
    onSuccess: invalidate,
    onError: (e) => setErr(errMsg(e, 'Could not resume.')),
  });
  const clone = useMutation({
    mutationFn: () => binaryAnalysisApi.clone(id),
    onSuccess: (r) => {
      qc.invalidateQueries({ queryKey: ['binary-analyses'] });
      router.push(`/binary-analysis/${r.new_analysis_id}`);
    },
    onError: (e) => setErr(errMsg(e, 'Could not clone.')),
  });
  const del = useMutation({
    mutationFn: () => binaryAnalysisApi.delete(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['binary-analyses'] });
      router.push('/binary-analysis');
    },
    onError: (e) => {
      setErr(errMsg(e, 'Could not delete.'));
      setConfirmingDelete(false);
    },
  });

  return (
    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
      {err && <span role="alert" style={{ fontSize: 12.5, color: 'var(--red)' }}>{err}</span>}
      {analysis.status === 'running' && (
        <button type="button" className="tz-btn" onClick={() => { setErr(null); pause.mutate(); }} disabled={pause.isPending}>
          <Pause /> {pause.isPending ? 'Pausing...' : 'Pause'}
        </button>
      )}
      {analysis.status === 'paused' && (
        <button type="button" className="tz-btn" data-tone="primary" onClick={() => { setErr(null); resume.mutate(); }} disabled={resume.isPending}>
          <Play /> {resume.isPending ? 'Resuming...' : 'Resume'}
        </button>
      )}
      <button type="button" className="tz-btn" onClick={() => { setErr(null); clone.mutate(); }} disabled={clone.isPending}>
        <Copy /> {clone.isPending ? 'Cloning...' : 'Clone'}
      </button>
      {confirmingDelete ? (
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
          <span style={{ fontSize: 12.5 }}>Delete this analysis?</span>
          <button type="button" className="tz-btn" data-tone="danger" onClick={() => del.mutate()} disabled={del.isPending}>
            {del.isPending ? 'Deleting...' : 'Confirm'}
          </button>
          <button type="button" className="tz-btn" onClick={() => setConfirmingDelete(false)} disabled={del.isPending}>
            Cancel
          </button>
        </span>
      ) : (
        <button type="button" className="tz-btn" data-tone="danger" onClick={() => setConfirmingDelete(true)}>
          <Trash2 /> Delete
        </button>
      )}
    </span>
  );
}

/**
 * Shared top of every binary-analysis/[id]/* page: header (renders immediately),
 * the same summary strip (status / format / arch / size / hash / profile / created) and the tab rail.
 */
export function BinaryDetailHead({ id, active, analysis, title, crumb, subtitle, icon, actions, extraCells }: BinaryDetailHeadProps) {
  const running = analysis?.status === 'running' || analysis?.status === 'pending' || analysis?.status === 'paused';
  const liveConnected = useBinaryAnalysisLiveStatus(id, !!running);
  const arch = analysis ? archOf(analysis) : '';
  return (
    <>
      <ConsoleHeader
        crumbs={['Analysis', 'Binary', crumb]}
        title={title}
        icon={icon}
        subtitle={subtitle}
        pills={
          analysis && running ? (
            <span className="an-row" style={{ gap: 6 }}>
              <span className="an-live" role="status">
                {analysis.status === 'paused' ? 'Paused' : `Analysing ${Math.round(analysis.progress ?? 0)}%`}
              </span>
              <span
                role="status"
                title={
                  liveConnected
                    ? 'Live updates connected (ws/binary-analysis)'
                    : 'Live updates not connected - falling back to polling'
                }
                style={{ fontSize: 11, color: liveConnected ? 'var(--green)' : 'var(--amber)' }}
              >
                ● {liveConnected ? 'Live' : 'Polling'}
              </span>
            </span>
          ) : undefined
        }
        actions={
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            {actions}
            {analysis && <AnalysisControls id={id} analysis={analysis} />}
          </span>
        }
      />

      {analysis ? (
        <div className="tz-strip" aria-label="Binary summary">
          <StripCell label="Status" small sub={analysis.analysis_type}>
            <span data-st={analysis.status}>
              <StatusDot status={analysis.status} />
            </span>
          </StripCell>
          <StripCell label="Format" small sub={analysis.profile ? `${analysis.profile} profile` : undefined}>
            <span className="tz-ellipsis" title={analysis.format || undefined}>
              {analysis.format ? analysis.format.toUpperCase() : '-'}
            </span>
          </StripCell>
          <StripCell label="Architecture" small>
            <span className="tz-ellipsis tz-mono" title={arch || undefined}>
              {arch || '-'}
            </span>
          </StripCell>
          <StripCell label="Size" small sub={`${analysis.file_size?.toLocaleString?.() ?? 0} bytes`}>
            {formatFileSize(analysis.file_size)}
          </StripCell>
          <StripCell label="SHA-256" small wide>
            <span style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0 }}>
              <span className="tz-ellipsis tz-mono" title={analysis.file_hash}>
                {analysis.file_hash ? `${analysis.file_hash.slice(0, 16)}...${analysis.file_hash.slice(-8)}` : '-'}
              </span>
              {analysis.file_hash && <CopyButton text={analysis.file_hash} label="Copy" />}
            </span>
          </StripCell>
          <StripCell label="Submitted" small>
            <RelTime value={analysis.created_at} />
          </StripCell>
        </div>
      ) : (
        <StripSkeleton cells={6} />
      )}

      {analysis && extraCells ? (
        <div className="tz-strip" aria-label="Tab summary" style={{ marginTop: -4 }}>
          {extraCells}
        </div>
      ) : null}

      <BinaryTabs id={id} active={active} />
    </>
  );
}
