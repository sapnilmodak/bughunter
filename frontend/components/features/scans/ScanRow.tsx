'use client';

import './triage.css';
import { Scan } from '@/types';
import { scansApi } from '@/lib/api/scans';
import { useUIStore } from '@/lib/store/uiStore';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useRouter } from 'next/navigation';
import { useState } from 'react';
import { Copy, ExternalLink, MoreHorizontal, Pause, Play, X } from 'lucide-react';
import { RelTime, SeverityBar, StatusDot } from './TriageKit';

interface ScanRowProps {
  scan: Scan;
  selected: boolean;
  onSelect: () => void;
}

const STATUS_VAR: Record<string, string> = {
  running: 'var(--accent)',
  completed: 'var(--green)',
  failed: 'var(--red)',
  paused: 'var(--amber)',
  pending: 'var(--blue)',
  cancelled: 'var(--muted)',
};

/** One dense table row for the scans list. Keeps the pause/resume/cancel/clone behaviour of the old card. */
export function ScanRow({ scan, selected, onSelect }: ScanRowProps) {
  const router = useRouter();
  const queryClient = useQueryClient();
  const [menuOpen, setMenuOpen] = useState(false);

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: ['scans'] });
    queryClient.invalidateQueries({ queryKey: ['scan', scan.id] });
  };
  const pauseMutation = useMutation({ mutationFn: () => scansApi.pause(scan.id), onSuccess: invalidate });
  const resumeMutation = useMutation({ mutationFn: () => scansApi.resume(scan.id), onSuccess: invalidate });
  const cancelMutation = useMutation({ mutationFn: () => scansApi.cancel(scan.id), onSuccess: invalidate });
  const addToast = useUIStore((s) => s.addToast);
  const cloneMutation = useMutation({
    mutationFn: () => scansApi.clone(scan.id),
    onSuccess: invalidate,
    // The server can refuse a clone (campaign, quota, authorized targets): say why.
    onError: (error: { message?: string }) => addToast(error?.message || 'Could not clone the scan.', 'error'),
  });

  const act = (e: React.MouseEvent, fn: () => void) => {
    e.stopPropagation();
    fn();
    setMenuOpen(false);
  };

  const bySeverity = (scan.stats?.findings_by_severity || {}) as Record<string, number>;
  const hasSeverity = Object.values(bySeverity).some((n) => n > 0);
  const found = scan.findings_count ?? 0;
  const tests = scan.stats?.total_tests ? `${scan.stats.completed_tests || 0}/${scan.stats.total_tests}` : null;
  const open = () => router.push(`/scans/${scan.id}`);

  return (
    <tr
      className="tz-row"
      tabIndex={0}
      aria-selected={selected}
      data-testid="scan-row"
      onClick={open}
      onKeyDown={(e) => {
        if (e.target !== e.currentTarget) return;
        if (e.key === 'Enter') open();
        if (e.key === ' ') {
          e.preventDefault();
          onSelect();
        }
      }}
    >
      <td className="tz-col-check" onClick={(e) => e.stopPropagation()}>
        <input type="checkbox" checked={selected} onChange={onSelect} aria-label={`Select scan ${scan.target}`} />
      </td>
      <td style={{ maxWidth: 0, width: '34%' }}>
        <span className="tz-cell-title" title={scan.target}>
          {scan.target}
        </span>
        <span className="tz-cell-sub tz-mono">{scan.id}</span>
      </td>
      <td>
        <StatusDot status={scan.status} />
      </td>
      <td style={{ width: 150 }}>
        {scan.status === 'running' || scan.status === 'paused' ? (
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <div className="tz-meter" style={{ ['--st' as string]: STATUS_VAR[scan.status] }}>
              <i style={{ width: `${Math.min(100, Math.max(0, scan.progress))}%` }} />
            </div>
            <span className="tz-muted" style={{ fontSize: 12, minWidth: 32, textAlign: 'right' }}>
              {Math.round(scan.progress)}%
            </span>
          </div>
        ) : scan.status === 'completed' ? (
          <span className="tz-muted" style={{ fontSize: 12 }}>
            100%
          </span>
        ) : (
          <span className="tz-muted">-</span>
        )}
      </td>
      <td style={{ width: 150 }}>
        {hasSeverity ? <SeverityBar counts={bySeverity} /> : <span className="tz-muted">-</span>}
      </td>
      <td className="tz-num" style={{ fontWeight: found > 0 ? 600 : 400 }}>
        {found > 0 ? found : <span className="tz-muted">0</span>}
      </td>
      <td className="tz-num tz-muted">{tests ?? '-'}</td>
      <td>
        <RelTime value={scan.created_at} />
      </td>
      <td className="tz-col-act" onClick={(e) => e.stopPropagation()}>
        <div className="tz-menu-wrap">
          <button
            type="button"
            className="tz-icon-btn"
            aria-label={`Actions for ${scan.target}`}
            aria-haspopup="menu"
            aria-expanded={menuOpen}
            onClick={() => setMenuOpen((v) => !v)}
          >
            <MoreHorizontal />
          </button>
          {menuOpen && (
            <>
              <div style={{ position: 'fixed', inset: 0, zIndex: 20 }} onClick={() => setMenuOpen(false)} />
              <div className="tz-menu" role="menu">
                {scan.status === 'running' && (
                  <button type="button" role="menuitem" onClick={(e) => act(e, () => pauseMutation.mutate())}>
                    <Pause /> Pause
                  </button>
                )}
                {scan.status === 'paused' && (
                  <button type="button" role="menuitem" onClick={(e) => act(e, () => resumeMutation.mutate())}>
                    <Play /> Resume
                  </button>
                )}
                {(scan.status === 'running' || scan.status === 'paused') && (
                  <button type="button" role="menuitem" data-tone="danger" onClick={(e) => act(e, () => cancelMutation.mutate())}>
                    <X /> Cancel
                  </button>
                )}
                <button type="button" role="menuitem" onClick={(e) => act(e, () => cloneMutation.mutate())}>
                  <Copy /> Clone
                </button>
                <a href={scan.target} target="_blank" rel="noopener noreferrer" role="menuitem" onClick={(e) => e.stopPropagation()}>
                  <ExternalLink /> Open target
                </a>
              </div>
            </>
          )}
        </div>
      </td>
    </tr>
  );
}
