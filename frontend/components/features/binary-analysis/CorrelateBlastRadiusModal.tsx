'use client';

import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { useMutation, useQuery } from '@tanstack/react-query';
import { Modal } from '@/components/ui/Modal';
import { workspacesApi } from '@/lib/api/workspaces';
import { blastRadiusApi } from '@/lib/api/blast-radius';
import { errMsg } from '@/components/features/analysis-kit';

interface CorrelateBlastRadiusModalProps {
  binaryAnalysisId: string;
  isOpen: boolean;
  onClose: () => void;
}

/**
 * "Pick a target asset, correlate" flow for a completed binary analysis: runs
 * POST /blast-radius/correlate and routes to the new correlation's detail
 * page. There is no asset-search endpoint in this app yet (the same gap
 * Attack Path Reasoning's own "asset" entry point has — see ReasoningApp's
 * "Starting id" field), so this takes a plain identity-graph asset id rather
 * than inventing one.
 */
export function CorrelateBlastRadiusModal({ binaryAnalysisId, isOpen, onClose }: CorrelateBlastRadiusModalProps) {
  const router = useRouter();
  const [ws, setWs] = useState('');
  const [assetId, setAssetId] = useState('');

  useEffect(() => {
    if (!isOpen) return;
    try { setWs(window.sessionStorage.getItem('ic.ws') || ''); } catch { /* storage unavailable */ }
  }, [isOpen]);

  const { data: wsList } = useQuery({ queryKey: ['bz', 'workspaces'], queryFn: () => workspacesApi.list(), enabled: isOpen });
  useEffect(() => { if (isOpen && !ws && wsList?.workspaces?.length) setWs(wsList.workspaces[0].workspace_id); }, [isOpen, ws, wsList]);

  const correlate = useMutation({
    mutationFn: () => blastRadiusApi.correlate(ws, binaryAnalysisId, assetId.trim()),
    onSuccess: (correlation) => {
      try { window.sessionStorage.setItem('ic.ws', ws); } catch { /* ignore */ }
      onClose();
      router.push(`/blast-radius/${correlation.correlation_id}`);
    },
  });

  return (
    <Modal isOpen={isOpen} onClose={onClose} title="Correlate blast radius" size="sm">
      <div className="space-y-4 text-sm">
        <p className="text-text-secondary">
          Correlates this binary analysis&apos; extracted attacker-relevant behavior against a target asset, then runs
          Attack Path Reasoning from that asset as the assumed foothold.
        </p>
        <label className="block">
          <span className="mb-1 block text-text-secondary">Workspace</span>
          <select
            aria-label="Workspace"
            value={ws}
            onChange={(e) => setWs(e.target.value)}
            className="w-full rounded border border-veil/15 bg-transparent px-3 py-1.5"
          >
            {(wsList?.workspaces ?? []).map((w) => <option key={w.workspace_id} value={w.workspace_id}>{w.name}</option>)}
          </select>
        </label>
        <label className="block">
          <span className="mb-1 block text-text-secondary">Target asset id</span>
          <input
            aria-label="Target asset id"
            value={assetId}
            onChange={(e) => setAssetId(e.target.value)}
            placeholder="identity-graph asset id"
            className="w-full rounded border border-veil/15 bg-transparent px-3 py-1.5 font-mono text-xs"
          />
          <span className="mt-1 block text-xs text-text-secondary">
            The same kind of asset id Attack Path Reasoning accepts as an &quot;asset&quot; starting point.
          </span>
        </label>
        {correlate.isError && (
          <p role="alert" className="text-xs text-red-400">{errMsg(correlate.error, 'Could not correlate.')}</p>
        )}
        <div className="flex gap-3">
          <button
            type="button"
            className="tz-btn"
            data-tone="primary"
            disabled={!ws || !assetId.trim() || correlate.isPending}
            onClick={() => correlate.mutate()}
          >
            {correlate.isPending ? 'Correlating…' : 'Correlate'}
          </button>
          <button type="button" className="tz-btn" onClick={onClose} disabled={correlate.isPending}>Cancel</button>
        </div>
      </div>
    </Modal>
  );
}
