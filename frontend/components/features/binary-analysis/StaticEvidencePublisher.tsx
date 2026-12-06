'use client';

import { useMutation } from '@tanstack/react-query';
import { WorkspaceSelect, useWorkspace } from '@/components/features/campaigns/common';
import { apiClient } from '@/lib/api/client';

export function StaticEvidencePublisher({ analysisId }: { analysisId: string }) {
  const { ws, setWs, list } = useWorkspace();
  const publish = useMutation({
    mutationFn: (workspace: string) => apiClient.post<{ evidence_id: string; sha256: string }>(
      `/binary-analysis/${encodeURIComponent(analysisId)}/static-evidence`, undefined,
      { params: { workspace_id: workspace } },
    ),
  });
  const result = publish.variables === ws ? publish.data : undefined;

  return <section className="tz-card space-y-2 p-4" aria-label="Static evidence">
    <h2 className="font-semibold">Static evidence</h2>
    <div className="flex flex-wrap items-center gap-3">
      <WorkspaceSelect ws={ws} setWs={setWs} list={list} />
      <button type="button" className="tz-btn" disabled={!ws || publish.isPending}
        onClick={() => publish.mutate(ws)}>
        {publish.isPending ? 'Saving…' : 'Save static summary to Evidence Vault'}
      </button>
    </div>
    {publish.isError && publish.variables === ws && <p role="alert">Unable to save the static summary.</p>}
    {result && <div role="status" className="text-sm">
      <p>Evidence ID {result.evidence_id}</p>
      <p className="break-all">Evidence SHA-256 {result.sha256}</p>
    </div>}
  </section>;
}
